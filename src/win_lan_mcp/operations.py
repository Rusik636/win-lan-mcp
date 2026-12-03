import platform
from pathlib import Path
from threading import Event, Lock

import anyio
import psutil
from mcp import types
from mcp.server.lowlevel import Server

from .capture import CAPTURE_MODES, capture_screen, unavailable
from .commands import MAX_COMMAND_LENGTH, SHELLS, run_command
from .project_files import MAX_BYTES, write_project_file
from .settings import APPLICATIONS
from .windows import LocalConsole, start_application

NO_ARGUMENTS = {"type": "object", "properties": {}, "additionalProperties": False}
READ_ONLY = types.ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
TOOL_NAMES = {"system_info", "resource_status", "list_applications", "launch_application", "capture_screen", "run_command"}


def system_info() -> dict:
    version = platform.win32_ver()
    return {
        "os": platform.system(),
        "release": version[0] or platform.release(),
        "version": version[1] or platform.version(),
        "architecture": platform.machine(),
        "logical_cpu_count": psutil.cpu_count(),
    }


def resource_status(disk_root: Path) -> dict:
    cpu = psutil.cpu_percent(interval=0.2)
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage(str(disk_root))
    return {
        "cpu_percent": cpu,
        "memory": {"total_bytes": memory.total, "available_bytes": memory.available, "used_percent": memory.percent},
        "system_disk": {"total_bytes": disk.total, "free_bytes": disk.free, "used_percent": disk.percent},
    }


class LocalActions:
    def __init__(
        self, console: LocalConsole, enabled_apps: tuple[str, ...], stopping: Event,
        *, command_console: LocalConsole | None = None, project_dir: Path | None = None,
    ):
        self.console = console
        self.command_console = console if command_console is None else command_console
        self.enabled_apps = enabled_apps
        self.stopping = stopping
        self.lock = Lock()
        self.project_dir = project_dir

    def list(self) -> list[dict[str, str]]:
        return [
            {"id": app_id, "name": APPLICATIONS[app_id][0]}
            for app_id in self.enabled_apps
            if self.console.application_path(APPLICATIONS[app_id][1]).is_file()
        ]

    def launch(self, app_id: str) -> dict[str, str]:
        if app_id not in self.enabled_apps:
            return {"status": "not_allowed"}
        if self.stopping.is_set():
            return {"status": "denied"}
        if not self.lock.acquire(blocking=False):
            return {"status": "busy"}
        try:
            title, filename = APPLICATIONS[app_id]
            executable = self.console.application_path(filename)
            if not executable.is_file():
                return {"status": "unavailable"}
            if not self.console.confirm(f"Запрос на запуск «{title}».", self.stopping):
                return {"status": "denied"}
            if self.stopping.is_set() or not self.console.available():
                return {"status": "denied"}
            try:
                start_application(executable)
            except OSError:
                return {"status": "launch_failed"}
            return {"status": "started", "app_id": app_id}
        finally:
            self.lock.release()

    def command(self, shell: str, command: str) -> dict:
        if shell not in SHELLS:
            raise ValueError("Unknown shell.")
        if len(command) > MAX_COMMAND_LENGTH or not command.strip() or not command.isprintable():
            raise ValueError("Provide one printable, non-empty command line.")
        if not self.lock.acquire(blocking=False):
            return {"status": "busy"}
        try:
            if self.stopping.is_set() or not self.command_console.available():
                return {"status": "denied"}
            executable = self.command_console.application_path(SHELLS[shell])
            if not executable.is_file():
                return {"status": "unavailable"}
            request = f"Выполнить команду в {shell} и отправить её вывод агенту?\n\n{command}\n"
            if not self.command_console.confirm(request, self.stopping):
                return {"status": "denied"}
            if self.stopping.is_set() or not self.command_console.available():
                return {"status": "denied"}
            return run_command(shell, executable, command, self.stopping)
        finally:
            self.lock.release()

    def write_file(self, path: str, content: str, expected_sha256: str | None) -> dict:
        if self.project_dir is None:
            raise ValueError("No project directory selected.")
        if not self.lock.acquire(blocking=False):
            return {"status": "busy"}
        try:
            return write_project_file(self.project_dir, path, content, expected_sha256, self.command_console, self.stopping)
        finally:
            self.lock.release()

    def screenshot(self, mode: str) -> types.CallToolResult:
        if not self.lock.acquire(blocking=False):
            return unavailable("busy")
        try:
            return capture_screen(mode, self.console, self.stopping)
        finally:
            self.lock.release()


def make_tool_server(actions: LocalActions, disk_root: Path) -> Server:
    server = Server("win-lan-mcp", version="1.4.0")
    definitions = [
        types.Tool(
            name="system_info",
            description="Get Windows version, architecture and logical CPU count.",
            inputSchema=NO_ARGUMENTS,
            annotations=READ_ONLY,
        ),
        types.Tool(
            name="resource_status",
            description="Get current CPU, RAM and system disk usage.",
            inputSchema=NO_ARGUMENTS,
            annotations=READ_ONLY,
        ),
        types.Tool(
            name="list_applications",
            description="List enabled and installed applications by their fixed IDs.",
            inputSchema=NO_ARGUMENTS,
            annotations=READ_ONLY,
        ),
        types.Tool(
            name="launch_application",
            description="Request launching one allowed app. Requires a one-time confirmation at the physical Windows console.",
            inputSchema={
                "type": "object",
                "properties": {"app_id": {"type": "string", "enum": list(APPLICATIONS)}},
                "required": ["app_id"],
                "additionalProperties": False,
            },
            annotations=types.ToolAnnotations(
                readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False
            ),
        ),
        types.Tool(
            name="run_command",
            description=(
                "Run one command in cmd.exe or Windows PowerShell as the server user, from their home directory. "
                "The local user reviews and approves each command. Returns status, exit_code, stdout and stderr. "
                "Execution limit: 20 seconds. Each stream is limited to 32 KiB."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "shell": {"type": "string", "enum": list(SHELLS)},
                    "command": {"type": "string", "minLength": 1, "maxLength": MAX_COMMAND_LENGTH},
                },
                "required": ["shell", "command"],
                "additionalProperties": False,
            },
            annotations=types.ToolAnnotations(
                readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True
            ),
        ),
        types.Tool(
            name="capture_screen",
            description=(
                "Request a single screenshot of the primary screen, one window or a selected region. "
                "The local Windows user chooses the window or region and approves sending the image."
            ),
            inputSchema={
                "type": "object",
                "properties": {"mode": {"type": "string", "enum": list(CAPTURE_MODES)}},
                "required": ["mode"],
                "additionalProperties": False,
            },
            annotations=READ_ONLY,
        ),
    ]

    if actions.project_dir is not None:
        definitions.append(types.Tool(
            name="write_project_file",
            description=(
                "Create or replace one UTF-8 text file inside the selected project after Windows user review. "
                "Pass a relative path and the complete content (up to 64 KiB). Omit expected_sha256 to create. "
                "To update, pass the SHA-256 of the version being replaced. A conflict leaves the file untouched."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "minLength": 1, "maxLength": 1024},
                    "content": {"type": "string", "maxLength": MAX_BYTES},
                    "expected_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                },
                "required": ["path", "content"], "additionalProperties": False,
            },
            annotations=types.ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False),
        ))

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return definitions

    @server.call_tool()
    async def call_tool(name: str, arguments: dict) -> dict | types.CallToolResult:
        if name == "system_info":
            return await anyio.to_thread.run_sync(system_info)
        if name == "resource_status":
            return await anyio.to_thread.run_sync(resource_status, disk_root)
        if name == "list_applications":
            return {"applications": await anyio.to_thread.run_sync(actions.list)}
        if name == "launch_application":
            return await anyio.to_thread.run_sync(actions.launch, arguments["app_id"])
        if name == "run_command":
            return await anyio.to_thread.run_sync(actions.command, arguments["shell"], arguments["command"])
        if name == "write_project_file" and actions.project_dir is not None:
            return await anyio.to_thread.run_sync(
                actions.write_file, arguments["path"], arguments["content"], arguments.get("expected_sha256")
            )
        if name == "capture_screen":
            return await anyio.to_thread.run_sync(actions.screenshot, arguments["mode"])
        raise ValueError("Unknown tool.")

    return server
