from threading import Event

import pytest
from anyio import run
from mcp.shared.memory import create_connected_server_and_client_session

from win_lan_mcp import operations
from win_lan_mcp.operations import LocalActions, make_tool_server


class FakeConsole:
    def __init__(self, directory, decisions=()):
        self.directory = directory
        self.decisions = iter(decisions)
        self.prompts = []

    def application_path(self, filename):
        return self.directory / filename

    def available(self):
        return True

    def confirm(self, title, stopping):
        self.prompts.append(title)
        return next(self.decisions)


def test_tool_registry_and_launch_allowlist(tmp_path, monkeypatch):
    (tmp_path / "notepad.exe").touch()
    (tmp_path / "calc.exe").touch()
    console = FakeConsole(tmp_path, [False, True, False])
    started = []
    monkeypatch.setattr(operations, "start_application", started.append)
    applications = LocalActions(console, ("notepad",), Event())
    server = make_tool_server(applications, tmp_path)

    async def exercise():
        async with create_connected_server_and_client_session(server) as client:
            tools = await client.list_tools()
            assert {tool.name for tool in tools.tools} == {
                "system_info", "resource_status", "list_applications", "launch_application", "capture_screen", "run_command"
            }
            listed = await client.call_tool("list_applications")
            assert [app["id"] for app in listed.structuredContent["applications"]] == ["notepad"]
            for args in (
                {"app_id": "../notepad.exe"},
                {"app_id": "notepad", "args": ["notes.txt"]},
                {"app_id": "notepad", "command": "ignored"},
                {},
            ):
                assert (await client.call_tool("launch_application", args)).isError
            assert (await client.call_tool("run_shell", {"cmd": "echo x"})).isError
            for args in ({}, {"mode": "video"}, {"mode": "window", "hwnd": 123}, {"mode": "region", "bbox": [1, 2, 3, 4]}):
                assert (await client.call_tool("capture_screen", args)).isError
            assert (await client.call_tool("send_input", {"text": "test"})).isError
            assert not console.prompts

            disabled = await client.call_tool("launch_application", {"app_id": "calculator"})
            assert disabled.structuredContent == {"status": "not_allowed"}
            assert not console.prompts
            assert not started

            for status in ("denied", "started", "denied"):
                result = await client.call_tool("launch_application", {"app_id": "notepad"})
                assert result.structuredContent["status"] == status

    run(exercise)
    assert len(console.prompts) == 3
    assert started == [tmp_path / "notepad.exe"]


@pytest.mark.parametrize("reason", ["missing", "stopping", "busy", "console_lost"])
def test_launch_fails_closed(tmp_path, monkeypatch, reason):
    def unexpected_start(*args):
        pytest.fail("Executable should never have been launched")

    monkeypatch.setattr(operations, "start_application", unexpected_start)
    console = FakeConsole(tmp_path, [True])
    stopping = Event()
    applications = LocalActions(console, ("notepad",), stopping)
    if reason != "missing":
        (tmp_path / "notepad.exe").touch()
    if reason == "stopping":
        stopping.set()
    if reason == "busy":
        applications.lock.acquire()
    if reason == "console_lost":
        monkeypatch.setattr(console, "available", lambda: False)

    expected = {"missing": "unavailable", "stopping": "denied", "busy": "busy", "console_lost": "denied"}
    assert applications.launch("notepad") == {"status": expected[reason]}


@pytest.mark.parametrize(
    ("keys", "approved"),
    [("123456\r", True), ("123457\r", False), ("\x1b", False), ("123a456\r", False)],
)
def test_console_requires_exact_one_time_code(keys, approved, monkeypatch, capsys):
    from win_lan_mcp import windows

    class Keyboard:
        def __init__(self):
            self.keys = iter(keys)

        def kbhit(self):
            return True

        def getwch(self):
            return next(self.keys)

    class Console:
        keyboard = Keyboard()

        def available(self):
            return True

    monkeypatch.setattr(windows.secrets, "randbelow", lambda _: 123456)
    assert windows.LocalConsole.confirm(Console(), "Блокнот", Event()) is approved
    assert "123456" in capsys.readouterr().out


def test_console_denies_after_deadline(monkeypatch):
    from win_lan_mcp import windows

    class Console:
        def available(self):
            return True

    times = iter((0, windows.CONFIRMATION_SECONDS))
    monkeypatch.setattr(windows.time, "monotonic", lambda: next(times))
    assert windows.LocalConsole.confirm(Console(), "Блокнот", Event()) is False


def test_command_review_and_result(tmp_path, monkeypatch):
    from win_lan_mcp.commands import MAX_COMMAND_LENGTH, SHELLS

    console = FakeConsole(tmp_path, [False, True, True])
    for filename in SHELLS.values():
        path = console.application_path(filename)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    actions = LocalActions(console, (), Event())
    server = make_tool_server(actions, tmp_path)
    executed = []
    result = {"status": "completed", "exit_code": 7, "stdout": "пример", "stderr": "detail"}

    def execute(shell, path, command, stopping):
        assert stopping is actions.stopping
        executed.append((shell, path, command))
        return result

    monkeypatch.setattr(operations, "run_command", execute)

    async def exercise():
        async with create_connected_server_and_client_session(server) as client:
            for args in (
                {}, {"command": "ver"}, {"shell": "cmd", "command": "ver", "cwd": "C:\\"},
                {"shell": "other", "command": "ver"}, {"shell": "cmd", "command": " "},
                {"shell": "cmd", "command": "ver\ncls"}, {"shell": "cmd", "command": "a\u202eb"},
                {"shell": "powershell", "command": "x" * (MAX_COMMAND_LENGTH + 1)},
            ):
                assert (await client.call_tool("run_command", args)).isError
            assert not console.prompts
            request = {"shell": "cmd", "command": "ver"}
            assert (await client.call_tool("run_command", request)).structuredContent == {"status": "denied"}
            assert not executed
            for shell, command in (("cmd", "ver"), ("powershell", 'Write-Output "пример"')):
                args = {"shell": shell, "command": command}
                assert (await client.call_tool("run_command", args)).structuredContent == result
                assert shell in console.prompts[-1]
                assert console.prompts[-1].endswith(f"\n{command}\n")
                assert executed[-1] == (shell, console.application_path(SHELLS[shell]), command)

    run(exercise)
    assert len(executed) == 2


def test_command_busy_or_console_lost(tmp_path, monkeypatch):
    console = FakeConsole(tmp_path, [True])
    (tmp_path / "cmd.exe").touch()
    actions = LocalActions(console, (), Event())
    with actions.lock:
        assert actions.command("cmd", "ver") == {"status": "busy"}
    assert not console.prompts
    available = iter((True, False))
    monkeypatch.setattr(console, "available", lambda: next(available))
    assert actions.command("cmd", "ver") == {"status": "denied"}
    assert len(console.prompts) == 1
