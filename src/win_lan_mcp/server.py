import os
import socket
from contextlib import asynccontextmanager, nullcontext
from pathlib import Path
from threading import Event

import uvicorn
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.routing import Router

from .discovery import advertise
from .operations import LocalActions, make_tool_server
from .project_files import MAX_BYTES
from .security import RequestGuard
from .settings import CERT_FILENAME, CONFIG_FILENAME, KEY_FILENAME, ServerSettings
from .windows import LocalConsole


def create_app(settings: ServerSettings, server: Server, *, announce: bool = True, project_files: bool = False) -> RequestGuard:
    # The outer guard validates exact Host and Origin before the SDK sees any request.
    manager = StreamableHTTPSessionManager(
        app=server,
        stateless=True,
        json_response=True,
        security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        max_request_body_size=16_384 + (6 * MAX_BYTES if project_files else 0),
    )

    @asynccontextmanager
    async def lifespan(app):
        publication = advertise(settings.endpoint) if announce else nullcontext()
        async with manager.run(), publication:
            yield

    lifecycle = Router(lifespan=lifespan)

    async def dispatch(scope, receive, send):
        if scope["type"] == "http":
            await manager.handle_request(scope, receive, send)
        else:
            await lifecycle(scope, receive, send)

    return RequestGuard(dispatch, settings)


class ForegroundServer(uvicorn.Server):
    def __init__(self, config: uvicorn.Config, stopping: Event):
        super().__init__(config)
        self.stopping = stopping

    def handle_exit(self, sig, frame):
        self.stopping.set()
        super().handle_exit(sig, frame)


def serve(directory: Path, settings: ServerSettings, console: LocalConsole, *, project_dir: Path | None = None) -> bool:
    stopping = Event()
    endpoint = settings.endpoint
    # Bind before announcing. Refuse to share the port with another Windows process.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        if os.name == "nt":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind((str(endpoint.address), endpoint.port))
        listener.set_inheritable(False)
        current = ServerSettings.model_validate_json((directory / CONFIG_FILENAME).read_bytes())
        if current.endpoint != endpoint or current.network != settings.network:
            raise ValueError("Настройки интерфейса изменились. Запустите serve заново.")

        physical_console = LocalConsole() if console.allow_rdp else console
        apps = LocalActions(physical_console, current.enabled_apps, stopping, command_console=console, project_dir=project_dir)
        disk = Path(console.application_path("").anchor)
        app = create_app(current, make_tool_server(apps, disk), project_files=project_dir is not None)
        config = uvicorn.Config(
            app,
            host=str(endpoint.address),
            port=endpoint.port,
            ssl_certfile=str(directory / CERT_FILENAME),
            ssl_keyfile=str(directory / KEY_FILENAME),
            proxy_headers=False,
            ws="none",
            http="h11",
            lifespan="on",
            access_log=False,
            server_header=False,
            limit_concurrency=24,
            timeout_keep_alive=5,
            timeout_graceful_shutdown=5,
        )
        server = ForegroundServer(config, stopping)

        try:
            server.run(sockets=[listener])
        except KeyboardInterrupt:
            return server.started
        finally:
            stopping.set()
    return server.started
