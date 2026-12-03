import json
from contextlib import asynccontextmanager
from datetime import timedelta

import httpx
from mcp import ClientSession, types
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from .discovery import discover
from .operations import TOOL_NAMES
from .security import client_tls
from .settings import Pairing


@asynccontextmanager
async def connect(pairing: Pairing, *, direct: bool, seconds: float, interface: str | None):
    endpoint = pairing.connection.endpoint
    tls = client_tls(pairing.connection.ca_pem, pairing.ca_sha256)
    if not direct and not await discover(seconds, interface, expected=endpoint):
        raise RuntimeError(
            "Парный сервер не найден через mDNS. Проверьте LAN и разрешения macOS "
            "или запустите check --direct для диагностики."
        )

    async with httpx.AsyncClient(
        verify=tls,
        trust_env=False,
        follow_redirects=False,
        timeout=httpx.Timeout(45.0, connect=5.0),
        headers={"Authorization": f"Bearer {pairing.token}"},
    ) as http_client:
        async with streamable_http_client(endpoint.url, http_client=http_client) as (read, write, _):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=45)) as session:
                await session.initialize()
                yield session


async def tool_definitions(session: ClientSession) -> list[types.Tool]:
    result = await session.list_tools()
    names = {tool.name for tool in result.tools}
    if result.nextCursor or len(names) != len(result.tools) or names not in (TOOL_NAMES, TOOL_NAMES | {"write_project_file"}):
        raise RuntimeError("Набор инструментов сервера отличается от ожидаемого.")
    return result.tools


async def check(pairing: Pairing, **options) -> None:
    async with connect(pairing, **options) as session:
        definitions = await tool_definitions(session)
        info = await session.call_tool("system_info")
        if info.isError:
            raise RuntimeError("Сервер вернул ошибку на system_info.")
        print(json.dumps({
            "connected": pairing.connection.endpoint.url,
            "tools": [tool.name for tool in definitions],
            "system": info.structuredContent,
        }, ensure_ascii=False, indent=2))


async def bridge(pairing: Pairing, **options) -> None:
    async with connect(pairing, **options) as remote:
        definitions = await tool_definitions(remote)
        enabled = {tool.name for tool in definitions}
        server = Server("win-lan-mcp-bridge", version="1.4.0")

        @server.list_tools()
        async def list_tools() -> list[types.Tool]:
            return definitions

        @server.call_tool()
        async def call_tool(name: str, arguments: dict) -> types.CallToolResult:
            if name not in enabled:
                raise ValueError("Unknown tool.")
            return await remote.call_tool(name, arguments)

        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())
