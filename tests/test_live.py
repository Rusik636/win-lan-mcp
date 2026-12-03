import asyncio
import base64
import json
import os
import socket
import ssl
import sys
from ipaddress import IPv4Network
from pathlib import Path
from threading import Event
from uuid import uuid4

import httpx
import pytest
import uvicorn
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from PIL import Image
from zeroconf import IPVersion
from zeroconf.asyncio import AsyncZeroconf

from win_lan_mcp import operations, project_files
from win_lan_mcp.capture import jpeg
from win_lan_mcp.client import connect, tool_definitions
from win_lan_mcp.discovery import advertisement, discover
from win_lan_mcp.operations import LocalActions, make_tool_server
from win_lan_mcp.security import ca_fingerprint, client_tls, issue_certificates, token_digest
from win_lan_mcp.server import create_app
from win_lan_mcp.settings import (
    CERT_FILENAME,
    KEY_FILENAME,
    Endpoint,
    Pairing,
    PublicConnection,
    ServerSettings,
    save_json,
)


def test_live_mdns_tls_http_and_stdio_bridge(tmp_path, token, monkeypatch):
    address = os.environ.get("WIN_LAN_MCP_TEST_IP")
    if not address:
        pytest.skip("Set WIN_LAN_MCP_TEST_IP to a local RFC 1918 IPv4 to test real mDNS and TLS")

    test_image = base64.b64encode(jpeg(Image.new("RGB", (72, 48), "white"))).decode("ascii")

    def approved_image(mode, console, stopping):
        assert mode == "window"
        return types.CallToolResult(content=[types.ImageContent(type="image", mimeType="image/jpeg", data=test_image)])

    monkeypatch.setattr(operations, "capture_screen", approved_image)

    mdns_interface = os.environ.get("WIN_LAN_MCP_TEST_MDNS_IP", "127.0.0.1")

    async def exercise(listener):
        listener.bind((address, 0))
        endpoint = Endpoint(server_id=uuid4(), address=address, port=listener.getsockname()[1])
        settings = ServerSettings(
            endpoint=endpoint,
            network=IPv4Network(f"{address}/31", strict=False),
            token_sha256=token_digest(token),
            enabled_apps=(),
        )
        ca_pem, cert, key = issue_certificates(endpoint)
        (tmp_path / CERT_FILENAME).write_bytes(cert)
        (tmp_path / KEY_FILENAME).write_bytes(key)
        pairing = Pairing(
            connection=PublicConnection(endpoint=endpoint, ca_pem=ca_pem),
            ca_sha256=ca_fingerprint(ca_pem),
            token=token,
        )
        class LockedConsole:
            def available(self):
                return False

        console = LockedConsole()
        root = tmp_path.resolve() / "project"
        root.mkdir()
        apps = LocalActions(console, (), Event(), project_dir=root)
        app = create_app(settings, make_tool_server(apps, tmp_path), announce=False, project_files=True)
        server = uvicorn.Server(uvicorn.Config(
            app, host=address, port=endpoint.port, proxy_headers=False, ws="none",
            ssl_certfile=str(tmp_path / CERT_FILENAME), ssl_keyfile=str(tmp_path / KEY_FILENAME),
            access_log=False, log_level="warning",
        ))
        info = advertisement(endpoint)
        async with AsyncZeroconf(interfaces=[mdns_interface], ip_version=IPVersion.V4Only) as mdns:
            await (await mdns.async_register_service(info))
            task = asyncio.create_task(server.serve(sockets=[listener]))
            try:
                async with asyncio.timeout(10):
                    while not server.started:
                        if task.done():
                            await task
                            pytest.fail("Server failed to start")
                        await asyncio.sleep(0.02)

                assert await discover(1.5, mdns_interface, expected=endpoint) == [endpoint]
                false_port = endpoint.model_copy(update={"port": endpoint.port - 1})
                assert await discover(1.0, mdns_interface, expected=false_port) == []
                async with connect(pairing, direct=False, seconds=1.5, interface=mdns_interface) as session:
                    assert len(await tool_definitions(session)) == 7
                    assert (await session.call_tool("system_info")).structuredContent["architecture"]
                    assert (await session.call_tool("resource_status")).structuredContent["memory"]["total_bytes"] > 0

                context = client_tls(ca_pem, pairing.ca_sha256)
                other_ca, _, _ = issue_certificates(endpoint)
                wrong_ca = client_tls(other_ca, ca_fingerprint(other_ca))
                async with httpx.AsyncClient(verify=wrong_ca, trust_env=False) as client:
                    with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                        await client.get(endpoint.url)
                with pytest.raises(ssl.SSLCertVerificationError):
                    await asyncio.open_connection(address, endpoint.port, ssl=context, server_hostname="wrong.invalid")
                async with httpx.AsyncClient(verify=context, trust_env=False) as client:
                    assert (await client.post(endpoint.url)).status_code == 401
                    assert (await client.post(endpoint.url, headers={"Authorization": "Bearer " + "z" * 43})).status_code == 401

                file = tmp_path / "pairing.json"
                save_json(file, pairing)
                if os.name == "posix":
                    assert file.stat().st_mode & 0o777 == 0o600
                options = ["--pairing", str(file), "--interface", mdns_interface]
                check = await asyncio.create_subprocess_exec(
                    sys.executable, "-m", "win_lan_mcp", "check", "--seconds", "1.5", *options,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                )
                out, errors = await check.communicate()
                assert check.returncode == 0, errors.decode()
                assert json.loads(out)["connected"] == endpoint.url

                command = StdioServerParameters(
                    command=sys.executable,
                    args=["-m", "win_lan_mcp", "bridge", *options],
                    cwd=str(Path.cwd()),
                )
                async with stdio_client(command) as (read, write):
                    async with ClientSession(read, write) as agent:
                        await agent.initialize()
                        assert len(await tool_definitions(agent)) == 7
                        denied = await agent.call_tool("run_command", {"shell": "cmd", "command": "ver"})
                        assert denied.structuredContent == {"status": "denied"}
                        monkeypatch.setattr(console, "available", lambda: True)
                        monkeypatch.setattr(project_files, "review_change", lambda *args: True)
                        content = "данные\r\n" * 3000
                        result = await agent.call_tool("write_project_file", {"path": "test.txt", "content": content})
                        assert result.structuredContent["status"] == "created"
                        assert (root / "test.txt").read_bytes() == content.encode()
                        screenshot = await agent.call_tool("capture_screen", {"mode": "window"})
                        assert not screenshot.isError
                        assert screenshot.content[0].mimeType == "image/jpeg"
                        assert screenshot.content[0].data == test_image
                        response = await agent.call_tool("list_applications")
                        assert response.structuredContent == {"applications": []}
                        assert (await agent.call_tool("launch_application", {"app_id": "notepad"})).structuredContent == {
                            "status": "not_allowed"
                        }
            finally:
                server.should_exit = True
                await task
                await (await mdns.async_unregister_service(info))

        assert await discover(1.0, mdns_interface, expected=endpoint) == []

    async def bounded_exercise():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            async with asyncio.timeout(45):
                await exercise(listener)

    asyncio.run(bounded_exercise())
