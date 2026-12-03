from uuid import uuid4

import pytest
from zeroconf import ServiceInfo

from win_lan_mcp.discovery import PROPERTIES, advertisement, endpoints_from
from win_lan_mcp.settings import MCP_PATH, SERVICE_TYPE


def test_advertisement_is_public_and_round_trips(settings, token):
    endpoint = settings.endpoint
    info = advertisement(endpoint)
    assert info.type == SERVICE_TYPE
    assert info.properties == {**PROPERTIES, b"id": str(endpoint.server_id).encode("ascii")}
    assert info.properties[b"path"] == MCP_PATH.encode("ascii")
    assert token.encode("ascii") not in info.text
    assert settings.token_sha256.encode("ascii") not in info.text
    assert endpoints_from(info) == [endpoint]


@pytest.mark.parametrize("change", ["path", "transport", "id", "public_ip", "loopback", "port"])
def test_invalid_records_are_ignored(settings, change):
    info = advertisement(settings.endpoint)
    properties = dict(info.properties)
    addresses = info.parsed_addresses()
    port = info.port
    if change == "path":
        properties[b"path"] = b"//another-host.local/mcp"
    elif change == "transport":
        properties[b"transport"] = b"http"
    elif change == "id":
        properties[b"id"] = str(uuid4()).encode("ascii")
    elif change == "public_ip":
        addresses = ["8.8.8.8"]
    elif change == "loopback":
        addresses = ["127.0.0.1"]
    elif change == "port":
        port = 443
    record = ServiceInfo(info.type, info.name, parsed_addresses=addresses, port=port, properties=properties)
    assert endpoints_from(record) == []
