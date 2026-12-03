from uuid import UUID

import pytest

from win_lan_mcp.security import generate_token, token_digest
from win_lan_mcp.settings import Endpoint, ServerSettings


@pytest.fixture
def token():
    return generate_token()


@pytest.fixture
def settings(token):
    return ServerSettings(
        endpoint=Endpoint(server_id=UUID(int=1), address="192.168.10.8", port=8443),
        network="192.168.10.0/24",
        token_sha256=token_digest(token),
    )
