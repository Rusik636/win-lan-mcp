import ipaddress
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, IPvAnyNetwork, model_validator

MCP_PATH = "/mcp"
SERVICE_TYPE = "_winlanmcp._tcp.local."
DEFAULT_PORT = 8443
PAIRING_FILENAME = "pairing.json"
CONFIG_FILENAME = "configuration.json"
CONNECTION_FILENAME = "connection.json"
CERT_FILENAME = "server-cert.pem"
KEY_FILENAME = "server-key.pem"
APPLICATIONS = {
    "notepad": ("Блокнот", "notepad.exe"),
    "calculator": ("Калькулятор", "calc.exe"),
}
PRIVATE_RANGES = tuple(
    ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
SHA256_HEX = r"^[a-f0-9]{64}$"


def is_private_ipv4(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return isinstance(address, ipaddress.IPv4Address) and any(
        address in network for network in PRIVATE_RANGES
    )


class Endpoint(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: UUID
    address: IPvAnyAddress
    port: Annotated[int, Field(strict=True, ge=1024, le=65535)] = DEFAULT_PORT

    @model_validator(mode="after")
    def check_address(self):
        if not is_private_ipv4(self.address):
            raise ValueError("Требуется частный IPv4-адрес (RFC 1918).")
        return self

    @property
    def authority(self) -> str:
        return f"{self.address}:{self.port}"

    @property
    def url(self) -> str:
        return f"https://{self.authority}{MCP_PATH}"


class ServerSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    endpoint: Endpoint
    network: IPvAnyNetwork
    enabled_apps: tuple[str, ...] = ("notepad", "calculator")
    token_sha256: Annotated[str, Field(pattern=SHA256_HEX)]

    @model_validator(mode="after")
    def check_values(self):
        if not isinstance(self.network, ipaddress.IPv4Network) or not any(
            self.network.subnet_of(private) for private in PRIVATE_RANGES
        ):
            raise ValueError("Укажите фактическую частную IPv4-подсеть в формате CIDR.")
        address = self.endpoint.address
        reserved = (self.network.network_address, self.network.broadcast_address)
        if address not in self.network or (self.network.prefixlen < 31 and address in reserved):
            raise ValueError("Адрес сервера должен быть адресом узла в указанной подсети.")
        if self.network.prefixlen == 32:
            raise ValueError("Подсеть должна включать адреса Windows и Mac.")
        if not set(self.enabled_apps) <= APPLICATIONS.keys():
            raise ValueError("В enabled_apps есть неизвестный идентификатор приложения.")
        if len(set(self.enabled_apps)) != len(self.enabled_apps):
            raise ValueError("В enabled_apps есть дубликаты.")
        return self


class PublicConnection(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    endpoint: Endpoint
    ca_pem: str


class Pairing(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    connection: PublicConnection
    ca_sha256: Annotated[str, Field(pattern=SHA256_HEX)]
    token: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{43}$", repr=False)]


def server_dir() -> Path:
    return Path(os.environ["LOCALAPPDATA"]) / "WinLanMCP"


def pairing_path() -> Path:
    return Path.home() / "Library" / "Application Support" / "WinLanMCP" / PAIRING_FILENAME


def save_json(path: Path, model: BaseModel) -> None:
    with tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", dir=path.parent, delete=False
    ) as file:
        temporary = Path(file.name)
        try:
            file.write(model.model_dump_json(indent=2) + "\n")
            file.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
