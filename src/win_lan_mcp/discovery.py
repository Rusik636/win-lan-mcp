import asyncio
from contextlib import asynccontextmanager
from ipaddress import IPv4Address
from uuid import UUID

from pydantic import ValidationError
from zeroconf import IPVersion, InterfaceChoice, ServiceInfo, ServiceStateChange
from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf

from .settings import MCP_PATH, SERVICE_TYPE, Endpoint

PROPERTIES = {b"v": b"1", b"transport": b"https", b"path": MCP_PATH.encode("ascii")}


def service_name(server_id: UUID) -> str:
    return f"winlan-{server_id}.{SERVICE_TYPE}"


def advertisement(endpoint: Endpoint) -> ServiceInfo:
    return ServiceInfo(
        SERVICE_TYPE,
        service_name(endpoint.server_id),
        port=endpoint.port,
        addresses=[endpoint.address.packed],
        properties={**PROPERTIES, b"id": str(endpoint.server_id).encode("ascii")},
        server=f"winlan-{endpoint.server_id}.local.",
        host_ttl=60,
        other_ttl=60,
    )


@asynccontextmanager
async def advertise(endpoint: Endpoint):
    zeroconf = AsyncZeroconf(interfaces=[str(endpoint.address)], ip_version=IPVersion.V4Only)
    try:
        info = advertisement(endpoint)
        announcement = await zeroconf.async_register_service(info, strict=True)
        try:
            await announcement
            yield
        finally:
            goodbye = await zeroconf.async_unregister_service(info)
            await goodbye
    finally:
        await zeroconf.async_close()


def endpoints_from(info: ServiceInfo) -> list[Endpoint]:
    properties = info.properties
    if info.type != SERVICE_TYPE or any(properties.get(key) != value for key, value in PROPERTIES.items()):
        return []
    try:
        raw_id = properties.get(b"id")
        if not raw_id:
            return []
        server_id = UUID(raw_id.decode("ascii"))
        if info.name.lower() != service_name(server_id):
            return []
    except ValueError:
        return []
    endpoints = []
    for address in info.addresses_by_version(IPVersion.V4Only):
        try:
            endpoints.append(Endpoint(server_id=server_id, address=IPv4Address(address), port=info.port))
        except ValidationError:
            continue
    return endpoints


async def discover(
    seconds: float = 3.0, interface: str | None = None, expected: Endpoint | None = None
) -> list[Endpoint]:
    interfaces = [interface] if interface else InterfaceChoice.All
    zeroconf = AsyncZeroconf(interfaces=interfaces, ip_version=IPVersion.V4Only)
    browser = None
    names: set[str] = set()
    expected_name = service_name(expected.server_id) if expected else None

    def on_service_state_change(zeroconf, service_type, name, state_change):
        if expected_name and name.lower() != expected_name:
            return
        if state_change is ServiceStateChange.Removed:
            names.discard(name)
        elif len(names) < 128:
            names.add(name)

    async def resolve(name: str) -> list[Endpoint]:
        info = AsyncServiceInfo(SERVICE_TYPE, name)
        if await info.async_request(zeroconf.zeroconf, timeout=1000):
            return endpoints_from(info)
        return []

    try:
        browser = AsyncServiceBrowser(zeroconf.zeroconf, [SERVICE_TYPE], handlers=[on_service_state_change])
        await asyncio.sleep(seconds)
        results = await asyncio.gather(*(resolve(name) for name in sorted(names)))
    finally:
        if browser is not None:
            await browser.async_cancel()
        await zeroconf.async_close()

    found = {endpoint for result in results for endpoint in result}
    if expected is not None:
        return [expected] if expected in found else []
    return sorted(found, key=lambda endpoint: (str(endpoint.server_id), int(endpoint.address), endpoint.port))
