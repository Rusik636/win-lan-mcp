import hashlib
import hmac
import secrets
import ssl
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from starlette.responses import PlainTextResponse

from .settings import CERT_FILENAME, KEY_FILENAME, MCP_PATH, TOKEN, Endpoint, ServerSettings


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def issue_certificates(endpoint: Endpoint) -> tuple[str, bytes, bytes]:
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Win LAN MCP {endpoint.server_id}")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, str(endpoint.address))]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(endpoint.address)]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    return (
        ca.public_bytes(pem).decode("ascii"),
        leaf.public_bytes(pem),
        leaf_key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    )


def ca_fingerprint(ca_pem: str) -> str:
    (ca,) = x509.load_pem_x509_certificates(ca_pem.encode("ascii"))
    return ca.fingerprint(hashes.SHA256()).hex()


def client_tls(ca_pem: str, expected_fingerprint: str) -> ssl.SSLContext:
    if not hmac.compare_digest(ca_fingerprint(ca_pem), expected_fingerprint):
        raise ValueError("Отпечаток CA не совпадает. Сверьте его с консолью Windows.")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=ca_pem)
    return context


def check_server_certificate(directory: Path, endpoint: Endpoint, ca_pem: str) -> None:
    leaf = x509.load_pem_x509_certificate((directory / CERT_FILENAME).read_bytes())
    ca = x509.load_pem_x509_certificate(ca_pem.encode("ascii"))
    leaf.verify_directly_issued_by(ca)
    addresses = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if addresses.get_values_for_type(x509.IPAddress) != [endpoint.address]:
        raise ValueError("IPv4-адрес отличается от записанного в сертификате.")
    now = datetime.now(timezone.utc)
    if not leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc:
        raise ValueError("Сертификат сервера ещё не действует или истёк.")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / CERT_FILENAME, directory / KEY_FILENAME)


class RequestGuard:
    def __init__(self, app, settings: ServerSettings):
        self.app = app
        self.settings = settings

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            response = self.reject_request(scope)
            if response is not None:
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)

    def reject_request(self, scope) -> PlainTextResponse | None:
        if scope["scheme"] != "https":
            return PlainTextResponse("HTTPS required", status_code=403)
        if scope["path"] != MCP_PATH:
            return PlainTextResponse("Not found", status_code=404)
        peer = scope.get("client")
        if peer is None or ip_address(peer[0]) not in self.settings.network:
            return PlainTextResponse("Outside configured subnet", status_code=403)

        def header_values(name: bytes) -> list[bytes]:
            return [value for key, value in scope["headers"] if key == name]

        authority = self.settings.endpoint.authority.encode("ascii")
        if header_values(b"host") != [authority]:
            return PlainTextResponse("Invalid Host", status_code=403)
        if header_values(b"origin") not in ([], [b"https://" + authority]):
            return PlainTextResponse("Invalid Origin", status_code=403)

        authentication = header_values(b"authorization")
        if len(authentication) == 1:
            scheme, separator, token = authentication[0].partition(b" ")
            text = token.decode("ascii", errors="replace")
            if scheme.lower() == b"bearer" and separator and TOKEN.fullmatch(text):
                if hmac.compare_digest(token_digest(text), self.settings.token_sha256):
                    return None
        return PlainTextResponse(
            "Authentication required",
            status_code=401,
            headers={"WWW-Authenticate": 'Bearer realm="win-lan-mcp"', "Cache-Control": "no-store"},
        )
