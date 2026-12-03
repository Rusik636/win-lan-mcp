import httpx
import pytest
from anyio import run
from starlette.responses import Response

from win_lan_mcp.security import RequestGuard, ca_fingerprint, client_tls, issue_certificates


def test_guard_before_mcp_for_all_methods(settings, token):
    async def upstream(scope, receive, send):
        await Response(status_code=204)(scope, receive, send)

    async def exercise():
        app = RequestGuard(upstream, settings)
        transport = httpx.ASGITransport(app=app, client=("192.168.10.12", 51234))
        async with httpx.AsyncClient(transport=transport, base_url=settings.endpoint.url) as client:
            for method in ["GET", "POST", "DELETE", "OPTIONS"]:
                missing = await client.request(method, settings.endpoint.url)
                assert missing.status_code == 401
                assert missing.headers["WWW-Authenticate"].startswith("Bearer ")
                wrong = await client.request(method, settings.endpoint.url, headers={"Authorization": "Bearer " + "x" * 43})
                assert wrong.status_code == 401
                duplicate = await client.request(method, settings.endpoint.url, headers=[
                    ("Authorization", f"Bearer {token}"), ("Authorization", f"Bearer {token}")
                ])
                assert duplicate.status_code == 401
                valid = await client.request(method, settings.endpoint.url, headers={"Authorization": f"Bearer {token}"})
                assert valid.status_code == 204

    run(exercise)


def test_guard_rejects_bad_origin_host_scheme_and_peer(settings, token):
    async def upstream(scope, receive, send):
        await Response(status_code=204)(scope, receive, send)

    async def exercise():
        app = RequestGuard(upstream, settings)
        transport = httpx.ASGITransport(app=app, client=("192.168.10.12", 51234))
        headers = {"Authorization": f"Bearer {token}"}
        url = settings.endpoint.url
        async with httpx.AsyncClient(transport=transport) as client:
            for other in ({"Origin": "https://foreign.invalid"}, {"Origin": "null"}, {"Host": "foreign.invalid"}):
                result = await client.post(url, headers={**headers, **other})
                assert result.status_code == 403
            allowed = await client.post(url, headers={**headers, "Origin": f"https://{settings.endpoint.authority}"})
            assert allowed.status_code == 204
            assert (await client.post(url.replace("https:", "http:"), headers=headers)).status_code == 403
            assert (await client.post(url + "/", headers=headers)).status_code == 404

        outside = httpx.ASGITransport(app=app, client=("192.168.11.12", 51234))
        async with httpx.AsyncClient(transport=outside) as client:
            forged = await client.post(url, headers={**headers, "X-Forwarded-For": "192.168.10.12"})
            assert forged.status_code == 403

    run(exercise)


def test_ca_fingerprint_must_match(settings):
    ca, _, _ = issue_certificates(settings.endpoint)
    other_ca, _, _ = issue_certificates(settings.endpoint)
    with pytest.raises(ValueError, match="SHA-256|Отпечаток"):
        client_tls(ca, ca_fingerprint(other_ca))
    context = client_tls(ca, ca_fingerprint(ca))
    assert context.check_hostname
    assert len(context.get_ca_certs()) == 1
