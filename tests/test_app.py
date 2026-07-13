from __future__ import annotations

import socket
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app as cookieguard_app


class DummyAsyncClient:
    async def __aenter__(self) -> "DummyAsyncClient":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None


def fake_getaddrinfo(host: str, port: int, *args: Any, **kwargs: Any) -> Iterable[Any]:
    blocked_ips = {
        "127.0.0.1": "127.0.0.1",
        "192.168.1.1": "192.168.1.1",
        "::1": "::1",
    }
    ip = blocked_ips.get(host, "93.184.216.34")
    return [
        (
            socket.AF_INET6 if ":" in ip else socket.AF_INET,
            socket.SOCK_STREAM,
            6,
            "",
            (ip, port, 0, 0) if ":" in ip else (ip, port),
        )
    ]


def make_result(
    cookies: list[str] | None = None,
    *,
    status_code: int = 200,
    location: str | None = None,
) -> cookieguard_app.FetchResult:
    headers = {"content-type": "text/html"}
    if location is not None:
        headers["location"] = location
    return cookieguard_app.FetchResult(
        status_code=status_code,
        http_version="HTTP/2",
        response_time_ms=12,
        headers=headers,
        set_cookie_headers=cookies or [],
        downloaded_bytes=64,
        truncated=False,
    )


def patch_responses(
    monkeypatch: pytest.MonkeyPatch,
    responses: dict[str, cookieguard_app.FetchResult],
) -> None:
    async def fake_request(
        client: DummyAsyncClient, url: str
    ) -> cookieguard_app.FetchResult:
        return responses[url]

    monkeypatch.setattr(cookieguard_app, "perform_http_request", fake_request)


@pytest.fixture(autouse=True)
def clear_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RAPIDAPI_PROXY_SECRET", raising=False)


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setattr(cookieguard_app.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(cookieguard_app, "create_http_client", lambda: DummyAsyncClient())
    return TestClient(cookieguard_app.app)


def codes(body: dict[str, Any]) -> set[str]:
    return {finding["code"] for finding in body["findings"]}


def audit_cookie(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    set_cookie: str,
    *,
    url: str = "https://example.com/",
) -> dict[str, Any]:
    patch_responses(monkeypatch, {url: make_result([set_cookie])})
    response = client.get("/v1/audit", params={"url": url})
    assert response.status_code == 200
    return response.json()


def test_root(client: TestClient) -> None:
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["service"] == cookieguard_app.SERVICE_NAME


def test_health(client: TestClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": cookieguard_app.VERSION}


def test_no_cookies(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    patch_responses(monkeypatch, {"https://example.com/": make_result()})

    response = client.get("/v1/audit", params={"url": "https://example.com/"})

    assert response.status_code == 200
    body = response.json()
    assert body["summary"]["total_cookies"] == 0
    assert body["cookies"] == []


def test_secure_cookie(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = audit_cookie(
        client,
        monkeypatch,
        "__Host-session=secret; Secure; HttpOnly; SameSite=Lax; Path=/",
    )

    assert body["cookies"][0]["secure"] is True
    assert "COOKIE_SECURE_MISSING" not in codes(body)


def test_cookie_missing_secure(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = audit_cookie(
        client, monkeypatch, "sid=secret; HttpOnly; SameSite=Lax; Path=/"
    )

    assert "COOKIE_SECURE_MISSING" in codes(body)


def test_cookie_missing_http_only(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = audit_cookie(client, monkeypatch, "sid=secret; Secure; SameSite=Lax; Path=/")

    assert "COOKIE_HTTPONLY_MISSING" in codes(body)


def test_cookie_missing_samesite(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = audit_cookie(client, monkeypatch, "sid=secret; Secure; HttpOnly; Path=/")

    assert "COOKIE_SAMESITE_MISSING" in codes(body)


def test_samesite_none_without_secure(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = audit_cookie(
        client, monkeypatch, "sid=secret; HttpOnly; SameSite=None; Path=/"
    )

    assert "COOKIE_SAMESITE_NONE_WITHOUT_SECURE" in codes(body)


def test_valid_host_prefix(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = audit_cookie(
        client,
        monkeypatch,
        "__Host-session=secret; Secure; HttpOnly; SameSite=Lax; Path=/",
    )

    assert body["cookies"][0]["host_prefix"] is True
    assert "HOST_PREFIX_REQUIREMENTS_FAILED" not in codes(body)


def test_invalid_host_prefix(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = audit_cookie(
        client,
        monkeypatch,
        "__Host-session=secret; HttpOnly; SameSite=Lax; Domain=example.com; Path=/app",
    )

    finding_codes = codes(body)
    assert "HOST_PREFIX_REQUIREMENTS_FAILED" in finding_codes
    assert "HOST_PREFIX_SECURE_MISSING" in finding_codes
    assert "HOST_PREFIX_DOMAIN_PRESENT" in finding_codes
    assert "HOST_PREFIX_PATH_INVALID" in finding_codes


def test_valid_secure_prefix(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = audit_cookie(
        client,
        monkeypatch,
        "__Secure-id=secret; Secure; HttpOnly; SameSite=Lax; Path=/",
    )

    assert body["cookies"][0]["secure_prefix"] is True
    assert "SECURE_PREFIX_REQUIREMENTS_FAILED" not in codes(body)


def test_invalid_secure_prefix(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = audit_cookie(
        client, monkeypatch, "__Secure-id=secret; HttpOnly; SameSite=Lax; Path=/"
    )

    assert "SECURE_PREFIX_REQUIREMENTS_FAILED" in codes(body)


def test_expires_with_comma(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = audit_cookie(
        client,
        monkeypatch,
        "sid=secret; Secure; HttpOnly; SameSite=Lax; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Path=/",
    )

    assert body["cookies"][0]["expires"] == "Wed, 21 Oct 2037 07:28:00 GMT"
    assert "COOKIE_EXPIRATION_INVALID" not in codes(body)


def test_multiple_set_cookie_headers(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    patch_responses(
        monkeypatch,
        {
            "https://example.com/": make_result(
                [
                    "a=one; Secure; HttpOnly; SameSite=Lax",
                    "b=two; Secure; HttpOnly; SameSite=Strict",
                ]
            )
        },
    )

    response = client.get("/v1/audit", params={"url": "https://example.com/"})

    assert response.status_code == 200
    assert response.json()["summary"]["total_cookies"] == 2


def test_duplicate_cookie(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    patch_responses(
        monkeypatch,
        {
            "https://example.com/": make_result(
                [
                    "sid=one; Secure; HttpOnly; SameSite=Lax; Path=/",
                    "sid=two; Secure; HttpOnly; SameSite=Lax; Path=/app",
                ]
            )
        },
    )

    response = client.get("/v1/audit", params={"url": "https://example.com/"})
    body = response.json()

    assert response.status_code == 200
    assert "DUPLICATE_COOKIE_NAME" in codes(body)
    assert "DUPLICATE_COOKIE_SCOPE" in codes(body)


def test_value_redacted(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = audit_cookie(
        client,
        monkeypatch,
        "sid=super-secret-value; Secure; HttpOnly; SameSite=Lax",
    )

    assert body["cookies"][0]["value_redacted"] == "[REDACTED]"
    assert body["cookies"][0]["value_length"] == len("super-secret-value")


def test_value_never_visible(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    secret_value = "do-not-leak-this-cookie-value"
    patch_responses(
        monkeypatch,
        {
            "https://example.com/": make_result(
                [f"sid={secret_value}; Secure; HttpOnly; SameSite=Lax"]
            )
        },
    )

    response = client.get("/v1/audit", params={"url": "https://example.com/"})

    assert response.status_code == 200
    assert secret_value not in response.text
    assert "[REDACTED]" in response.text


def test_redirect_with_cookies(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    patch_responses(
        monkeypatch,
        {
            "https://example.com/start": make_result(
                ["redir=secret; Secure; HttpOnly; SameSite=Lax"],
                status_code=302,
                location="/final",
            ),
            "https://example.com/final": make_result(
                ["final=secret; Secure; HttpOnly; SameSite=Lax"]
            ),
        },
    )

    response = client.get("/v1/audit", params={"url": "https://example.com/start"})
    body = response.json()

    assert response.status_code == 200
    assert len(body["redirects"]) == 1
    assert body["summary"]["total_cookies"] == 2
    assert "COOKIE_SET_DURING_REDIRECT" in codes(body)


def test_localhost_is_rejected(client: TestClient) -> None:
    response = client.get("/v1/audit", params={"url": "http://localhost/"})

    assert response.status_code == 400


def test_private_ip_is_rejected(client: TestClient) -> None:
    response = client.get("/v1/audit", params={"url": "http://192.168.1.1/"})

    assert response.status_code == 400


def test_disallowed_port_is_rejected(client: TestClient) -> None:
    response = client.get("/v1/audit", params={"url": "https://example.com:8080/"})

    assert response.status_code == 400


def test_redirect_to_internal_network_rejected(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    patch_responses(
        monkeypatch,
        {
            "https://example.com/start": make_result(
                status_code=302, location="http://192.168.1.1/private"
            )
        },
    )

    response = client.get("/v1/audit", params={"url": "https://example.com/start"})

    assert response.status_code == 400


def test_rapidapi_secret_correct(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "expected")
    patch_responses(monkeypatch, {"https://example.com/": make_result()})

    response = client.get(
        "/v1/audit",
        params={"url": "https://example.com/"},
        headers={"X-RapidAPI-Proxy-Secret": "expected"},
    )

    assert response.status_code == 200


def test_rapidapi_secret_missing(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "expected")

    response = client.get("/v1/audit", params={"url": "https://example.com/"})

    assert response.status_code == 403


def test_rapidapi_secret_incorrect(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "expected")

    response = client.get(
        "/v1/audit",
        params={"url": "https://example.com/"},
        headers={"X-RapidAPI-Proxy-Secret": "wrong"},
    )

    assert response.status_code == 403


def test_timeout(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    async def timeout_request(
        client: DummyAsyncClient, url: str
    ) -> cookieguard_app.FetchResult:
        raise httpx.TimeoutException("timeout")

    monkeypatch.setattr(cookieguard_app, "perform_http_request", timeout_request)

    response = client.get("/v1/audit", params={"url": "https://example.com/"})

    assert response.status_code == 504
