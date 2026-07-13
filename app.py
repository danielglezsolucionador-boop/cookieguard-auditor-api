from __future__ import annotations

import asyncio
import hmac
import ipaddress
import os
import re
import socket
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Annotated, Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx
from fastapi import FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse


SERVICE_NAME = "CookieGuard Auditor API"
VERSION = "1.0.0"
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 128 * 1024
TOTAL_TIMEOUT_SECONDS = 10.0
USER_AGENT = "CookieGuardAuditor/1.0 (+https://rapidapi.com/cookieguard)"
VALUE_LENGTH_WARNING_THRESHOLD = 4096
LONG_LIVED_COOKIE_SECONDS = 400 * 24 * 60 * 60

ALLOWED_SCHEMES = frozenset({"http", "https"})
ALLOWED_PORTS = frozenset({80, 443})
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
VALID_SAMESITE_VALUES = {
    "lax": "Lax",
    "strict": "Strict",
    "none": "None",
}
BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
    }
)
BLOCKED_HOSTNAME_SUFFIXES = (".local", ".internal", ".localhost")
CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.169.253"),
        ipaddress.ip_address("100.100.100.200"),
    }
)
TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class URLValidationError(ValueError):
    """Raised when a URL is malformed or blocked by SSRF policy."""


class DNSResolutionError(URLValidationError):
    """Raised when a hostname cannot be resolved safely."""


@dataclass(frozen=True)
class ValidatedURL:
    original_url: str
    normalized_url: str
    hostname: str
    scheme: str
    port: int
    resolved_public_ips: tuple[str, ...]
    url_length: int


@dataclass(frozen=True)
class FetchResult:
    status_code: int
    http_version: str
    response_time_ms: int
    headers: dict[str, str]
    set_cookie_headers: list[str]
    downloaded_bytes: int
    truncated: bool


app = FastAPI(
    title=SERVICE_NAME,
    version=VERSION,
    description=(
        "Stateless Set-Cookie security auditor for public URLs, redirect chains, "
        "RapidAPI deployments, and Vercel serverless environments."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_tags=[
        {"name": "service", "description": "Public service metadata."},
        {"name": "audit", "description": "Commercial cookie audit endpoint."},
    ],
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET"],
    allow_headers=["*"],
)


@app.get("/", tags=["service"], summary="Service metadata")
async def root() -> dict[str, str]:
    return {
        "service": SERVICE_NAME,
        "status": "ok",
        "version": VERSION,
        "documentation": "/docs",
        "commercial_endpoint": "/v1/audit?url=https://example.com",
    }


@app.get("/health", tags=["service"], summary="Health check")
async def health() -> dict[str, str]:
    return {"status": "ok", "version": VERSION}


@app.get(
    "/v1/audit",
    tags=["audit"],
    summary="Audit Set-Cookie headers for a public URL",
    description=(
        "Audits Set-Cookie headers from the initial response, manual redirects, "
        "and final response without storing or exposing cookie values."
    ),
)
async def audit_endpoint(
    url: Annotated[
        str,
        Query(
            min_length=1,
            description="Public http or https URL to audit.",
            examples=["https://example.com"],
        ),
    ],
    x_rapidapi_proxy_secret: Annotated[
        str | None,
        Header(alias="X-RapidAPI-Proxy-Secret"),
    ] = None,
) -> JSONResponse:
    validate_rapidapi_proxy_secret(x_rapidapi_proxy_secret)

    try:
        async with asyncio.timeout(TOTAL_TIMEOUT_SECONDS):
            report = await build_cookie_audit_report(url)
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Audit timed out before the configured 10 second limit.",
        ) from exc
    except DNSResolutionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except URLValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Connection to the destination timed out.",
        ) from exc
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Could not connect to the destination URL.",
        ) from exc

    return JSONResponse(status_code=status.HTTP_200_OK, content=report)


def validate_rapidapi_proxy_secret(received_secret: str | None) -> None:
    configured_secret = os.getenv("RAPIDAPI_PROXY_SECRET")
    if not configured_secret:
        return

    if received_secret is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="RapidAPI proxy secret is required.",
        )

    if not hmac.compare_digest(received_secret, configured_secret):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid RapidAPI proxy secret.",
        )


async def build_cookie_audit_report(raw_url: str) -> dict[str, Any]:
    started_at = datetime.now(UTC)
    started = time.perf_counter()
    redirects: list[dict[str, Any]] = []
    cookies: list[dict[str, Any]] = []
    visited_urls: set[str] = set()
    total_downloaded_bytes = 0
    current_url = raw_url.strip()
    initial_validated: ValidatedURL | None = None

    async with create_http_client() as client:
        for hop_number in range(1, MAX_REDIRECTS + 2):
            validated = await validate_public_url(current_url)
            if initial_validated is None:
                initial_validated = validated

            if validated.normalized_url in visited_urls:
                raise URLValidationError("Redirect loop detected.")
            visited_urls.add(validated.normalized_url)

            result = await perform_http_request(client, validated.normalized_url)
            total_downloaded_bytes += result.downloaded_bytes
            redirect_hop = hop_number - 1
            cookies.extend(
                parse_set_cookie_headers(
                    result.set_cookie_headers,
                    source=validated,
                    status_code=result.status_code,
                    redirect_hop=redirect_hop,
                )
            )

            location_header = get_header(result.headers, "location")
            if result.status_code not in REDIRECT_STATUS_CODES:
                final_validated = validated
                final_result = result
                break

            if not location_header:
                raise URLValidationError("Redirect response is missing a Location header.")

            next_url = resolve_redirect_url(validated.normalized_url, location_header)
            next_validated = await validate_public_url(next_url)
            redirects.append(
                {
                    "hop_number": hop_number,
                    "requested_url": current_url,
                    "normalized_url": validated.normalized_url,
                    "hostname": validated.hostname,
                    "status_code": result.status_code,
                    "http_version": result.http_version,
                    "response_time_ms": result.response_time_ms,
                    "location_header": sanitize_url_for_output(location_header),
                    "next_url": next_validated.normalized_url,
                    "changed_domain": validated.hostname != next_validated.hostname,
                    "changed_scheme": validated.scheme != next_validated.scheme,
                    "is_cross_domain": validated.hostname != next_validated.hostname,
                    "set_cookie_count": len(result.set_cookie_headers),
                    "downloaded_bytes": result.downloaded_bytes,
                    "truncated": result.truncated,
                    "resolved_public_ips": list(validated.resolved_public_ips),
                }
            )

            if len(redirects) >= MAX_REDIRECTS:
                raise URLValidationError("Maximum redirect limit exceeded.")

            current_url = next_validated.normalized_url
        else:
            raise URLValidationError("Maximum redirect limit exceeded.")

    findings: list[dict[str, Any]] = []
    add_cookie_findings(findings, cookies, redirects)
    cookie_statistics = build_cookie_statistics(cookies)
    score_data = calculate_score(findings)
    elapsed_ms = round((time.perf_counter() - started) * 1000)
    completed_at = datetime.now(UTC)

    if initial_validated is None:
        initial_validated = final_validated

    return {
        "audit": {
            "service": SERVICE_NAME,
            "version": VERSION,
            "status": "completed",
            "requested_url": raw_url,
            "initial_url": initial_validated.normalized_url,
            "final_url": final_validated.normalized_url,
            "started_at": started_at.isoformat(),
            "completed_at": completed_at.isoformat(),
            "responses_analyzed": len(redirects) + 1,
            "redirects_followed": len(redirects),
        },
        "summary": {
            "score": score_data["score"],
            "grade": score_data["grade"],
            "risk_level": score_data["risk_level"],
            "total_cookies": cookie_statistics["total_cookies"],
            "secure_cookies": cookie_statistics["secure_cookies"],
            "insecure_cookies": cookie_statistics["insecure_cookies"],
            "session_cookies": cookie_statistics["session_cookies"],
            "persistent_cookies": cookie_statistics["persistent_cookies"],
            "total_findings": len(findings),
            "findings_by_severity": count_findings_by_severity(findings),
        },
        "redirects": redirects,
        "cookies": cookies,
        "cookie_statistics": cookie_statistics,
        "response_metadata": {
            "final_status_code": final_result.status_code,
            "final_http_version": final_result.http_version,
            "final_response_time_ms": final_result.response_time_ms,
            "total_time_ms": elapsed_ms,
            "total_downloaded_bytes": total_downloaded_bytes,
            "final_downloaded_bytes": final_result.downloaded_bytes,
            "final_response_truncated": final_result.truncated,
            "max_response_bytes_per_hop": MAX_RESPONSE_BYTES,
            "cookies_forwarded": False,
            "values_redacted": True,
        },
        "findings": findings,
        "limits": build_limits(),
        "privacy_notice": (
            "CookieGuard never returns real cookie values. Values are redacted as "
            "[REDACTED], only value lengths are reported, cookies are not stored, "
            "and received cookies are not forwarded to later requests."
        ),
        "disclaimer": (
            "CookieGuard Auditor API performs a best-effort static HTTP header audit "
            "from the API runtime. It does not identify authentication cookies without "
            "sufficient evidence and does not replace legal, privacy, or compliance advice."
        ),
    }


def create_http_client() -> httpx.AsyncClient:
    timeout = httpx.Timeout(connect=3.0, read=3.0, write=3.0, pool=1.0)
    limits = httpx.Limits(max_connections=20, max_keepalive_connections=5)
    return httpx.AsyncClient(
        follow_redirects=False,
        timeout=timeout,
        http2=True,
        limits=limits,
        cookies={},
        trust_env=False,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
    )


async def perform_http_request(client: httpx.AsyncClient, url: str) -> FetchResult:
    client.cookies.clear()
    start = time.perf_counter()
    downloaded_bytes = 0
    truncated = False

    async with client.stream("GET", url, follow_redirects=False) as response:
        async for chunk in response.aiter_bytes():
            remaining = MAX_RESPONSE_BYTES - downloaded_bytes
            if remaining <= 0:
                truncated = True
                break
            downloaded_bytes += min(len(chunk), remaining)
            if len(chunk) > remaining or downloaded_bytes >= MAX_RESPONSE_BYTES:
                truncated = True
                break

        result = FetchResult(
            status_code=response.status_code,
            http_version=response.http_version,
            response_time_ms=round((time.perf_counter() - start) * 1000),
            headers={key.lower(): value for key, value in response.headers.items()},
            set_cookie_headers=response.headers.get_list("set-cookie"),
            downloaded_bytes=downloaded_bytes,
            truncated=truncated,
        )

    client.cookies.clear()
    return result


async def validate_public_url(raw_url: str) -> ValidatedURL:
    if not raw_url or not raw_url.strip():
        raise URLValidationError("URL is required.")

    parsed = safe_urlsplit(raw_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError("Only http and https URLs are allowed.")

    if not parsed.netloc or parsed.hostname is None:
        raise URLValidationError("URL must include a hostname.")

    if parsed.username is not None or parsed.password is not None:
        raise URLValidationError("URLs with embedded credentials are not allowed.")

    hostname = normalize_hostname(parsed.hostname)
    if is_blocked_hostname(hostname):
        raise URLValidationError("Hostname is blocked by SSRF policy.")

    port = get_effective_port(parsed, scheme)
    if port not in ALLOWED_PORTS:
        raise URLValidationError("Only ports 80 and 443 are allowed.")

    direct_ip = parse_ip_address(hostname)
    if direct_ip is not None:
        ensure_public_ip(direct_ip)

    resolved_public_ips = await resolve_public_ips(hostname, port)
    normalized_url = normalize_url(parsed, hostname)

    return ValidatedURL(
        original_url=raw_url,
        normalized_url=normalized_url,
        hostname=hostname,
        scheme=scheme,
        port=port,
        resolved_public_ips=resolved_public_ips,
        url_length=len(normalized_url),
    )


def safe_urlsplit(raw_url: str):
    try:
        return urlsplit(raw_url)
    except ValueError as exc:
        raise URLValidationError("URL is invalid.") from exc


def normalize_hostname(hostname: str) -> str:
    clean_hostname = hostname.strip().strip(".").lower()
    if not clean_hostname:
        raise URLValidationError("URL must include a hostname.")

    if parse_ip_address(clean_hostname) is not None:
        return clean_hostname

    try:
        return clean_hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise URLValidationError("Hostname is invalid.") from exc


def get_effective_port(parsed: Any, scheme: str) -> int:
    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise URLValidationError("URL port is invalid.") from exc

    if explicit_port is not None:
        return explicit_port
    return 443 if scheme == "https" else 80


def normalize_url(parsed: Any, hostname: str) -> str:
    scheme = parsed.scheme.lower()
    port = get_effective_port(parsed, scheme)
    path = parsed.path or "/"
    query = normalize_query(parsed.query)
    netloc = f"[{hostname}]" if ":" in hostname and parse_ip_address(hostname) else hostname

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise URLValidationError("URL port is invalid.") from exc

    if explicit_port is not None:
        netloc = f"{netloc}:{port}"

    return urlunsplit((scheme, netloc, path, query, ""))


def normalize_query(query: str) -> str:
    if not query:
        return ""
    pairs = parse_qsl(query, keep_blank_values=True)
    return urlencode(pairs, doseq=True)


def parse_ip_address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def is_blocked_hostname(hostname: str) -> bool:
    if hostname in BLOCKED_HOSTNAMES:
        return True
    return hostname.endswith(BLOCKED_HOSTNAME_SUFFIXES)


async def resolve_public_ips(hostname: str, port: int) -> tuple[str, ...]:
    try:
        addrinfo = await asyncio.to_thread(
            socket.getaddrinfo,
            hostname,
            port,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise DNSResolutionError("Hostname could not be resolved.") from exc

    ips: set[str] = set()
    for item in addrinfo:
        sockaddr = item[4]
        if not sockaddr:
            continue
        ip = ipaddress.ip_address(sockaddr[0])
        ensure_public_ip(ip)
        ips.add(str(ip))

    if not ips:
        raise DNSResolutionError("Hostname did not resolve to any public IP address.")

    return tuple(sorted(ips))


def ensure_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ensure_public_ip(ip.ipv4_mapped)
        return

    if ip in CLOUD_METADATA_IPS or not ip.is_global:
        raise URLValidationError("Destination resolves to a non-public IP address.")


def resolve_redirect_url(base_url: str, location_header: str) -> str:
    return urljoin(base_url, location_header.strip())


def parse_set_cookie_headers(
    headers: list[str],
    *,
    source: ValidatedURL,
    status_code: int,
    redirect_hop: int,
) -> list[dict[str, Any]]:
    return [
        parse_set_cookie_header(
            header,
            source=source,
            status_code=status_code,
            redirect_hop=redirect_hop,
        )
        for header in headers
    ]


def parse_set_cookie_header(
    header: str,
    *,
    source: ValidatedURL,
    status_code: int,
    redirect_hop: int,
) -> dict[str, Any]:
    parts = split_cookie_header(header)
    parse_warnings: list[str] = []
    attributes: dict[str, str | None] = {}
    raw_attribute_names: list[str] = []
    seen_attributes: set[str] = set()

    if not parts or "=" not in parts[0]:
        parse_warnings.append("malformed_set_cookie")
        name = None
        value_length = 0
    else:
        raw_name, raw_value = parts[0].split("=", 1)
        name = sanitize_token(raw_name.strip(), limit=128)
        value = raw_value.strip()
        value_length = len(value)
        if not name or not TOKEN_RE.match(name):
            parse_warnings.append("invalid_cookie_name")

    for attribute in parts[1:]:
        if not attribute.strip():
            continue
        if "=" in attribute:
            raw_attr_name, raw_attr_value = attribute.split("=", 1)
            attr_value: str | None = raw_attr_value.strip()
        else:
            raw_attr_name = attribute
            attr_value = None

        attr_name = sanitize_token(raw_attr_name.strip(), limit=80)
        if not attr_name:
            parse_warnings.append("empty_attribute_name")
            continue

        attr_key = attr_name.lower()
        raw_attribute_names.append(attr_name)
        if attr_key in seen_attributes:
            parse_warnings.append(f"duplicate_attribute:{attr_key}")
        seen_attributes.add(attr_key)
        attributes[attr_key] = attr_value

    secure = "secure" in attributes
    http_only = "httponly" in attributes
    partitioned = "partitioned" in attributes
    same_site_raw = attributes.get("samesite")
    same_site = normalize_samesite(same_site_raw)
    if same_site_raw is not None and same_site is None:
        parse_warnings.append("unknown_samesite")

    domain = normalize_cookie_domain(attributes.get("domain"))
    path = sanitize_text(attributes.get("path"), limit=256)
    max_age, max_age_warning = parse_max_age(attributes.get("max-age"))
    if max_age_warning:
        parse_warnings.append(max_age_warning)

    expires = sanitize_text(attributes.get("expires"), limit=128)
    expires_datetime, expires_warning = parse_expires(expires)
    if expires_warning:
        parse_warnings.append(expires_warning)

    is_persistent = max_age is not None or expires is not None
    is_session = not is_persistent

    return {
        "name": name,
        "value_redacted": "[REDACTED]",
        "value_length": value_length,
        "secure": secure,
        "http_only": http_only,
        "same_site": same_site,
        "domain": domain,
        "path": path,
        "max_age": max_age,
        "expires": expires,
        "partitioned": partitioned,
        "priority": sanitize_text(attributes.get("priority"), limit=40),
        "host_prefix": bool(name and name.startswith("__Host-")),
        "secure_prefix": bool(name and name.startswith("__Secure-")),
        "source_url": source.normalized_url,
        "source_hostname": source.hostname,
        "source_scheme": source.scheme,
        "source_status_code": status_code,
        "redirect_hop": redirect_hop,
        "raw_attribute_names": raw_attribute_names,
        "parse_warnings": parse_warnings,
        "persistent": is_persistent,
        "session": is_session,
        "expires_valid": expires_datetime is not None if expires else None,
    }


def split_cookie_header(header: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    in_quote = False
    escape = False

    for char in header:
        if char == "\\" and in_quote and not escape:
            escape = True
            current.append(char)
            continue
        if char == '"' and not escape:
            in_quote = not in_quote
        if char == ";" and not in_quote:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
        escape = False

    parts.append("".join(current).strip())
    return parts


def sanitize_token(value: str | None, *, limit: int) -> str | None:
    if value is None:
        return None
    clean = value.strip()
    if not clean:
        return None
    return clean[:limit]


def sanitize_text(value: str | None, *, limit: int) -> str | None:
    if value is None:
        return None
    clean = value.strip()
    if not clean:
        return None
    return clean[:limit]


def normalize_cookie_domain(value: str | None) -> str | None:
    clean = sanitize_text(value, limit=253)
    if clean is None:
        return None
    return clean.lstrip(".").lower()


def normalize_samesite(value: str | None) -> str | None:
    if value is None:
        return None
    return VALID_SAMESITE_VALUES.get(value.strip().lower())


def parse_max_age(value: str | None) -> tuple[int | None, str | None]:
    if value is None:
        return None, None
    clean = value.strip()
    if not re.fullmatch(r"[+-]?\d+", clean):
        return None, "invalid_max_age"
    parsed = int(clean)
    if parsed < 0:
        return parsed, "negative_max_age"
    return parsed, None


def parse_expires(value: str | None) -> tuple[datetime | None, str | None]:
    if value is None:
        return None, None
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None, "invalid_expires"
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC), None


def add_cookie_findings(
    findings: list[dict[str, Any]],
    cookies: list[dict[str, Any]],
    redirects: list[dict[str, Any]],
) -> None:
    now = datetime.now(UTC)

    for cookie in cookies:
        evidence = cookie_evidence(cookie)

        if "malformed_set_cookie" in cookie["parse_warnings"]:
            add_finding(
                findings,
                severity="medium",
                code="MALFORMED_SET_COOKIE",
                title="Malformed Set-Cookie header",
                description="A Set-Cookie header could not be parsed into a valid cookie name and value.",
                recommendation="Emit a syntactically valid Set-Cookie header.",
                evidence=evidence,
            )
            continue

        if cookie["source_scheme"] == "https" and not cookie["secure"]:
            add_finding(
                findings,
                severity="high",
                code="COOKIE_SECURE_MISSING",
                title="Cookie missing Secure on HTTPS",
                description="A cookie was set from HTTPS without the Secure attribute.",
                recommendation="Add Secure so the cookie is only sent over HTTPS.",
                evidence=evidence,
            )

        if not cookie["http_only"]:
            add_finding(
                findings,
                severity="medium",
                code="COOKIE_HTTPONLY_MISSING",
                title="Cookie missing HttpOnly",
                description="A cookie was set without the HttpOnly attribute.",
                recommendation="Add HttpOnly when JavaScript access is not required.",
                evidence=evidence,
            )

        if cookie["same_site"] is None and not has_parse_warning(cookie, "unknown_samesite"):
            add_finding(
                findings,
                severity="medium",
                code="COOKIE_SAMESITE_MISSING",
                title="Cookie missing SameSite",
                description="A cookie was set without a SameSite attribute.",
                recommendation="Set SameSite=Lax, SameSite=Strict, or SameSite=None with Secure.",
                evidence=evidence,
            )

        if cookie["same_site"] == "None" and not cookie["secure"]:
            add_finding(
                findings,
                severity="high",
                code="COOKIE_SAMESITE_NONE_WITHOUT_SECURE",
                title="SameSite=None without Secure",
                description="A cookie uses SameSite=None without the Secure attribute.",
                recommendation="Pair SameSite=None with Secure.",
                evidence=evidence,
            )

        if has_parse_warning(cookie, "unknown_samesite"):
            add_finding(
                findings,
                severity="medium",
                code="COOKIE_SAMESITE_UNKNOWN",
                title="Unknown SameSite value",
                description="A cookie uses an unrecognized SameSite value.",
                recommendation="Use Lax, Strict, or None for SameSite.",
                evidence=evidence,
            )

        if cookie["source_scheme"] == "http":
            add_finding(
                findings,
                severity="high",
                code="COOKIE_SET_OVER_HTTP",
                title="Cookie set over HTTP",
                description="A cookie was set by a non-HTTPS response.",
                recommendation="Serve the cookie-setting response over HTTPS.",
                evidence=evidence,
            )

        if cookie["domain"]:
            if is_domain_too_broad(cookie["domain"]):
                add_finding(
                    findings,
                    severity="medium",
                    code="COOKIE_DOMAIN_TOO_BROAD",
                    title="Cookie domain appears overly broad",
                    description="A cookie Domain attribute is broad enough to deserve review.",
                    recommendation="Scope cookies to the narrowest practical domain.",
                    evidence=evidence,
                )

            if not domain_matches_hostname(cookie["domain"], cookie["source_hostname"]):
                add_finding(
                    findings,
                    severity="high",
                    code="COOKIE_DOMAIN_MISMATCH",
                    title="Cookie domain does not match hostname",
                    description="A cookie Domain attribute does not reasonably match its source hostname.",
                    recommendation="Set Domain only to a parent domain that domain-matches the source host.",
                    evidence=evidence,
                )

        if cookie["path"] == "/":
            add_finding(
                findings,
                severity="info",
                code="COOKIE_PATH_BROAD",
                title="Cookie path is broad",
                description="A cookie uses Path=/, making it available across the origin.",
                recommendation="Use the narrowest practical Path when broad scope is unnecessary.",
                evidence=evidence,
            )

        if has_parse_warning(cookie, "invalid_expires"):
            add_finding(
                findings,
                severity="medium",
                code="COOKIE_EXPIRATION_INVALID",
                title="Invalid Expires attribute",
                description="A cookie Expires attribute could not be parsed.",
                recommendation="Use a valid HTTP date for Expires.",
                evidence=evidence,
            )

        if has_parse_warning(cookie, "invalid_max_age"):
            add_finding(
                findings,
                severity="medium",
                code="COOKIE_MAX_AGE_INVALID",
                title="Invalid Max-Age attribute",
                description="A cookie Max-Age attribute is not a valid integer.",
                recommendation="Use an integer number of seconds for Max-Age.",
                evidence=evidence,
            )

        if has_parse_warning(cookie, "negative_max_age"):
            add_finding(
                findings,
                severity="info",
                code="COOKIE_MAX_AGE_NEGATIVE",
                title="Negative Max-Age attribute",
                description="A cookie uses a negative Max-Age value, which expires it immediately.",
                recommendation="Use negative Max-Age only when intentionally deleting a cookie.",
                evidence=evidence,
            )

        if cookie["session"]:
            add_finding(
                findings,
                severity="info",
                code="SESSION_COOKIE",
                title="Session cookie detected",
                description="A cookie has no Max-Age or Expires attribute.",
                recommendation="Confirm session behavior is intentional.",
                evidence=evidence,
            )
        elif is_long_lived_cookie(cookie, now):
            add_finding(
                findings,
                severity="low",
                code="COOKIE_LONG_LIVED",
                title="Long-lived persistent cookie",
                description="A persistent cookie appears to last longer than the configured review threshold.",
                recommendation="Use the shortest persistence period compatible with product requirements.",
                evidence=evidence,
            )

        if cookie["host_prefix"] and not host_prefix_is_valid(cookie):
            add_finding(
                findings,
                severity="high",
                code="HOST_PREFIX_REQUIREMENTS_FAILED",
                title="__Host- prefix requirements failed",
                description="A __Host- cookie must be Secure, omit Domain, and use Path=/.",
                recommendation="Set Secure, remove Domain, and set Path=/ for __Host- cookies.",
                evidence=evidence,
            )

        if cookie["host_prefix"] and not cookie["secure"]:
            add_finding(
                findings,
                severity="high",
                code="HOST_PREFIX_SECURE_MISSING",
                title="__Host- cookie missing Secure",
                description="A __Host- cookie was set without Secure.",
                recommendation="Add Secure to all __Host- cookies.",
                evidence=evidence,
            )

        if cookie["host_prefix"] and cookie["domain"]:
            add_finding(
                findings,
                severity="high",
                code="HOST_PREFIX_DOMAIN_PRESENT",
                title="__Host- cookie includes Domain",
                description="A __Host- cookie includes a Domain attribute.",
                recommendation="Remove Domain from __Host- cookies.",
                evidence=evidence,
            )

        if cookie["host_prefix"] and cookie["path"] != "/":
            add_finding(
                findings,
                severity="high",
                code="HOST_PREFIX_PATH_INVALID",
                title="__Host- cookie Path is not /",
                description="A __Host- cookie must use Path=/.",
                recommendation="Set Path=/ on __Host- cookies.",
                evidence=evidence,
            )

        if cookie["secure_prefix"] and not cookie["secure"]:
            add_finding(
                findings,
                severity="high",
                code="SECURE_PREFIX_REQUIREMENTS_FAILED",
                title="__Secure- prefix requirements failed",
                description="A __Secure- cookie was set without Secure.",
                recommendation="Add Secure to all __Secure- cookies.",
                evidence=evidence,
            )

        duplicate_attributes = [
            warning.split(":", 1)[1]
            for warning in cookie["parse_warnings"]
            if warning.startswith("duplicate_attribute:")
        ]
        if duplicate_attributes:
            add_finding(
                findings,
                severity="low",
                code="COOKIE_DUPLICATE_ATTRIBUTES",
                title="Duplicate cookie attributes",
                description="A Set-Cookie header repeats one or more attributes.",
                recommendation="Emit each cookie attribute at most once.",
                evidence={**evidence, "duplicate_attributes": sorted(set(duplicate_attributes))},
            )

        if cookie["value_length"] > VALUE_LENGTH_WARNING_THRESHOLD:
            add_finding(
                findings,
                severity="medium",
                code="COOKIE_VALUE_EXCESSIVE_LENGTH",
                title="Cookie value is excessively long",
                description="A cookie value exceeds the configured length warning threshold.",
                recommendation="Keep cookie values compact and avoid storing bulky data in cookies.",
                evidence={
                    **evidence,
                    "value_length": cookie["value_length"],
                    "threshold": VALUE_LENGTH_WARNING_THRESHOLD,
                },
            )

    add_duplicate_cookie_findings(findings, cookies)

    if any(cookie["redirect_hop"] < len(redirects) for cookie in cookies):
        add_finding(
            findings,
            severity="info",
            code="COOKIE_SET_DURING_REDIRECT",
            title="Cookies set during redirects",
            description="At least one cookie was set by a redirect response.",
            recommendation="Confirm redirect-set cookies are necessary and scoped correctly.",
            evidence={
                "redirect_cookie_count": sum(
                    1 for cookie in cookies if cookie["redirect_hop"] < len(redirects)
                )
            },
        )


def add_duplicate_cookie_findings(
    findings: list[dict[str, Any]], cookies: list[dict[str, Any]]
) -> None:
    by_name: dict[str, list[dict[str, Any]]] = {}
    for cookie in cookies:
        if cookie["name"]:
            by_name.setdefault(cookie["name"], []).append(cookie)

    duplicate_names = sorted(name for name, items in by_name.items() if len(items) > 1)
    if duplicate_names:
        add_finding(
            findings,
            severity="medium",
            code="DUPLICATE_COOKIE_NAME",
            title="Duplicate cookie name",
            description="The same cookie name appears more than once in the audited responses.",
            recommendation="Review duplicate cookie names and consolidate where possible.",
            evidence={"cookie_names": duplicate_names[:20]},
        )

    scoped_duplicates: list[dict[str, Any]] = []
    for name, items in by_name.items():
        scopes = {(item["domain"], item["path"]) for item in items}
        if len(items) > 1 and len(scopes) > 1:
            scoped_duplicates.append(
                {
                    "name": name,
                    "scopes": [
                        {"domain": domain, "path": path}
                        for domain, path in sorted(scopes, key=lambda value: str(value))
                    ],
                }
            )

    if scoped_duplicates:
        add_finding(
            findings,
            severity="medium",
            code="DUPLICATE_COOKIE_SCOPE",
            title="Duplicate cookie name with different scope",
            description="A cookie name appears with different Domain or Path attributes.",
            recommendation="Avoid ambiguous duplicate cookie scopes unless intentionally layered.",
            evidence={"cookies": scoped_duplicates[:20]},
        )


def cookie_evidence(cookie: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": cookie["name"],
        "source_hostname": cookie["source_hostname"],
        "source_scheme": cookie["source_scheme"],
        "source_status_code": cookie["source_status_code"],
        "redirect_hop": cookie["redirect_hop"],
        "domain": cookie["domain"],
        "path": cookie["path"],
        "raw_attribute_names": cookie["raw_attribute_names"],
    }


def has_parse_warning(cookie: dict[str, Any], warning: str) -> bool:
    return warning in cookie["parse_warnings"]


def domain_matches_hostname(domain: str, hostname: str) -> bool:
    return hostname == domain or hostname.endswith(f".{domain}")


def is_domain_too_broad(domain: str) -> bool:
    labels = [label for label in domain.split(".") if label]
    return len(labels) < 2 or any(len(label) == 0 for label in labels)


def host_prefix_is_valid(cookie: dict[str, Any]) -> bool:
    return bool(cookie["secure"] and cookie["domain"] is None and cookie["path"] == "/")


def is_long_lived_cookie(cookie: dict[str, Any], now: datetime) -> bool:
    max_age = cookie.get("max_age")
    if isinstance(max_age, int) and max_age > LONG_LIVED_COOKIE_SECONDS:
        return True

    expires = cookie.get("expires")
    expires_datetime, warning = parse_expires(expires)
    if warning or expires_datetime is None:
        return False
    return (expires_datetime - now).total_seconds() > LONG_LIVED_COOKIE_SECONDS


def build_cookie_statistics(cookies: list[dict[str, Any]]) -> dict[str, Any]:
    malformed = sum(
        1 for cookie in cookies if "malformed_set_cookie" in cookie["parse_warnings"]
    )
    duplicate_names = sorted(
        {
            cookie["name"]
            for cookie in cookies
            if cookie["name"]
            and sum(1 for other in cookies if other["name"] == cookie["name"]) > 1
        }
    )
    return {
        "total_cookies": len(cookies),
        "secure_cookies": sum(1 for cookie in cookies if cookie["secure"]),
        "insecure_cookies": sum(1 for cookie in cookies if not cookie["secure"]),
        "http_only_cookies": sum(1 for cookie in cookies if cookie["http_only"]),
        "without_http_only": sum(1 for cookie in cookies if not cookie["http_only"]),
        "same_site_cookies": sum(1 for cookie in cookies if cookie["same_site"] is not None),
        "without_same_site": sum(1 for cookie in cookies if cookie["same_site"] is None),
        "session_cookies": sum(1 for cookie in cookies if cookie["session"]),
        "persistent_cookies": sum(1 for cookie in cookies if cookie["persistent"]),
        "cookies_set_over_http": sum(
            1 for cookie in cookies if cookie["source_scheme"] == "http"
        ),
        "cookies_set_during_redirects": sum(
            1 for cookie in cookies if cookie["redirect_hop"] > 0
        ),
        "malformed_cookie_headers": malformed,
        "excessive_value_length_cookies": sum(
            1 for cookie in cookies if cookie["value_length"] > VALUE_LENGTH_WARNING_THRESHOLD
        ),
        "duplicate_cookie_names": duplicate_names,
    }


def add_finding(
    findings: list[dict[str, Any]],
    *,
    severity: str,
    code: str,
    title: str,
    description: str,
    recommendation: str,
    evidence: dict[str, Any] | None = None,
) -> None:
    finding: dict[str, Any] = {
        "severity": severity,
        "code": code,
        "title": title,
        "description": description,
        "recommendation": recommendation,
    }
    if evidence is not None:
        finding["evidence"] = evidence
    findings.append(finding)


def calculate_score(findings: list[dict[str, Any]]) -> dict[str, Any]:
    weights = {
        "critical": 40,
        "high": 18,
        "medium": 8,
        "low": 3,
        "info": 1,
    }
    penalty = sum(weights.get(finding["severity"], 0) for finding in findings)
    score = max(0, 100 - penalty)

    if score >= 95:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    severities = {finding["severity"] for finding in findings}
    if "critical" in severities or score < 40:
        risk_level = "critical"
    elif "high" in severities or score < 70:
        risk_level = "high"
    elif "medium" in severities or score < 90:
        risk_level = "medium"
    else:
        risk_level = "low"

    return {"score": score, "grade": grade, "risk_level": risk_level}


def count_findings_by_severity(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        counts[finding["severity"]] += 1
    return counts


def build_limits() -> dict[str, Any]:
    return {
        "max_redirects": MAX_REDIRECTS,
        "max_total_timeout_seconds": int(TOTAL_TIMEOUT_SECONDS),
        "max_response_bytes_per_hop": MAX_RESPONSE_BYTES,
        "allowed_schemes": sorted(ALLOWED_SCHEMES),
        "allowed_ports": sorted(ALLOWED_PORTS),
        "follow_redirects": False,
        "cookies_forwarded": False,
        "cookie_values_returned": False,
        "persistent_storage": False,
    }


def get_header(headers: dict[str, str], name: str) -> str | None:
    return headers.get(name.lower())


def sanitize_url_for_output(value: str) -> str:
    parsed = safe_urlsplit(value)
    if parsed.username is None and parsed.password is None:
        return value[:2048]

    hostname = parsed.hostname or ""
    netloc = hostname
    if parsed.port is not None:
        netloc = f"{netloc}:{parsed.port}"
    return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))[
        :2048
    ]
