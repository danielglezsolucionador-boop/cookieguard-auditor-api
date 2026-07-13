# CookieGuard Auditor API

CookieGuard Auditor API is a production-ready FastAPI service that audits `Set-Cookie` headers from a public URL, its manual redirect chain, and the final response. It is built for security tooling, SaaS monitoring, technical compliance checks, QA workflows, and RapidAPI monetization.

The API is stateless, does not store cookies, does not forward cookies between requests, and never returns real cookie values. Values are always redacted as `[REDACTED]`; only value length is reported.

Version: `1.0.0`

## Endpoint

```text
GET /v1/audit?url=https://example.com
```

Query parameter:

| Name | Required | Description |
| --- | --- | --- |
| `url` | yes | Public `http` or `https` URL to audit |

Example:

```bash
curl "https://your-domain.vercel.app/v1/audit?url=https://example.com"
```

RapidAPI example:

```bash
curl "https://your-rapidapi-host/v1/audit?url=https://example.com" \
  -H "X-RapidAPI-Proxy-Secret: your-secret"
```

## Public Endpoints

```text
GET /
GET /health
```

`/` returns service metadata. `/health` returns status and version. Both remain public even when RapidAPI protection is enabled.

## Example JSON

```json
{
  "audit": {
    "service": "CookieGuard Auditor API",
    "version": "1.0.0",
    "status": "completed",
    "requested_url": "https://example.com",
    "initial_url": "https://example.com/",
    "final_url": "https://example.com/",
    "started_at": "2026-07-13T00:00:00+00:00",
    "completed_at": "2026-07-13T00:00:00.100000+00:00",
    "responses_analyzed": 1,
    "redirects_followed": 0
  },
  "summary": {
    "score": 92,
    "grade": "A",
    "risk_level": "medium",
    "total_cookies": 1,
    "secure_cookies": 1,
    "insecure_cookies": 0,
    "session_cookies": 1,
    "persistent_cookies": 0,
    "total_findings": 1,
    "findings_by_severity": {
      "critical": 0,
      "high": 0,
      "medium": 1,
      "low": 0,
      "info": 0
    }
  },
  "redirects": [],
  "cookies": [
    {
      "name": "session_id",
      "value_redacted": "[REDACTED]",
      "value_length": 32,
      "secure": true,
      "http_only": true,
      "same_site": "Lax",
      "domain": null,
      "path": "/",
      "max_age": null,
      "expires": null,
      "partitioned": false,
      "priority": null,
      "host_prefix": false,
      "secure_prefix": false,
      "source_url": "https://example.com/",
      "source_hostname": "example.com",
      "source_scheme": "https",
      "source_status_code": 200,
      "redirect_hop": 0,
      "raw_attribute_names": ["Secure", "HttpOnly", "SameSite", "Path"],
      "parse_warnings": [],
      "persistent": false,
      "session": true,
      "expires_valid": null
    }
  ],
  "cookie_statistics": {
    "total_cookies": 1,
    "secure_cookies": 1,
    "insecure_cookies": 0,
    "http_only_cookies": 1,
    "without_http_only": 0,
    "same_site_cookies": 1,
    "without_same_site": 0,
    "session_cookies": 1,
    "persistent_cookies": 0,
    "cookies_set_over_http": 0,
    "cookies_set_during_redirects": 0,
    "malformed_cookie_headers": 0,
    "excessive_value_length_cookies": 0,
    "duplicate_cookie_names": []
  },
  "response_metadata": {
    "final_status_code": 200,
    "final_http_version": "HTTP/2",
    "final_response_time_ms": 100,
    "total_time_ms": 110,
    "total_downloaded_bytes": 512,
    "final_downloaded_bytes": 512,
    "final_response_truncated": false,
    "max_response_bytes_per_hop": 131072,
    "cookies_forwarded": false,
    "values_redacted": true
  },
  "findings": [],
  "limits": {
    "max_redirects": 5,
    "max_total_timeout_seconds": 10,
    "max_response_bytes_per_hop": 131072,
    "allowed_schemes": ["http", "https"],
    "allowed_ports": [80, 443],
    "follow_redirects": false,
    "cookies_forwarded": false,
    "cookie_values_returned": false,
    "persistent_storage": false
  },
  "privacy_notice": "CookieGuard never returns real cookie values. Values are redacted as [REDACTED], only value lengths are reported, cookies are not stored, and received cookies are not forwarded to later requests.",
  "disclaimer": "CookieGuard Auditor API performs a best-effort static HTTP header audit from the API runtime. It does not identify authentication cookies without sufficient evidence and does not replace legal, privacy, or compliance advice."
}
```

## Cookie Attributes Analyzed

For each `Set-Cookie` header, CookieGuard reports:

- Cookie name
- Redacted value marker
- Value length
- `Secure`
- `HttpOnly`
- `SameSite`
- `Domain`
- `Path`
- `Max-Age`
- `Expires`
- `Partitioned`
- `Priority`
- `__Host-` prefix detection
- `__Secure-` prefix detection
- Source URL, hostname, scheme, status code, and redirect hop
- Raw attribute names
- Parse warnings

Real cookie values are never returned.

## Findings

CookieGuard detects:

- Missing `Secure` on HTTPS
- Missing `HttpOnly`
- Missing `SameSite`
- `SameSite=None` without `Secure`
- Unknown `SameSite`
- Cookies set over HTTP
- Broad or mismatched `Domain`
- Broad `Path=/`
- Long-lived persistent cookies
- Invalid `Expires`
- Invalid or negative `Max-Age`
- Session cookies
- Duplicate cookie names
- Duplicate names with different `Domain` or `Path`
- Invalid `__Host-` or `__Secure-` prefix usage
- Cookies set during redirects
- Malformed `Set-Cookie`
- Duplicate attributes
- Excessively long cookie values

Stable finding codes include:

- `COOKIE_SECURE_MISSING`
- `COOKIE_HTTPONLY_MISSING`
- `COOKIE_SAMESITE_MISSING`
- `COOKIE_SAMESITE_NONE_WITHOUT_SECURE`
- `COOKIE_SET_OVER_HTTP`
- `COOKIE_DOMAIN_TOO_BROAD`
- `COOKIE_DOMAIN_MISMATCH`
- `COOKIE_EXPIRATION_INVALID`
- `COOKIE_MAX_AGE_INVALID`
- `HOST_PREFIX_REQUIREMENTS_FAILED`
- `SECURE_PREFIX_REQUIREMENTS_FAILED`
- `DUPLICATE_COOKIE_NAME`
- `COOKIE_VALUE_EXCESSIVE_LENGTH`
- `MALFORMED_SET_COOKIE`

## HTTP Status Codes

| Code | Meaning |
| --- | --- |
| `200` | Audit completed |
| `400` | URL is invalid, blocked, or redirect validation failed |
| `403` | RapidAPI proxy secret is missing or invalid |
| `422` | Required query parameter validation failed |
| `502` | Destination connection failed |
| `504` | Audit or destination request timed out |

## Privacy

CookieGuard is designed to minimize sensitive data exposure:

- Never returns real cookie values
- Reports only value length
- Does not store cookies
- Does not forward cookies between requests
- Does not use persistent storage
- Does not include unsanitized response headers
- Does not log cookie values
- Does not use databases, Redis, paid APIs, or AI services

## SSRF Protection

Before the initial request and before every redirect, CookieGuard:

- Allows only `http` and `https`
- Allows only ports `80` and `443`
- Rejects embedded credentials
- Rejects `localhost`, `.local`, `.internal`, `.localhost`, `metadata`, and `metadata.google.internal`
- Resolves hostnames with `socket.getaddrinfo`
- Requires every resolved IP to be globally routable
- Blocks private, reserved, link-local, loopback, multicast, unspecified, and cloud metadata IPs
- Revalidates every redirect target
- Limits redirects to 5
- Enforces a 10 second total timeout
- Reads at most 128 KB per response
- Uses manual redirects with `follow_redirects=False`
- Uses a dedicated User-Agent

## Limits

- Maximum redirects: `5`
- Maximum total timeout: `10` seconds
- Maximum response read per hop: `128 KB`
- Allowed schemes: `http`, `https`
- Allowed ports: `80`, `443`
- Cookie values returned: never
- Cookie forwarding: disabled
- Persistent storage: none

## Local Development

Use Python 3.12 or newer.

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app:app --reload
```

Run tests:

```bash
python -m pytest
```

## RapidAPI Publishing

Set this environment variable in production:

```bash
RAPIDAPI_PROXY_SECRET=your-secret-value
```

Configure RapidAPI to send:

```text
X-RapidAPI-Proxy-Secret: your-secret-value
```

If `RAPIDAPI_PROXY_SECRET` is unset, `/v1/audit` remains open for local development. If it is set, `/v1/audit` requires the matching header. `/` and `/health` stay public.

## Vercel Deployment

This project uses a Vercel-compatible Python ASGI entrypoint:

```python
app = FastAPI(...)
```

Deploy steps:

1. Push the project to GitHub.
2. Import it in Vercel.
3. Use Python 3.12 or newer.
4. Add `RAPIDAPI_PROXY_SECRET` in Vercel environment variables.
5. Deploy.

No `vercel.json` is required for this single FastAPI app layout.

Vercel Python runtime reference: <https://vercel.com/docs/functions/runtimes/python>

## Responsible Use

Use this API only for public URLs you own, monitor, test, or are authorized to inspect. CookieGuard provides technical observations from HTTP headers and should not be presented as legal, privacy, or compliance certification.

## Limitations

- Does not execute JavaScript
- Does not inspect browser-created cookies
- Does not infer authentication purpose without evidence
- Does not store or replay cookies
- Does not scan private networks
- Results can vary by CDN, geography, redirects, headers, and runtime network location
