import socket
import ssl
from datetime import datetime, timezone

import httpx

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
)


def _normalize_domain(domain: str) -> str:
    return domain.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]


def check_tls(domain: str, timeout: float = 4.0) -> dict:
    clean_domain = _normalize_domain(domain)
    context = ssl.create_default_context()

    try:
        with socket.create_connection((clean_domain, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()

        not_after_raw = cert.get("notAfter") if cert else None
        expires_at = None
        days_remaining = None
        is_expired = None

        if not_after_raw:
            exp_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            now_dt = datetime.now(timezone.utc)
            expires_at = exp_dt.isoformat()
            days_remaining = (exp_dt - now_dt).days
            is_expired = days_remaining < 0

        subject_cn = None
        if cert:
            for rdn in cert.get("subject", ()):
                for key, val in rdn:
                    if key == "commonName":
                        subject_cn = val

        return {
            "reachable": True,
            "tls_version": tls_version,
            "subject_cn": subject_cn,
            "expires_at": expires_at,
            "days_remaining": days_remaining,
            "expired": is_expired,
        }
    except Exception as exc:
        return {
            "reachable": False,
            "error": str(exc),
        }


def check_http_headers(domain: str, timeout: float = 5.0) -> dict:
    clean_domain = _normalize_domain(domain)
    url = f"https://{clean_domain}"

    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            response = client.get(url)

        lower_headers = {k.lower(): v for k, v in response.headers.items()}
        present = {}
        missing = []

        for header in SECURITY_HEADERS:
            if header in lower_headers:
                present[header] = lower_headers[header]
            else:
                missing.append(header)

        return {
            "reachable": True,
            "final_url": str(response.url),
            "status_code": response.status_code,
            "present_headers": present,
            "missing_headers": missing,
        }
    except Exception as exc:
        return {
            "reachable": False,
            "url_attempted": url,
            "error": str(exc),
        }


def check_web_security(domain: str) -> dict:
    clean_domain = _normalize_domain(domain)
    return {
        "domain": clean_domain,
        "tls": check_tls(clean_domain),
        "http_headers": check_http_headers(clean_domain),
    }