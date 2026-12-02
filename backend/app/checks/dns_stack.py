import dns.exception
import dns.resolver
import httpx


def _normalize_domain(domain: str) -> str:
    return domain.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]


def _query_rrset(name: str, rdtype: str) -> list[str]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0
    try:
        answers = resolver.resolve(name, rdtype)
        return [rdata.to_text() for rdata in answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.DNSException):
        return []


def check_dns_hygiene(domain: str) -> dict:
    clean_domain = _normalize_domain(domain)
    caa_records = _query_rrset(clean_domain, "CAA")
    dnskey_records = _query_rrset(clean_domain, "DNSKEY")
    ds_records = _query_rrset(clean_domain, "DS")

    return {
        "caa": {
            "present": len(caa_records) > 0,
            "records": caa_records,
        },
        "dnssec": {
            "signed": len(dnskey_records) > 0 or len(ds_records) > 0,
            "has_dnskey": len(dnskey_records) > 0,
            "has_ds": len(ds_records) > 0,
        },
    }


def check_stack_fingerprint(domain: str, timeout: float = 4.0) -> dict:
    clean_domain = _normalize_domain(domain)
    mx_records = _query_rrset(clean_domain, "MX")

    server_header = None
    powered_by = None
    detected_tech = set()

    for mx in mx_records:
        mx_lower = mx.lower()
        if "google" in mx_lower or "aspmx" in mx_lower:
            detected_tech.add("Google Workspace (Mail)")
        elif "outlook" in mx_lower or "protection.outlook.com" in mx_lower:
            detected_tech.add("Microsoft 365 (Mail)")

    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(f"https://{clean_domain}")

        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        server_header = headers_lower.get("server")
        powered_by = headers_lower.get("x-powered-by")

        combined_headers = " ".join(f"{k}:{v}" for k, v in headers_lower.items()).lower()
        if "cloudflare" in combined_headers or (server_header and "cloudflare" in server_header.lower()):
            detected_tech.add("Cloudflare")
        if "x-vercel-id" in headers_lower or (server_header and "vercel" in server_header.lower()):
            detected_tech.add("Vercel")
        if "x-nf-request-id" in headers_lower or (server_header and "netlify" in server_header.lower()):
            detected_tech.add("Netlify")
        if "x-amz-cf-id" in headers_lower or (server_header and "cloudfront" in server_header.lower()):
            detected_tech.add("AWS CloudFront")
        if "nginx" in combined_headers:
            detected_tech.add("nginx")
        if "apache" in combined_headers:
            detected_tech.add("Apache")
    except Exception:
        pass

    return {
        "mx_records": mx_records,
        "server_header": server_header,
        "x_powered_by": powered_by,
        "detected_stack": sorted(detected_tech),
    }


def check_dns_and_stack(domain: str) -> dict:
    clean_domain = _normalize_domain(domain)
    return {
        "domain": clean_domain,
        "dns_hygiene": check_dns_hygiene(clean_domain),
        "stack_fingerprint": check_stack_fingerprint(clean_domain),
    }