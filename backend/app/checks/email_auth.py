import dns.exception
import dns.resolver


def _query_txt(name: str) -> list[str]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0
    try:
        answers = resolver.resolve(name, "TXT")
        records = []
        for rdata in answers:
            # TXT records can be split into multiple strings
            joined = "".join(part.decode("utf-8", errors="ignore") for part in rdata.strings)
            records.append(joined)
        return records
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.DNSException):
        return []


def check_email_auth(domain: str) -> dict:
    clean_domain = domain.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]

    # 1. SPF check on root domain
    root_txt = _query_txt(clean_domain)
    spf_records = [r for r in root_txt if r.lower().startswith("v=spf1")]

    # 2. DMARC check on _dmarc subdomain
    dmarc_records = _query_txt(f"_dmarc.{clean_domain}")
    dmarc_parsed = [r for r in dmarc_records if "v=dmarc1" in r.lower()]

    return {
        "domain": clean_domain,
        "spf": {
            "found": len(spf_records) > 0,
            "records": spf_records,
        },
        "dmarc": {
            "found": len(dmarc_parsed) > 0,
            "records": dmarc_parsed,
        },
    }