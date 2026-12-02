CORE_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
)


def _grade_from_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def evaluate_posture(scan_result: dict) -> dict:
    email_auth = scan_result.get("email_auth", {})
    web_sec = scan_result.get("web_security", {})
    dns_stack = scan_result.get("dns_and_stack", {})

    spf = email_auth.get("spf", {})
    dmarc = email_auth.get("dmarc", {})
    dkim = email_auth.get("dkim", {})
    tls = web_sec.get("tls", {})
    headers = web_sec.get("http_headers", {})
    dns_hygiene = dns_stack.get("dns_hygiene", {})
    caa = dns_hygiene.get("caa", {})
    dnssec = dns_hygiene.get("dnssec", {})

    score = 0
    findings = []

    # 1. SPF (15 pts)
    if spf.get("found"):
        score += 15
    else:
        findings.append({
            "category": "Email Authentication",
            "severity": "high",
            "title": "Missing SPF Record",
            "summary": "Your domain does not publish an SPF record listing which servers are allowed to send email on its behalf.",
            "remediation": "Publish a TXT record starting with 'v=spf1' that lists your legitimate mail senders and ends with '-all' or '~all'.",
        })

    # 2. DMARC (20 pts total: 10 for presence, 10 for quarantine/reject)
    dmarc_records = dmarc.get("records", [])
    dmarc_text = " ".join(dmarc_records).lower()
    if dmarc.get("found"):
        score += 10
        has_enforce = "p=reject" in dmarc_text or "p=quarantine" in dmarc_text
        if has_enforce:
            score += 10
        else:
            findings.append({
                "category": "Email Authentication",
                "severity": "medium",
                "title": "DMARC Set to Monitoring Only (p=none)",
                "summary": "DMARC is present, but a policy of 'p=none' only reports spoofing attempts rather than blocking or quarantining them.",
                "remediation": "After reviewing aggregate reports, gradually move your _dmarc TXT policy from p=none to p=quarantine or p=reject.",
            })
    else:
        findings.append({
            "category": "Email Authentication",
            "severity": "high",
            "title": "Missing DMARC Policy",
            "summary": "Without a DMARC record, receiving mail servers have no clear instruction on how to handle messages that fail SPF or DKIM.",
            "remediation": "Add a TXT record at '_dmarc.<yourdomain>' starting with 'v=DMARC1; p=none; rua=mailto:...' and ramp up enforcement.",
        })

    # 3. DKIM (5 pts)
    if dkim.get("found_count", 0) > 0:
        score += 5
    else:
        findings.append({
            "category": "Email Authentication",
            "severity": "medium",
            "title": "No Common DKIM Selector Detected",
            "summary": "No DKIM public key was found under common selectors, or your email provider uses a custom selector name.",
            "remediation": "Enable DKIM signing in your email/marketing platforms and verify the published '_domainkey' TXT record.",
        })

    # 4. TLS / HTTPS (15 pts)
    tls_ok = bool(tls.get("reachable")) and not bool(tls.get("expired"))
    days_left = tls.get("days_remaining")
    if tls_ok:
        score += 15
        if isinstance(days_left, int) and days_left <= 14:
            findings.append({
                "category": "Web & TLS Security",
                "severity": "medium",
                "title": "TLS Certificate Expiring Soon",
                "summary": f"Your HTTPS certificate expires in {days_left} days.",
                "remediation": "Confirm automatic certificate renewal is working so your website does not experience an outage.",
            })
    else:
        findings.append({
            "category": "Web & TLS Security",
            "severity": "high",
            "title": "HTTPS / TLS Certificate Issue",
            "summary": "Your website could not establish a valid, non-expired TLS connection over port 443.",
            "remediation": "Ensure HTTPS is enabled with a valid, non-expired SSL/TLS certificate from a trusted Certificate Authority.",
        })

    # 5. HTTP Security Headers (25 pts -> 5 pts each)
    present_headers = headers.get("present_headers", {})
    missing_headers = [h for h in CORE_HEADERS if h not in present_headers]
    present_count = len(CORE_HEADERS) - len(missing_headers)
    score += present_count * 5

    if missing_headers:
        findings.append({
            "category": "Web & TLS Security",
            "severity": "low" if len(missing_headers) <= 2 else "medium",
            "title": "Missing Recommended HTTP Security Headers",
            "summary": f"Missing headers: {', '.join(missing_headers)}. These headers help browsers enforce HTTPS and harden against clickjacking or MIME-sniffing.",
            "remediation": "Configure your web server, reverse proxy, or CDN to include missing security headers such as Strict-Transport-Security and X-Content-Type-Options.",
        })

    # 6. CAA (10 pts)
    if caa.get("present"):
        score += 10
    else:
        findings.append({
            "category": "DNS Hygiene",
            "severity": "low",
            "title": "No CAA DNS Record Found",
            "summary": "A Certification Authority Authorization (CAA) record was not found to restrict which CAs can issue SSL/TLS certificates for your domain.",
            "remediation": "Add a CAA record on your root domain specifying the Certificate Authorities your organization authorizes.",
        })

    # 7. DNSSEC (10 pts)
    if dnssec.get("signed"):
        score += 10
    else:
        findings.append({
            "category": "DNS Hygiene",
            "severity": "low",
            "title": "DNSSEC Not Detected",
            "summary": "DNSSEC signing records were not detected, leaving DNS responses without cryptographic origin validation.",
            "remediation": "Enable DNSSEC in your domain registrar and DNS host if supported by your setup.",
        })

    score = max(0, min(100, score))
    return {
        "score": score,
        "grade": _grade_from_score(score),
        "findings": findings,
    }