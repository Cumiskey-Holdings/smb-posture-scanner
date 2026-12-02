from app.scoring import evaluate_posture


def test_strong_posture_gets_high_score_and_no_findings():
    sample = {
        "email_auth": {
            "spf": {"found": True, "records": ["v=spf1 -all"]},
            "dmarc": {"found": True, "records": ["v=DMARC1; p=reject; rua=mailto:sec@example.com"]},
            "dkim": {"found_count": 1, "found": [{"selector": "google"}]},
        },
        "web_security": {
            "tls": {"reachable": True, "expired": False, "days_remaining": 60},
            "http_headers": {
                "present_headers": {
                    "strict-transport-security": "max-age=31536000",
                    "content-security-policy": "default-src 'self'",
                    "x-content-type-options": "nosniff",
                    "x-frame-options": "DENY",
                    "referrer-policy": "strict-origin-when-cross-origin",
                }
            },
        },
        "dns_and_stack": {
            "dns_hygiene": {
                "caa": {"present": True, "records": ["0 issue \"letsencrypt.org\""]},
                "dnssec": {"signed": True},
            }
        },
    }

    result = evaluate_posture(sample)
    assert result["score"] == 100
    assert result["grade"] == "A"
    assert result["findings"] == []


def test_weak_posture_flags_missing_controls():
    sample = {
        "email_auth": {
            "spf": {"found": False, "records": []},
            "dmarc": {"found": False, "records": []},
            "dkim": {"found_count": 0, "found": []},
        },
        "web_security": {
            "tls": {"reachable": False},
            "http_headers": {"present_headers": {}},
        },
        "dns_and_stack": {
            "dns_hygiene": {
                "caa": {"present": False, "records": []},
                "dnssec": {"signed": False},
            }
        },
    }

    result = evaluate_posture(sample)
    assert result["score"] == 0
    assert result["grade"] == "F"
    assert len(result["findings"]) >= 5