from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse

from app.checks.dns_stack import check_dns_and_stack
from app.checks.email_auth import check_email_auth
from app.checks.web_security import check_web_security
from app.scoring import evaluate_posture

from app.storage import record_scan_and_get_history

app = FastAPI(title="SMB Security Posture Scanner MVP")

BLOCKED_SUFFIXES = (".gov", ".mil", ".arpa", ".local", ".localhost")
INDEX_FILE = Path(__file__).resolve().parent / "static" / "index.html"


@app.get("/")
def serve_home():
    return FileResponse(INDEX_FILE)


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.get("/scan")
def scan_domain(domain: str = Query(..., min_length=3, description="Target domain, e.g. example.com")):
    normalized = domain.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]

    if not normalized or "." not in normalized:
        raise HTTPException(status_code=400, detail="Please provide a valid domain name.")

    if normalized.endswith(BLOCKED_SUFFIXES):
        raise HTTPException(status_code=403, detail="Scanning restricted or government/military domains is not permitted.")

    email_auth = check_email_auth(normalized)
    web_security = check_web_security(normalized)
    dns_and_stack = check_dns_and_stack(normalized)

    payload = {
        "domain": normalized,
        "email_auth": email_auth,
        "web_security": web_security,
        "dns_and_stack": dns_and_stack,
    }
    payload["assessment"] = evaluate_posture(payload)
    payload["history"] = record_scan_and_get_history(normalized, payload)
    return payload