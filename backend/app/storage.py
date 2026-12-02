import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import sys
from pathlib import Path


def _default_db_path() -> Path:
    if getattr(sys, "frozen", False):
        base_dir = Path(sys.executable).resolve().parent
        return base_dir / "data" / "scans.db"
    return Path(__file__).resolve().parent.parent / "data" / "scans.db"


DEFAULT_DB_PATH = _default_db_path()

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "scans.db"


def _connect(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            scanned_at TEXT NOT NULL,
            score INTEGER NOT NULL,
            grade TEXT NOT NULL,
            payload_json TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_domain_id ON scans (domain, id DESC)")
    conn.commit()
    return conn


def record_scan_and_get_history(
    domain: str,
    payload: dict,
    db_path: Path = DEFAULT_DB_PATH,
    history_limit: int = 5,
) -> dict:
    assessment = payload.get("assessment", {})
    score = int(assessment.get("score", 0))
    grade = str(assessment.get("grade", "F"))
    scanned_at = datetime.now(timezone.utc).isoformat()

    with _connect(db_path) as conn:
        prior_rows = conn.execute(
            """
            SELECT id, scanned_at, score, grade
            FROM scans
            WHERE domain = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (domain, history_limit),
        ).fetchall()

        conn.execute(
            """
            INSERT INTO scans (domain, scanned_at, score, grade, payload_json)
            VALUES (?, ?, ?, ?, ?)
            """,
            (domain, scanned_at, score, grade, json.dumps(payload)),
        )
        conn.commit()

    previous = dict(prior_rows[0]) if prior_rows else None
    score_delta = (score - previous["score"]) if previous is not None else None

    return {
        "scanned_at": scanned_at,
        "previous_scan": previous,
        "score_delta": score_delta,
        "recent_scans": [dict(r) for r in prior_rows],
    }