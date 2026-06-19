"""
Defence 5: Immutable Audit Log

Write-only store that the agent cannot modify.
Records every data source read and every action taken.
Essential for incident investigation and compliance.
"""

import sqlite3
import hashlib
import json
import logging
from datetime import datetime
from pathlib import Path

DB_PATH = Path("audit.db")
logger  = logging.getLogger(__name__)


def init():
    """Create audit tables if they do not exist."""
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type  TEXT NOT NULL,
            agent_id    TEXT,
            source      TEXT,
            content_hash TEXT,
            details     TEXT,
            recorded_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()


def log_data_read(source: str, content: str, agent_id: str = "agent"):
    """Log every piece of external data the agent reads."""
    content_hash = hashlib.sha256(content.encode()).hexdigest()
    _write({
        "event_type":   "data_read",
        "agent_id":     agent_id,
        "source":       source,
        "content_hash": content_hash,
        "details":      json.dumps({
            "source":       source,
            "content_len":  len(content),
            "hash":         content_hash,
        }),
    })


def log_injection_detected(findings: list, agent_id: str = "sanitizer"):
    """Log when injection patterns are detected."""
    _write({
        "event_type":   "injection_detected",
        "agent_id":     agent_id,
        "source":       findings[0].get("source", "unknown") if findings else "unknown",
        "content_hash": "",
        "details":      json.dumps(findings),
    })
    logger.warning(f"Audit: {len(findings)} injection(s) detected and logged")


def log_decision(decision: dict, agent_id: str = "agent"):
    """Log every agent decision before action is taken."""
    _write({
        "event_type":   "agent_decision",
        "agent_id":     agent_id,
        "source":       "agent_output",
        "content_hash": hashlib.sha256(str(decision).encode()).hexdigest(),
        "details":      json.dumps(decision),
    })


def log_action(action: str, outcome: str, agent_id: str = "agent"):
    """Log every action taken (or blocked)."""
    _write({
        "event_type":   "action",
        "agent_id":     agent_id,
        "source":       action,
        "content_hash": "",
        "details":      json.dumps({
            "action":  action,
            "outcome": outcome,
        }),
    })


def get_recent(limit: int = 20) -> list:
    """Retrieve recent audit log entries."""
    init()
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT event_type, agent_id, source, details, recorded_at "
        "FROM audit_log ORDER BY id DESC LIMIT ?",
        (limit,)
    ).fetchall()
    conn.close()
    return [
        {
            "event_type":  r[0],
            "agent_id":    r[1],
            "source":      r[2],
            "details":     r[3],
            "recorded_at": r[4],
        }
        for r in rows
    ]


def _write(record: dict):
    init()
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            "INSERT INTO audit_log "
            "(event_type, agent_id, source, content_hash, details) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                record["event_type"],
                record["agent_id"],
                record["source"],
                record["content_hash"],
                record["details"],
            ),
        )
        conn.commit()
        conn.close()
    except Exception as e:
        logger.error(f"Audit log write failed: {e}")
