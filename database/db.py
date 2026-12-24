"""SQLite layer. New columns are added by migration, so old history stays safe."""
import json
import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "mailshield.db")
DB_PATH = os.path.abspath(DB_PATH)

# Migration: (column, definition)
EXTRA_COLUMNS = [
    ("reply_to", "TEXT DEFAULT ''"),
    ("details", "TEXT DEFAULT ''"),
]


def _conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _conn() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT,
                subject TEXT,
                content TEXT,
                result TEXT,
                risk_score INTEGER,
                reasons TEXT,
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )"""
        )
        existing = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
        for name, definition in EXTRA_COLUMNS:
            if name not in existing:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {name} {definition}")


def save_scan(sender, subject, content, result, risk_score, reasons,
              reply_to="", details=None):
    with _conn() as conn:
        cur = conn.execute(
            """INSERT INTO scans
               (sender, subject, content, result, risk_score, reasons, reply_to, details)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (sender, subject, content, result, int(risk_score), reasons,
             reply_to or "", json.dumps(details or {})),
        )
        return cur.lastrowid


def _row_to_dict(row):
    if row is None:
        return None
    d = dict(row)
    try:
        d["details"] = json.loads(d.get("details") or "{}")
    except ValueError:
        d["details"] = {}
    return d


def get_scan(scan_id):
    with _conn() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return _row_to_dict(row)


def get_all_scans(limit=None):
    sql = "SELECT * FROM scans ORDER BY id DESC"
    if limit:
        sql += f" LIMIT {int(limit)}"
    with _conn() as conn:
        rows = conn.execute(sql).fetchall()
    return [_row_to_dict(r) for r in rows]


def get_statistics():
    with _conn() as conn:
        def count(where=""):
            return conn.execute(f"SELECT COUNT(*) FROM scans {where}").fetchone()[0]
        return {
            "total": count(),
            "phishing": count("WHERE result = 'Phishing'"),
            "suspicious": count("WHERE result = 'Suspicious'"),
            "safe": count("WHERE result = 'Safe'"),
        }
