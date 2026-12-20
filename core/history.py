"""Scan history + SQLite cache. With --use-cache, a file (SHA-256) already scanned under the same rules/DB is skipped."""
import hashlib
import json
import os
import sqlite3
from datetime import datetime

from core.config import config_dir

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _db_path():
    return os.path.join(config_dir(), "history.db")


def _connect():
    os.makedirs(config_dir(), exist_ok=True)
    con = sqlite3.connect(_db_path())
    con.execute("""CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT, sha256 TEXT, name TEXT, kind TEXT,
        risk TEXT, status TEXT, score REAL, det INTEGER, total INTEGER,
        fingerprint TEXT, scanned_at TEXT, report TEXT)""")
    con.execute("CREATE INDEX IF NOT EXISTS idx_sha ON scans(sha256, fingerprint)")
    return con


def rules_fingerprint():
    """Hash of DB + rules; changes when either is updated, invalidating cached results."""
    h = hashlib.sha256()
    for rel in ("database/signatures.json", "rules/signatures.py"):
        try:
            with open(os.path.join(ROOT, rel), "rb") as f:
                h.update(f.read())
        except OSError:
            pass
    return h.hexdigest()[:16]


def record(report):
    fi, v, eng = report["file_info"], report["verdict"], report["engines"]
    con = _connect()
    with con:
        con.execute(
            "INSERT INTO scans (sha256,name,kind,risk,status,score,det,total,fingerprint,scanned_at,report) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (fi["hashes"]["sha256"], fi["name"], report["kind"], v["risk"], v["status"],
             v["score_breakdown"]["total"], eng["summary"]["detected"], eng["summary"]["total"],
             rules_fingerprint(), datetime.now().isoformat(timespec="seconds"),
             json.dumps(report, default=str)))
    con.close()


def find_cached(sha256):
    con = _connect()
    row = con.execute(
        "SELECT report, scanned_at FROM scans WHERE sha256=? AND fingerprint=? ORDER BY id DESC LIMIT 1",
        (sha256, rules_fingerprint())).fetchone()
    con.close()
    if not row:
        return None
    report = json.loads(row[0])
    report["_cached_at"] = row[1]
    return report


def recent(limit=20):
    con = _connect()
    rows = con.execute(
        "SELECT scanned_at,name,kind,risk,score,det,total,substr(sha256,1,12) FROM scans ORDER BY id DESC LIMIT ?",
        (limit,)).fetchall()
    con.close()
    return rows
