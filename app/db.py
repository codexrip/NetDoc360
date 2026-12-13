"""SQLite storage for NetDoctor 360: findings, alerts, remediations, history."""
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "netdoctor.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT, severity TEXT, title TEXT,
  evidence_json TEXT, suggested_fix TEXT, status TEXT DEFAULT 'open', detected_at TEXT);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT, severity TEXT, source TEXT,
  status TEXT DEFAULT 'open', created_at TEXT, finding_id INTEGER);
CREATE TABLE IF NOT EXISTS remediations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER, plan_file TEXT, plan_hash TEXT,
  plan_text TEXT, status TEXT, verification_json TEXT, decided_by TEXT,
  created_at TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE, name TEXT, chain TEXT, src TEXT, dst TEXT,
  protocol TEXT, dst_port TEXT, reason TEXT, state TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS history (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT, action TEXT, details TEXT);
"""


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def init():
    with closing(sqlite3.connect(DB_PATH)) as c:
        c.executescript(SCHEMA)
        c.commit()


def q(sql, args=(), one=False):
    with closing(sqlite3.connect(DB_PATH)) as c:
        c.row_factory = sqlite3.Row
        rows = c.execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows


def x(sql, args=()):
    with closing(sqlite3.connect(DB_PATH)) as c:
        cur = c.execute(sql, args)
        c.commit()
        return cur.lastrowid


def log(action, details=None, actor="system"):
    x("INSERT INTO history (ts, actor, action, details) VALUES (?,?,?,?)",
      (now(), actor, action, json.dumps(details, default=str) if details is not None else ""))
