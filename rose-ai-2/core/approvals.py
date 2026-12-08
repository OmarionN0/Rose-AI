"""Local approval queue; approvals never execute tools or external side effects."""
import hashlib
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from .permissions import Decision, evaluate

DB = Path(__file__).resolve().parents[1] / "approvals.sqlite3"


def connect():
    db = sqlite3.connect(DB, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY, tool TEXT NOT NULL, payload TEXT NOT NULL, digest TEXT NOT NULL, status TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, approval_id TEXT NOT NULL, action TEXT NOT NULL, at INTEGER NOT NULL)")
    db.commit()
    return db


def digest(tool, payload):
    canonical = json.dumps({"tool": tool, "payload": payload}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def create(tool, payload):
    if evaluate(tool) != Decision.APPROVAL:
        raise ValueError("Only registered approval-required actions may be queued")
    if not isinstance(payload, dict) or not payload or len(json.dumps(payload)) > 10000:
        raise ValueError("A bounded, nonempty action payload is required")
    now = int(time.time())
    aid = str(uuid.uuid4())
    with connect() as db:
        db.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,?)", (aid, tool, json.dumps(payload, sort_keys=True), digest(tool, payload), "pending", now, now + 900))
        db.execute("INSERT INTO audit(approval_id,action,at) VALUES(?,?,?)", (aid, "created", now))
    return {"id": aid, "tool": tool, "payload": payload, "digest": digest(tool, payload), "status": "pending", "expires_at": now + 900, "executed": False}


def list_all():
    with connect() as db:
        return [dict(row) for row in db.execute("SELECT id,tool,payload,digest,status,expires_at FROM approvals ORDER BY created_at DESC LIMIT 100")]


def decide(aid, expected_digest, approve):
    now = int(time.time())
    with connect() as db:
        row = db.execute("SELECT * FROM approvals WHERE id=?", (aid,)).fetchone()
        if row is None:
            raise KeyError("Approval not found")
        if row["status"] != "pending" or row["expires_at"] <= now:
            raise ValueError("Approval is no longer pending")
        if not __import__("hmac").compare_digest(row["digest"], expected_digest):
            raise ValueError("Action payload digest mismatch")
        status = "approved" if approve else "rejected"
        updated = db.execute("UPDATE approvals SET status=? WHERE id=? AND status='pending' AND expires_at>?", (status, aid, now))
        if updated.rowcount != 1:
            raise ValueError("Approval was already processed")
        db.execute("INSERT INTO audit(approval_id,action,at) VALUES(?,?,?)", (aid, status, now))
    return {"id": aid, "status": status, "executed": False}
