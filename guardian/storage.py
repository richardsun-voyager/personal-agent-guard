"""Bounded, redacted monitoring data and durable policy state."""

import json
import re
import sqlite3
import time
import uuid

from .policy import CREDENTIAL_CONTENT_PATTERNS


SECRET_KEY = re.compile(r"password|secret|token|credential|authorization|api[_-]?key|content|output|result", re.I)
APPROVAL_SECRET_KEY = re.compile(r"password|secret|token|credential|authorization|api[_-]?key", re.I)
SECRET_TEXT = re.compile(r"(?i)\b(password|secret|token|api[_-]?key|authorization)\s*[:=]\s*[^\s,;]+")


def _redact_string(value, max_chars, mark_truncation=False):
    if "PRIVATE KEY-----" in value:
        return "[redacted private key]"
    value = re.sub(r"https?://[^\s/@]+:[^\s/@]+@", "https://[redacted]@", value)
    value = re.sub(r"(?i)bearer\s+\S+", "Bearer [redacted]", value)
    value = SECRET_TEXT.sub(r"\1=[redacted]", value)
    for label, pattern in CREDENTIAL_CONTENT_PATTERNS:
        if label in {"private_key", "api_token"}:
            continue
        value = pattern.sub(f"[redacted:{label}]", value)
    if len(value) > max_chars:
        if mark_truncation:
            return f"{value[:max_chars]}... [truncated {len(value) - max_chars} chars]"
        return value[:max_chars]
    return value


def redact(value):
    if isinstance(value, dict):
        return {str(k)[:128]: "[redacted]" if SECRET_KEY.search(str(k)) else redact(v) for k, v in list(value.items())[:100]}
    if isinstance(value, list):
        return [redact(v) for v in value[:100]]
    if isinstance(value, str):
        return _redact_string(value, 2000)
    return value


def redact_for_approval(value, max_chars=16000):
    """Preserve reviewable content/patches for human approval while still redacting secrets."""
    if isinstance(value, dict):
        return {str(k)[:128]: "[redacted]" if APPROVAL_SECRET_KEY.search(str(k)) else redact_for_approval(v, max_chars) for k, v in list(value.items())[:100]}
    if isinstance(value, list):
        return [redact_for_approval(v, max_chars) for v in value[:100]]
    if isinstance(value, str):
        return _redact_string(value, max_chars, mark_truncation=True)
    return value


class Store:
    def __init__(self, path, retention_days=30):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY, timestamp REAL, client TEXT, instance TEXT,
                session TEXT, kind TEXT, body TEXT);
            CREATE INDEX IF NOT EXISTS events_time ON events(timestamp);
            CREATE TABLE IF NOT EXISTS instances (
                client TEXT, id TEXT, seen REAL, capabilities TEXT,
                PRIMARY KEY(client,id));
            CREATE TABLE IF NOT EXISTS risk (scope TEXT PRIMARY KEY, state TEXT);
            CREATE TABLE IF NOT EXISTS risk_calls (
                scope TEXT, call TEXT, fingerprint TEXT, timestamp REAL,
                PRIMARY KEY(scope,call,fingerprint));
            CREATE TABLE IF NOT EXISTS decisions (
                scope TEXT, request TEXT, fingerprint TEXT, body TEXT, timestamp REAL,
                PRIMARY KEY(scope,request));
            CREATE TABLE IF NOT EXISTS approvals (
                id TEXT PRIMARY KEY, client TEXT, instance TEXT, session TEXT,
                fingerprint TEXT, version TEXT, expires REAL, status TEXT, body TEXT);
            CREATE INDEX IF NOT EXISTS approvals_match ON approvals(client,instance,session,fingerprint,version,status);
            CREATE TABLE IF NOT EXISTS session_taint (
                client TEXT, instance TEXT, session TEXT, state TEXT, updated REAL,
                PRIMARY KEY(client, instance, session));
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE IF NOT EXISTS scoped_grants (
                id TEXT PRIMARY KEY, client TEXT, instance TEXT, session TEXT,
                project TEXT, scope TEXT, pattern TEXT, label TEXT, warning TEXT,
                expires REAL, created REAL);
            CREATE INDEX IF NOT EXISTS scoped_grants_lookup ON scoped_grants(client, instance, session, project, expires);
        """)
        self.retention_days = retention_days
        self.prune()

    def prune(self):
        cutoff = time.time() - self.retention_days * 86400
        self.db.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,))
        self.db.execute("DELETE FROM decisions WHERE timestamp < ?", (time.time() - 3600,))
        self.db.execute("DELETE FROM risk_calls WHERE timestamp < ?", (time.time() - 3600,))
        self.db.execute("DELETE FROM risk WHERE json_extract(state, '$.trajectory.updated') < ?", (cutoff,))
        self.db.execute("UPDATE approvals SET status='expired' WHERE expires < ? AND status IN ('pending','approved')", (time.time(),))
        self.db.execute("DELETE FROM approvals WHERE expires < ?", (cutoff,))
        self.db.execute("DELETE FROM instances WHERE seen < ?", (cutoff,))
        self.db.execute("DELETE FROM session_taint WHERE updated < ?", (cutoff,))
        self.db.execute("DELETE FROM scoped_grants WHERE expires < ?", (time.time(),))
        self.db.commit()

    def get_setting(self, key, default=None):
        row = self.db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return json.loads(row["value"]) if row else default

    def set_setting(self, key, value):
        self.db.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, json.dumps(value)))

    def add_grant(self, grant_id, *, client, instance, session, project, scope, pattern, label, warning, expires):
        now = time.time()
        self.db.execute(
            "INSERT OR REPLACE INTO scoped_grants VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (grant_id, client, instance, session, project, scope, pattern or "", label, warning, float(expires), now),
        )

    def active_grants(self, *, client=None, instance=None, session=None, project=None, now=None):
        ts = time.time() if now is None else float(now)
        where = ["expires > ?"]
        params = [ts]
        if client is not None:
            where.append("client = ?")
            params.append(client)
        if instance is not None:
            where.append("instance = ?")
            params.append(instance)
        if session is not None:
            where.append("session = ?")
            params.append(session)
        if project is not None:
            where.append("project = ?")
            params.append(project)
        rows = self.db.execute(
            f"SELECT * FROM scoped_grants WHERE {' AND '.join(where)} ORDER BY expires ASC",
            params,
        ).fetchall()
        return [dict(row) for row in rows]

    def revoke_grant(self, grant_id):
        return self.db.execute("DELETE FROM scoped_grants WHERE id=?", (grant_id,)).rowcount

    def revoke_all_grants(self, *, client=None, instance=None, session=None):
        if client and instance and session:
            return self.db.execute(
                "DELETE FROM scoped_grants WHERE client=? AND instance=? AND session=?",
                (client, instance, session),
            ).rowcount
        return self.db.execute("DELETE FROM scoped_grants").rowcount

    def get_taint(self, client, instance, session):
        if not session:
            return None
        row = self.db.execute(
            "SELECT state FROM session_taint WHERE client=? AND instance=? AND session=?",
            (client, instance, session),
        ).fetchone()
        return json.loads(row["state"]) if row else None

    def save_taint(self, client, instance, session, state):
        if not session:
            return
        updated = float(state.get("updated") or time.time())
        self.db.execute(
            "INSERT OR REPLACE INTO session_taint VALUES (?,?,?,?,?)",
            (client, instance, session, json.dumps(state), updated),
        )

    def clear_taint(self, client, instance, session):
        return self.db.execute(
            "DELETE FROM session_taint WHERE client=? AND instance=? AND session=?",
            (client, instance, session),
        ).rowcount

    def list_tainted_sessions(self):
        rows = self.db.execute(
            "SELECT client, instance, session, state, updated FROM session_taint ORDER BY updated DESC LIMIT 50"
        ).fetchall()
        items = []
        for row in rows:
            st = json.loads(row["state"])
            if (
                st.get("circuit_breaker_tripped")
                or st.get("injection_suspected")
                or (st.get("untrusted_input") and st.get("sensitive_data"))
                or st.get("untrusted_input")
                or st.get("sensitive_data")
            ):
                items.append({
                    "client": row["client"],
                    "instance": row["instance"],
                    "session": row["session"],
                    "updated": row["updated"],
                    "state": st,
                })
        return items

    def event(self, client, payload, kind=None):
        event_id = f"{client}:{payload.get('event_id') or uuid.uuid4().hex}"
        self.db.execute("INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?)", (
            event_id, time.time(), client, payload.get("instance_id", "unknown"),
            payload.get("session_id"), kind or payload["event_type"], json.dumps(redact(payload)),
        ))

    def events(self, client=None, limit=100):
        where, args = ("WHERE client=?", [client]) if client else ("", [])
        rows = self.db.execute(f"SELECT * FROM events {where} ORDER BY timestamp DESC LIMIT ?", [*args, min(max(limit, 1), 500)])
        return [{**dict(row), "body": json.loads(row["body"])} for row in rows]

    def stats(self, now_ts=None):
        from datetime import datetime, timezone

        now = time.time() if now_ts is None else float(now_ts)
        since_24h = now - 86400.0
        total_events = self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        events_24h = self.db.execute("SELECT COUNT(*) FROM events WHERE timestamp >= ?", (since_24h,)).fetchone()[0]

        decisions_total = {"allow": 0, "approval_required": 0, "block": 0}
        for row in self.db.execute(
            "SELECT json_extract(body, '$.decision.decision') AS decision, COUNT(*) AS count "
            "FROM events WHERE kind='guard.decided' GROUP BY decision"
        ):
            if row["decision"] in decisions_total:
                decisions_total[row["decision"]] = row["count"]

        decisions_24h = {"allow": 0, "approval_required": 0, "block": 0}
        by_client_24h = {}
        current_hour = int(now // 3600) * 3600
        start_hour = current_hour - 23 * 3600
        hourly_24h = [
            {
                "hour_utc": datetime.fromtimestamp(start_hour + idx * 3600, tz=timezone.utc).strftime("%H:00"),
                "allow": 0,
                "approval_required": 0,
                "block": 0,
                "other": 0,
            }
            for idx in range(24)
        ]

        for row in self.db.execute(
            "SELECT timestamp, client, kind, json_extract(body, '$.decision.decision') AS decision "
            "FROM events WHERE timestamp >= ?",
            (min(since_24h, float(start_hour)),),
        ):
            ts = float(row["timestamp"])
            decision = row["decision"] if row["kind"] == "guard.decided" else None
            if ts >= since_24h:
                bucket = by_client_24h.setdefault(
                    row["client"], {"total": 0, "allow": 0, "approval_required": 0, "block": 0}
                )
                bucket["total"] += 1
                if decision in decisions_24h:
                    decisions_24h[decision] += 1
                    bucket[decision] += 1
            if ts >= start_hour:
                idx = min(23, max(0, int((ts - start_hour) // 3600)))
                key = decision if decision in decisions_24h else "other"
                hourly_24h[idx][key] += 1

        approvals_pending = self.db.execute(
            "SELECT COUNT(*) FROM approvals WHERE status='pending' AND expires > ?", (now,)
        ).fetchone()[0]
        approvals_approved = self.db.execute(
            "SELECT COUNT(*) FROM approvals WHERE status IN ('approved', 'consumed')"
        ).fetchone()[0]
        approvals_rejected = self.db.execute(
            "SELECT COUNT(*) FROM approvals WHERE status='rejected'"
        ).fetchone()[0]

        return {
            "total_events": total_events,
            "events_24h": events_24h,
            "decisions_total": decisions_total,
            "decisions_24h": decisions_24h,
            "approvals": {
                "pending": approvals_pending,
                "approved": approvals_approved,
                "rejected": approvals_rejected,
            },
            "by_client_24h": by_client_24h,
            "hourly_24h": hourly_24h,
        }
