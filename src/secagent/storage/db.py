"""SQLite storage manager for SecAgent engagements."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SessionRecord(BaseModel):
    id: str
    engagement: str
    phase: str = "recon"
    model: str
    created_at: str
    updated_at: str


class AuditLogEntry(BaseModel):
    id: int | None = None
    session_id: str
    tool_name: str
    command: str
    risk_tier: str
    scope_allowed: bool
    scope_reason: str
    approval_decision: str
    exit_code: int | None = None
    duration_sec: float | None = None
    artifact_path: str | None = None
    created_at: str = Field(default_factory=_utc_now)


class FindingRecord(BaseModel):
    id: int | None = None
    session_id: str
    title: str
    severity: str  # critical | high | medium | low | info
    target: str
    cwe: str = ""
    summary: str
    evidence_artifact: str = ""
    reproduction_steps: str = ""
    remediation: str = ""
    created_at: str = Field(default_factory=_utc_now)


class EngagementDB:
    """SQLite database backing an engagement workspace."""

    def __init__(self, workspace_dir: Path) -> None:
        self.workspace_dir = workspace_dir
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir = self.workspace_dir / "artifacts"
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir = self.workspace_dir / "reports"
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.workspace_dir / "session.db"
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY,
                    engagement TEXT NOT NULL,
                    phase TEXT NOT NULL DEFAULT 'recon',
                    model TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT,
                    tool_calls_json TEXT,
                    tool_call_id TEXT,
                    name TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES sessions(id)
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    command TEXT NOT NULL,
                    risk_tier TEXT NOT NULL,
                    scope_allowed INTEGER NOT NULL,
                    scope_reason TEXT NOT NULL,
                    approval_decision TEXT NOT NULL,
                    exit_code INTEGER,
                    duration_sec REAL,
                    artifact_path TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES sessions(id)
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    target TEXT NOT NULL,
                    cwe TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL,
                    evidence_artifact TEXT NOT NULL DEFAULT '',
                    reproduction_steps TEXT NOT NULL DEFAULT '',
                    remediation TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES sessions(id)
                );
                """
            )

    def create_session(self, engagement: str, model: str, phase: str = "recon") -> SessionRecord:
        now = _utc_now()
        session = SessionRecord(
            id=uuid.uuid4().hex[:12],
            engagement=engagement,
            phase=phase,
            model=model,
            created_at=now,
            updated_at=now,
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sessions (id, engagement, phase, model, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (session.id, session.engagement, session.phase, session.model, session.created_at, session.updated_at),
            )
        return session

    def get_latest_session(self) -> SessionRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM sessions ORDER BY updated_at DESC LIMIT 1"
            ).fetchone()
        if not row:
            return None
        return SessionRecord(**dict(row))

    def update_phase(self, session_id: str, phase: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET phase = ?, updated_at = ? WHERE id = ?",
                (phase, _utc_now(), session_id),
            )

    def add_message(self, session_id: str, message: dict[str, Any]) -> None:
        tool_calls_json = (
            json.dumps(message["tool_calls"]) if message.get("tool_calls") else None
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO messages (session_id, role, content, tool_calls_json, tool_call_id, name, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    message["role"],
                    message.get("content"),
                    tool_calls_json,
                    message.get("tool_call_id"),
                    message.get("name"),
                    _utc_now(),
                ),
            )
            conn.execute(
                "UPDATE sessions SET updated_at = ? WHERE id = ?",
                (_utc_now(), session_id),
            )

    def get_messages(self, session_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM messages WHERE session_id = ? ORDER BY id ASC",
                (session_id,),
            ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            msg: dict[str, Any] = {"role": row["role"]}
            if row["content"] is not None:
                msg["content"] = row["content"]
            if row["tool_calls_json"]:
                msg["tool_calls"] = json.loads(row["tool_calls_json"])
            if row["tool_call_id"]:
                msg["tool_call_id"] = row["tool_call_id"]
            if row["name"]:
                msg["name"] = row["name"]
            result.append(msg)
        return result

    def next_artifact_path(self, tool_name: str, ext: str = "txt") -> Path:
        existing = list(self.artifacts_dir.glob("*"))
        seq = len(existing) + 1
        safe_tool = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in tool_name)
        return self.artifacts_dir / f"{seq:03d}_{safe_tool}.{ext}"

    def log_audit(self, entry: AuditLogEntry) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_logs (
                    session_id, tool_name, command, risk_tier,
                    scope_allowed, scope_reason, approval_decision,
                    exit_code, duration_sec, artifact_path, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.session_id,
                    entry.tool_name,
                    entry.command,
                    entry.risk_tier,
                    1 if entry.scope_allowed else 0,
                    entry.scope_reason,
                    entry.approval_decision,
                    entry.exit_code,
                    entry.duration_sec,
                    entry.artifact_path,
                    entry.created_at,
                ),
            )
            return int(cur.lastrowid)

    def get_audit_logs(self, session_id: str | None = None) -> list[AuditLogEntry]:
        with self._connect() as conn:
            if session_id:
                rows = conn.execute(
                    "SELECT * FROM audit_logs WHERE session_id = ? ORDER BY id ASC",
                    (session_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
        entries: list[AuditLogEntry] = []
        for row in rows:
            data = dict(row)
            data["scope_allowed"] = bool(data["scope_allowed"])
            entries.append(AuditLogEntry(**data))
        return entries

    def add_finding(self, finding: FindingRecord) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO findings (
                    session_id, title, severity, target, cwe,
                    summary, evidence_artifact, reproduction_steps, remediation, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding.session_id,
                    finding.title,
                    finding.severity.lower(),
                    finding.target,
                    finding.cwe,
                    finding.summary,
                    finding.evidence_artifact,
                    finding.reproduction_steps,
                    finding.remediation,
                    finding.created_at,
                ),
            )
            return int(cur.lastrowid)

    def get_findings(self, session_id: str | None = None) -> list[FindingRecord]:
        with self._connect() as conn:
            if session_id:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE session_id = ? ORDER BY id ASC",
                    (session_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM findings ORDER BY id ASC").fetchall()
        return [FindingRecord(**dict(row)) for row in rows]
