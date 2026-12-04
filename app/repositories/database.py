"""SQLite persistence layer for identities, keys, credentials, clients, sessions, revocations, audits, and incidents."""
import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


class DatabaseRepository:
    """Unified SQLite repository with controlled schema initialization and indexes."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS identities (
                    did TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    current_public_key_b64 TEXT NOT NULL,
                    key_fingerprint TEXT NOT NULL,
                    key_version INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    trust_score INTEGER NOT NULL DEFAULT 85,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS identity_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    did TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    public_key_b64 TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    created_at TEXT NOT NULL,
                    revoked_at TEXT,
                    reason TEXT,
                    FOREIGN KEY (did) REFERENCES identities(did)
                );
                CREATE INDEX IF NOT EXISTS idx_keys_did ON identity_keys(did);

                CREATE TABLE IF NOT EXISTS trust_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    did TEXT NOT NULL,
                    trust_score INTEGER NOT NULL,
                    factors_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    FOREIGN KEY (did) REFERENCES identities(did)
                );
                CREATE INDEX IF NOT EXISTS idx_trust_did ON trust_history(did);

                CREATE TABLE IF NOT EXISTS webauthn_credentials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    did TEXT NOT NULL,
                    credential_id TEXT UNIQUE NOT NULL,
                    public_key_b64 TEXT NOT NULL,
                    authenticator_type TEXT NOT NULL,
                    sign_count INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    registered_at TEXT NOT NULL,
                    FOREIGN KEY (did) REFERENCES identities(did)
                );
                CREATE INDEX IF NOT EXISTS idx_webauthn_did ON webauthn_credentials(did);

                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_name TEXT NOT NULL,
                    redirect_uris_json TEXT NOT NULL,
                    grant_types_json TEXT NOT NULL,
                    scopes_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    jti TEXT UNIQUE NOT NULL,
                    did TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    device_name TEXT NOT NULL,
                    auth_method TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    created_at TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked_at TEXT,
                    revoke_reason TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_sessions_did ON sessions(did);
                CREATE INDEX IF NOT EXISTS idx_sessions_jti ON sessions(jti);

                CREATE TABLE IF NOT EXISTS revoked_tokens (
                    jti TEXT PRIMARY KEY,
                    did TEXT,
                    reason TEXT NOT NULL,
                    revoked_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    did TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    decision TEXT NOT NULL,
                    details TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_did ON audit_events(did);
                CREATE INDEX IF NOT EXISTS idx_audit_type ON audit_events(event_type);

                CREATE TABLE IF NOT EXISTS security_incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    did TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    summary TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    resolution_notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_incidents_did ON security_incidents(did);
                """
            )
            # Ensure a default demo OAuth client exists for Developer Portal testing
            existing = conn.execute(
                "SELECT client_id FROM oauth_clients WHERE client_id = ?",
                ("zaalima-mesh-clients",),
            ).fetchone()
            if not existing:
                conn.execute(
                    """
                    INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, grant_types_json, scopes_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "zaalima-mesh-clients",
                        "ZAALIMA Demo Relying Party",
                        json.dumps(["http://127.0.0.1:8000/callback", "http://localhost:8000/callback"]),
                        json.dumps(["authorization_code"]),
                        json.dumps(["openid", "profile"]),
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    # --- Identities & Keys ---
    def create_identity(
        self,
        did: str,
        username: str,
        display_name: str,
        public_key_b64: str,
        fingerprint: str,
        trust_score: int = 85,
    ) -> Dict[str, Any]:
        now = self._now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO identities
                (did, username, display_name, current_public_key_b64, key_fingerprint, key_version, status, trust_score, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 1, 'ACTIVE', ?, ?, ?)
                """,
                (did, username, display_name, public_key_b64, fingerprint, trust_score, now, now),
            )
            conn.execute(
                """
                INSERT INTO identity_keys (did, key_id, public_key_b64, version, status, created_at, reason)
                VALUES (?, ?, ?, 1, 'ACTIVE', ?, 'Initial registration')
                """,
                (did, f"{did}#key-1", public_key_b64, now),
            )
        return self.get_identity(did)  # type: ignore

    def get_identity(self, did: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM identities WHERE did = ?", (did,)).fetchone()
        return dict(row) if row else None

    def list_identities(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM identities ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    def rotate_identity_key(
        self, did: str, new_public_key_b64: str, new_fingerprint: str, reason: str
    ) -> Optional[Dict[str, Any]]:
        ident = self.get_identity(did)
        if not ident:
            return None
        new_version = int(ident["key_version"]) + 1
        now = self._now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE identity_keys SET status = 'ROTATED', revoked_at = ?, reason = ? WHERE did = ? AND status = 'ACTIVE'",
                (now, reason, did),
            )
            conn.execute(
                """
                INSERT INTO identity_keys (did, key_id, public_key_b64, version, status, created_at, reason)
                VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?)
                """,
                (did, f"{did}#key-{new_version}", new_public_key_b64, new_version, now, reason),
            )
            conn.execute(
                """
                UPDATE identities
                SET current_public_key_b64 = ?, key_fingerprint = ?, key_version = ?, updated_at = ?
                WHERE did = ?
                """,
                (new_public_key_b64, new_fingerprint, new_version, now, did),
            )
        return self.get_identity(did)

    def update_identity_status(self, did: str, status: str) -> Optional[Dict[str, Any]]:
        now = self._now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE identities SET status = ?, updated_at = ? WHERE did = ?",
                (status, now, did),
            )
            if status == "REVOKED":
                conn.execute(
                    "UPDATE identity_keys SET status = 'REVOKED', revoked_at = ? WHERE did = ? AND status = 'ACTIVE'",
                    (now, did),
                )
        return self.get_identity(did)

    def list_identity_keys(self, did: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM identity_keys WHERE did = ? ORDER BY version DESC", (did,)
            ).fetchall()
        return [dict(r) for r in rows]

    def update_trust_score(self, did: str, score: int, factors: List[Dict[str, Any]]) -> None:
        now = self._now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE identities SET trust_score = ?, updated_at = ? WHERE did = ?",
                (score, now, did),
            )
            conn.execute(
                "INSERT INTO trust_history (did, trust_score, factors_json, recorded_at) VALUES (?, ?, ?, ?)",
                (did, score, json.dumps(factors), now),
            )

    def get_trust_history(self, did: str, limit: int = 20) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM trust_history WHERE did = ? ORDER BY id DESC LIMIT ?",
                (did, limit),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "did": r["did"],
                "trust_score": r["trust_score"],
                "factors": json.loads(r["factors_json"]),
                "recorded_at": r["recorded_at"],
            }
            for r in rows
        ]

    # --- WebAuthn Credentials ---
    def save_webauthn_credential(
        self, did: str, credential_id: str, public_key_b64: str, authenticator_type: str
    ) -> Dict[str, Any]:
        now = self._now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO webauthn_credentials
                (did, credential_id, public_key_b64, authenticator_type, sign_count, status, registered_at)
                VALUES (?, ?, ?, ?, 0, 'ACTIVE', ?)
                """,
                (did, credential_id, public_key_b64, authenticator_type, now),
            )
            row = conn.execute(
                "SELECT * FROM webauthn_credentials WHERE credential_id = ?", (credential_id,)
            ).fetchone()
        return dict(row)

    def list_webauthn_credentials(self, did: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if did:
                rows = conn.execute(
                    "SELECT * FROM webauthn_credentials WHERE did = ? ORDER BY id DESC", (did,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM webauthn_credentials ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    def revoke_webauthn_credential(self, credential_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE webauthn_credentials SET status = 'REVOKED' WHERE credential_id = ?",
                (credential_id,),
            )
            return cur.rowcount > 0

    # --- OAuth Clients ---
    def create_oauth_client(
        self, client_id: str, client_name: str, redirect_uris: List[str], grant_types: List[str], scopes: List[str]
    ) -> Dict[str, Any]:
        now = self._now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, grant_types_json, scopes_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (client_id, client_name, json.dumps(redirect_uris), json.dumps(grant_types), json.dumps(scopes), now),
            )
        return self.get_oauth_client(client_id)  # type: ignore

    def get_oauth_client(self, client_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM oauth_clients WHERE client_id = ?", (client_id,)).fetchone()
        if not row:
            return None
        return {
            "client_id": row["client_id"],
            "client_name": row["client_name"],
            "redirect_uris": json.loads(row["redirect_uris_json"]),
            "grant_types": json.loads(row["grant_types_json"]),
            "scopes": json.loads(row["scopes_json"]),
            "created_at": row["created_at"],
        }

    def list_oauth_clients(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM oauth_clients ORDER BY created_at DESC").fetchall()
        return [
            {
                "client_id": r["client_id"],
                "client_name": r["client_name"],
                "redirect_uris": json.loads(r["redirect_uris_json"]),
                "grant_types": json.loads(r["grant_types_json"]),
                "scopes": json.loads(r["scopes_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # --- Sessions & Revocations ---
    def create_session(
        self,
        session_id: str,
        jti: str,
        did: str,
        client_id: str,
        ip_address: str,
        device_name: str,
        auth_method: str,
        risk_score: int,
        expires_at: int,
    ) -> Dict[str, Any]:
        now = self._now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sessions
                (session_id, jti, did, client_id, ip_address, device_name, auth_method, risk_score, status, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)
                """,
                (session_id, jti, did, client_id, ip_address, device_name, auth_method, risk_score, now, expires_at),
            )
            row = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
        return dict(row)

    def list_sessions(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM sessions ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def get_session_by_jti(self, jti: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE jti = ?", (jti,)).fetchone()
        return dict(row) if row else None

    def mark_token_revoked(self, jti: str, reason: str, did: Optional[str] = None) -> None:
        now = self._now()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO revoked_tokens (jti, did, reason, revoked_at) VALUES (?, ?, ?, ?)",
                (jti, did, reason, now),
            )
            conn.execute(
                "UPDATE sessions SET status = 'REVOKED', revoked_at = ?, revoke_reason = ? WHERE jti = ?",
                (now, reason, jti),
            )

    def is_token_revoked_authoritative(self, jti: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)).fetchone()
        return row is not None

    def list_revoked_jtis(self) -> List[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT jti FROM revoked_tokens").fetchall()
        return [str(r["jti"]) for r in rows]

    def revoke_all_sessions_for_did(self, did: str, reason: str) -> List[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT jti FROM sessions WHERE did = ? AND status = 'ACTIVE'", (did,)
            ).fetchall()
        jtis = [str(r["jti"]) for r in rows]
        for jti in jtis:
            self.mark_token_revoked(jti, reason, did=did)
        return jtis

    # --- Audit Events ---
    def record_audit(
        self, event_type: str, did: str, ip_address: str, risk_score: int, decision: str, details: str
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_events (timestamp, event_type, did, ip_address, risk_score, decision, details)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (self._now(), event_type, did, ip_address, risk_score, decision, details),
            )

    def recent_audits(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def count_recent_failures(self, did: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) FROM audit_events
                WHERE did = ? AND decision IN ('DENY', 'BLOCKED')
                """,
                (did,),
            ).fetchone()
        return int(row[0])

    # --- Security Incidents ---
    def create_incident(
        self,
        incident_type: str,
        severity: str,
        did: str,
        ip_address: str,
        summary: str,
        recommended_action: str,
    ) -> Dict[str, Any]:
        now = self._now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO security_incidents
                (incident_type, severity, did, ip_address, status, summary, recommended_action, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'OPEN', ?, ?, ?, ?)
                """,
                (incident_type, severity, did, ip_address, summary, recommended_action, now, now),
            )
            row = conn.execute("SELECT * FROM security_incidents WHERE id = ?", (cur.lastrowid,)).fetchone()
        return dict(row)

    def list_incidents(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM security_incidents ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def update_incident(self, incident_id: int, status: str, resolution_notes: str) -> Optional[Dict[str, Any]]:
        now = self._now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE security_incidents SET status = ?, resolution_notes = ?, updated_at = ? WHERE id = ?",
                (status, resolution_notes, now, incident_id),
            )
            row = conn.execute("SELECT * FROM security_incidents WHERE id = ?", (incident_id,)).fetchone()
        return dict(row) if row else None

    # --- Aggregate Metrics ---
    def dashboard_metrics(self) -> Dict[str, Any]:
        with self._connect() as conn:
            total_identities = conn.execute("SELECT COUNT(*) FROM identities").fetchone()[0]
            trusted_identities = conn.execute(
                "SELECT COUNT(*) FROM identities WHERE status = 'ACTIVE' AND trust_score >= 70"
            ).fetchone()[0]
            active_sessions = conn.execute("SELECT COUNT(*) FROM sessions WHERE status = 'ACTIVE'").fetchone()[0]
            revoked_sessions = conn.execute("SELECT COUNT(*) FROM sessions WHERE status = 'REVOKED'").fetchone()[0]
            auth_attempts = conn.execute(
                "SELECT COUNT(*) FROM audit_events WHERE event_type IN ('LOGIN_ALLOW', 'LOGIN_STEP_UP', 'LOGIN_DENY', 'AUTH_CODE_ISSUED')"
            ).fetchone()[0]
            blocked_attacks = conn.execute(
                "SELECT COUNT(*) FROM audit_events WHERE decision IN ('DENY', 'BLOCKED')"
            ).fetchone()[0]
            avg_risk_row = conn.execute(
                "SELECT AVG(risk_score) FROM audit_events WHERE event_type IN ('LOGIN_ALLOW', 'LOGIN_STEP_UP', 'LOGIN_DENY')"
            ).fetchone()[0]
            open_incidents = conn.execute(
                "SELECT COUNT(*) FROM security_incidents WHERE status != 'RESOLVED'"
            ).fetchone()[0]
        return {
            "total_identities": int(total_identities),
            "trusted_identities": int(trusted_identities),
            "active_sessions": int(active_sessions),
            "revoked_sessions": int(revoked_sessions),
            "auth_attempts": int(auth_attempts),
            "blocked_attacks": int(blocked_attacks),
            "average_login_risk": round(float(avg_risk_row or 0.0), 1),
            "open_incidents": int(open_incidents),
        }
