"""Append-only SHA-256 hash-chained SQLite ledger (simulated tamper-evident ledger)."""
import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


class SimulatedDIDLedger:
    """Append-only SHA-256 hash-chained SQLite ledger for tamper-evident DID anchoring.

    Note: This is a local simulated tamper-evident ledger, not a public decentralized blockchain.
    """

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS did_ledger (
                    block_index INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL DEFAULT 'DID_ANCHOR',
                    did TEXT NOT NULL,
                    document_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    block_hash TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ledger_did ON did_ledger(did)")
            count = conn.execute("SELECT COUNT(*) FROM did_ledger").fetchone()[0]
            if count == 0:
                genesis_ts = datetime.now(timezone.utc).isoformat()
                genesis_doc = json.dumps(
                    {"genesis": True, "network": "zaalima-zt-idp-mesh", "version": "2.0"},
                    sort_keys=True,
                    separators=(",", ":"),
                )
                genesis_hash = self._compute_hash(
                    1, genesis_ts, "GENESIS", "did:zaalima:genesis", genesis_doc, "0" * 64
                )
                conn.execute(
                    """
                    INSERT INTO did_ledger (block_index, timestamp, event_type, did, document_json, prev_hash, block_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (1, genesis_ts, "GENESIS", "did:zaalima:genesis", genesis_doc, "0" * 64, genesis_hash),
                )

    @staticmethod
    def _compute_hash(
        block_index: int,
        timestamp: str,
        event_type: str,
        did: str,
        document_json: str,
        prev_hash: str,
    ) -> str:
        raw = f"{block_index}|{timestamp}|{event_type}|{did}|{document_json}|{prev_hash}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def anchor_did(
        self,
        did: str,
        did_document: Dict[str, Any],
        event_type: str = "DID_REGISTER",
    ) -> Dict[str, Any]:
        with self._connect() as conn:
            last = conn.execute(
                "SELECT block_index, block_hash FROM did_ledger ORDER BY block_index DESC LIMIT 1"
            ).fetchone()
            next_index = int(last["block_index"]) + 1
            prev_hash = str(last["block_hash"])
            ts = datetime.now(timezone.utc).isoformat()
            doc_json = json.dumps(did_document, sort_keys=True, separators=(",", ":"))
            block_hash = self._compute_hash(next_index, ts, event_type, did, doc_json, prev_hash)
            conn.execute(
                """
                INSERT INTO did_ledger (block_index, timestamp, event_type, did, document_json, prev_hash, block_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (next_index, ts, event_type, did, doc_json, prev_hash, block_hash),
            )
            return {
                "block_index": next_index,
                "timestamp": ts,
                "event_type": event_type,
                "did": did,
                "prev_hash": prev_hash,
                "block_hash": block_hash,
            }

    def resolve_did(self, did: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT block_index, timestamp, event_type, document_json, block_hash
                FROM did_ledger WHERE did = ? ORDER BY block_index DESC LIMIT 1
                """,
                (did,),
            ).fetchone()
            if not row:
                return None
            return {
                "block_index": row["block_index"],
                "timestamp": row["timestamp"],
                "event_type": row["event_type"],
                "block_hash": row["block_hash"],
                "did_document": json.loads(row["document_json"]),
            }

    def get_did_history(self, did: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT block_index, timestamp, event_type, document_json, prev_hash, block_hash
                FROM did_ledger WHERE did = ? ORDER BY block_index ASC
                """,
                (did,),
            ).fetchall()
        return [
            {
                "block_index": r["block_index"],
                "timestamp": r["timestamp"],
                "event_type": r["event_type"],
                "prev_hash": r["prev_hash"],
                "block_hash": r["block_hash"],
                "did_document": json.loads(r["document_json"]),
            }
            for r in rows
        ]

    def verify_chain(self) -> Dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM did_ledger ORDER BY block_index ASC").fetchall()
        expected_prev = "0" * 64
        for row in rows:
            idx = int(row["block_index"])
            recomputed = self._compute_hash(
                idx,
                row["timestamp"],
                row["event_type"],
                row["did"],
                row["document_json"],
                row["prev_hash"],
            )
            if row["prev_hash"] != expected_prev or recomputed != row["block_hash"]:
                return {
                    "valid": False,
                    "blocks_checked": idx,
                    "tampered_block": idx,
                    "error": f"Hash chain integrity failure detected at block {idx}",
                }
            expected_prev = row["block_hash"]
        return {"valid": True, "blocks_checked": len(rows), "head_hash": expected_prev}

    def list_blocks(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT block_index, timestamp, event_type, did, prev_hash, block_hash
                FROM did_ledger ORDER BY block_index DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
