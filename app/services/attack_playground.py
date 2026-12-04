"""Interactive Security Attack Playground executing real local security checks."""
import json
import sqlite3
import tempfile
import os
from typing import Any, Dict, List

from app.auth.webauthn_flow import ChallengeManager
from app.crypto.did import (
    b64url_encode,
    build_did,
    build_did_document,
    generate_ed25519_keypair,
    sign_message,
    verify_signature,
)
from app.crypto.tokens import EdDSATokenService, TokenError
from app.ledger.blockchain import SimulatedDIDLedger
from app.schemas.models import DevicePosture
from app.security.revocation import RevocationService
from app.security.ztna import ZTNAPolicyEngine


SCENARIOS: List[Dict[str, str]] = [
    {"id": "replay_attack", "name": "Replay Attack (Reused Nonce)", "category": "Authentication"},
    {"id": "forged_jwt", "name": "Forged JWT Signature", "category": "Token Security"},
    {"id": "alg_none_jwt", "name": "JWT alg:none Downgrade", "category": "Token Security"},
    {"id": "invalid_signature", "name": "Invalid Ed25519 Signature (MITM)", "category": "Cryptography"},
    {"id": "expired_challenge", "name": "Expired Challenge Nonce", "category": "Authentication"},
    {"id": "suspicious_ip", "name": "Blocklisted Tor/Botnet IP", "category": "Zero-Trust"},
    {"id": "compromised_device", "name": "Rooted & Unencrypted Device", "category": "Zero-Trust"},
    {"id": "ledger_tampering", "name": "SQLite Ledger Key Tampering", "category": "Immutability"},
    {"id": "revoked_session", "name": "Revoked Token Access Attempt", "category": "Revocation"},
    {"id": "excessive_failures", "name": "Brute-Force / Failure Velocity Spike", "category": "Zero-Trust"},
]


class AttackPlaygroundService:
    """Runs isolated, real cryptographic/policy simulations in DEV_MODE."""

    def __init__(
        self,
        tokens: EdDSATokenService,
        ztna: ZTNAPolicyEngine,
        revocation: RevocationService,
        challenges: ChallengeManager,
    ) -> None:
        self.tokens = tokens
        self.ztna = ztna
        self.revocation = revocation
        self.challenges = challenges

    def list_scenarios(self) -> List[Dict[str, str]]:
        return SCENARIOS

    def run(self, scenario: str) -> Dict[str, Any]:
        priv, pub = generate_ed25519_keypair()
        did = build_did(pub)

        if scenario == "replay_attack":
            ch = self.challenges.create_challenge(did)
            first = self.challenges.consume_challenge(ch["challenge_id"], did)
            second = self.challenges.consume_challenge(ch["challenge_id"], did)
            blocked = first is not None and second is None
            return {
                "scenario": scenario,
                "blocked": blocked,
                "expected": "First use succeeds; second use of same challenge_id is rejected.",
                "actual": f"First consume={'OK' if first else 'FAIL'}, Replay consume={'REJECTED' if second is None else 'ALLOWED'}",
                "mechanism": "Single-Use Cryptographic Challenge Store",
                "risk_score": 85 if blocked else 0,
            }

        if scenario == "forged_jwt":
            tok, _jti, _exp = self.tokens.issue_token(did, risk_score=10)
            parts = tok.split(".")
            tampered_payload = b64url_encode(
                json.dumps({"iss": self.tokens.issuer, "sub": "did:zaalima:admin", "exp": 9999999999}).encode()
            )
            forged = f"{parts[0]}.{tampered_payload}.{parts[2]}"
            try:
                self.tokens.verify_token(forged)
                blocked, msg = False, "Forged token unexpectedly accepted"
            except TokenError as exc:
                blocked, msg = True, str(exc)
            return {
                "scenario": scenario,
                "blocked": blocked,
                "expected": "Ed25519 signature verification rejects modified JWT payload.",
                "actual": msg,
                "mechanism": "Asymmetric EdDSA (Ed25519) JWT Verification",
                "risk_score": 95 if blocked else 0,
            }

        if scenario == "alg_none_jwt":
            h = b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
            p = b64url_encode(json.dumps({"iss": self.tokens.issuer, "sub": did, "exp": 9999999999}).encode())
            unsigned = f"{h}.{p}."
            try:
                self.tokens.verify_token(unsigned)
                blocked, msg = False, "alg:none token accepted"
            except TokenError as exc:
                blocked, msg = True, str(exc)
            return {
                "scenario": scenario,
                "blocked": blocked,
                "expected": "Strict algorithm allowlist rejects alg:none.",
                "actual": msg,
                "mechanism": "Strict EdDSA Algorithm Enforcement",
                "risk_score": 95 if blocked else 0,
            }

        if scenario == "invalid_signature":
            sig = sign_message(priv, "original-nonce-123")
            valid = verify_signature(pub, "tampered-nonce-999", sig)
            return {
                "scenario": scenario,
                "blocked": not valid,
                "expected": "Ed25519 verification fails when signed challenge is altered in transit.",
                "actual": "Signature verification returned False" if not valid else "Unexpectedly verified",
                "mechanism": "Ed25519 Cryptographic Signature Verification",
                "risk_score": 90 if not valid else 0,
            }

        if scenario == "expired_challenge":
            ch = self.challenges.create_challenge(did)
            self.challenges.expire_challenge_for_test(ch["challenge_id"])
            res = self.challenges.consume_challenge(ch["challenge_id"], did)
            return {
                "scenario": scenario,
                "blocked": res is None,
                "expected": "Expired challenge nonce is rejected.",
                "actual": "Challenge rejected (TTL exceeded)" if res is None else "Challenge accepted",
                "mechanism": "Challenge TTL Enforcement",
                "risk_score": 60 if res is None else 0,
            }

        if scenario == "suspicious_ip":
            res = self.ztna.evaluate(ip_address="185.220.101.1", device_posture=DevicePosture(), request_hour=14)
            return {
                "scenario": scenario,
                "blocked": res.decision == "DENY",
                "expected": "ZTNA engine assigns >=70 risk and returns DENY for blocklisted IP.",
                "actual": f"Decision={res.decision}, Risk={res.risk_score}, Reasons={'; '.join(res.reasons)}",
                "mechanism": "Adaptive ZTNA IP Reputation Rule",
                "risk_score": res.risk_score,
            }

        if scenario == "compromised_device":
            posture = DevicePosture(disk_encrypted=False, os_patched=False, rooted_or_jailbroken=True)
            res = self.ztna.evaluate(ip_address="127.0.0.1", device_posture=posture, request_hour=14)
            return {
                "scenario": scenario,
                "blocked": res.decision == "DENY",
                "expected": "ZTNA engine returns DENY for rooted + unencrypted + unpatched device.",
                "actual": f"Decision={res.decision}, Risk={res.risk_score}",
                "mechanism": "Adaptive ZTNA Device Posture Evaluation",
                "risk_score": res.risk_score,
            }

        if scenario == "ledger_tampering":
            with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
                tmp_db = tf.name
            try:
                tmp_ledger = SimulatedDIDLedger(tmp_db)
                tmp_ledger.anchor_did(did, build_did_document(did, "sim_user", pub))
                # Directly tamper with SQLite row bypassing hash chain
                conn = sqlite3.connect(tmp_db)
                conn.execute("UPDATE did_ledger SET document_json = ? WHERE block_index = 2", ('{"tampered":true}',))
                conn.commit()
                conn.close()
                verdict = tmp_ledger.verify_chain()
                blocked = not verdict["valid"]
                return {
                    "scenario": scenario,
                    "blocked": blocked,
                    "expected": "SHA-256 hash chain verification detects unauthorized SQLite modification.",
                    "actual": verdict.get("error", "Chain valid"),
                    "mechanism": "SHA-256 Hash-Chained Ledger Integrity Check",
                    "risk_score": 100 if blocked else 0,
                }
            finally:
                if os.path.exists(tmp_db):
                    os.remove(tmp_db)

        if scenario == "revoked_session":
            _tok, jti, _exp = self.tokens.issue_token(did, risk_score=5)
            self.revocation.revoke(jti, reason="Attack playground revocation simulation", did=did)
            revoked = self.revocation.is_revoked(jti)
            return {
                "scenario": scenario,
                "blocked": revoked,
                "expected": "Revoked jti is immediately rejected by Bloom Filter + SQLite revocation store.",
                "actual": f"is_revoked({jti[:8]}...) == {revoked} via {self.revocation.backend}",
                "mechanism": "Hybrid Bloom Filter + Authoritative SQLite Revocation",
                "risk_score": 80 if revoked else 0,
            }

        if scenario == "excessive_failures":
            posture = DevicePosture(disk_encrypted=False, os_patched=True, rooted_or_jailbroken=False)
            res = self.ztna.evaluate(
                ip_address="127.0.0.1", device_posture=posture, request_hour=2, recent_failures=5
            )
            return {
                "scenario": scenario,
                "blocked": res.decision in ("STEP_UP", "DENY"),
                "expected": "ZTNA escalates to STEP_UP or DENY on off-hours + failure velocity spike.",
                "actual": f"Decision={res.decision}, Risk={res.risk_score}",
                "mechanism": "Adaptive ZTNA Failure Velocity & Off-Hours Scoring",
                "risk_score": res.risk_score,
            }

        return {
            "scenario": scenario,
            "blocked": False,
            "expected": "Known scenario ID",
            "actual": f"Unknown scenario '{scenario}'",
            "mechanism": "None",
            "risk_score": 0,
        }
