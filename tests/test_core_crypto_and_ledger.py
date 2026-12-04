"""Unit tests for cryptography, tokens, ledger, ZTNA, trust, revocation, rate limiting, and attack playground."""
import json
import os
import sqlite3
import tempfile
import unittest

from app.auth.webauthn_flow import ChallengeManager
from app.crypto.did import (
    b64url_encode,
    build_did,
    build_did_document,
    generate_ed25519_keypair,
    key_fingerprint,
    sign_message,
    validate_ed25519_public_key,
    verify_pkce_s256,
    verify_signature,
)
from app.crypto.tokens import EdDSATokenService, TokenError
from app.ledger.blockchain import SimulatedDIDLedger
from app.repositories.database import DatabaseRepository
from app.schemas.models import DevicePosture
from app.security.rate_limit import RateLimiter
from app.security.revocation import RevocationService
from app.security.trust import IdentityTrustEngine
from app.security.ztna import ZTNAPolicyEngine
from app.services.attack_playground import AttackPlaygroundService


class TestZaalimaCoreServices(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "unit_test.db")
        self.key_path = os.path.join(self.tmpdir.name, "signing.pem")
        self.repo = DatabaseRepository(self.db_path)
        self.ledger = SimulatedDIDLedger(self.db_path)
        self.tokens = EdDSATokenService("http://127.0.0.1:8000", ttl_seconds=600, key_path=self.key_path)
        self.ztna = ZTNAPolicyEngine()
        self.trust = IdentityTrustEngine()
        self.revocation = RevocationService(self.repo, redis_url="")
        self.challenges = ChallengeManager(ttl_seconds=120)
        self.playground = AttackPlaygroundService(self.tokens, self.ztna, self.revocation, self.challenges)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_ed25519_did_and_signature_verification(self) -> None:
        priv, pub = generate_ed25519_keypair()
        self.assertTrue(validate_ed25519_public_key(pub))
        self.assertFalse(validate_ed25519_public_key("not-a-valid-key"))
        did = build_did(pub)
        self.assertTrue(did.startswith("did:zaalima:"))
        sig = sign_message(priv, "challenge-nonce-xyz")
        self.assertTrue(verify_signature(pub, "challenge-nonce-xyz", sig))
        self.assertFalse(verify_signature(pub, "tampered-nonce", sig))

    def test_pkce_s256_verification(self) -> None:
        import hashlib
        verifier = "test-pkce-verifier-string-1234567890"
        challenge = b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
        self.assertTrue(verify_pkce_s256(verifier, challenge))
        self.assertFalse(verify_pkce_s256("wrong-verifier", challenge))

    def test_persistent_signing_key_and_jwt_validation(self) -> None:
        tok, jti, _exp = self.tokens.issue_token("did:zaalima:user1", risk_score=10, audience="client-a")
        # Reload service from same key_path to verify persistence across restarts
        reloaded = EdDSATokenService("http://127.0.0.1:8000", ttl_seconds=600, key_path=self.key_path)
        self.assertEqual(reloaded.kid, self.tokens.kid)
        claims = reloaded.verify_token(tok, expected_audience="client-a")
        self.assertEqual(claims["sub"], "did:zaalima:user1")
        self.assertEqual(claims["jti"], jti)

        # Audience mismatch rejected
        with self.assertRaises(TokenError):
            reloaded.verify_token(tok, expected_audience="wrong-client")

        # alg:none rejected
        h = b64url_encode(json.dumps({"alg": "none"}).encode())
        p = b64url_encode(json.dumps({"iss": "http://127.0.0.1:8000", "sub": "x", "exp": 9999999999}).encode())
        with self.assertRaises(TokenError):
            reloaded.verify_token(f"{h}.{p}.")

    def test_ledger_anchoring_history_and_tamper_detection(self) -> None:
        _, pub = generate_ed25519_keypair()
        did = build_did(pub)
        doc = build_did_document(did, "alice", pub)
        b = self.ledger.anchor_did(did, doc, event_type="DID_REGISTER")
        self.assertEqual(b["block_index"], 2)
        self.assertTrue(self.ledger.verify_chain()["valid"])

        # Tamper directly in SQLite
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("UPDATE did_ledger SET document_json = ? WHERE block_index = 2", ('{"hacked":true}',))
        verdict = self.ledger.verify_chain()
        self.assertFalse(verdict["valid"])
        self.assertEqual(verdict["tampered_block"], 2)

    def test_ztna_decision_boundaries(self) -> None:
        # ALLOW
        r_allow = self.ztna.evaluate("192.168.1.10", DevicePosture(), request_hour=14)
        self.assertEqual(r_allow.decision, "ALLOW")
        # STEP_UP (unencrypted 25 + unpatched 20 = 45)
        r_step = self.ztna.evaluate(
            "192.168.1.10", DevicePosture(disk_encrypted=False, os_patched=False), request_hour=14
        )
        self.assertEqual(r_step.decision, "STEP_UP")
        # DENY (blocklisted IP = 75)
        r_deny = self.ztna.evaluate("185.220.101.1", DevicePosture(), request_hour=14)
        self.assertEqual(r_deny.decision, "DENY")

    def test_identity_trust_engine_and_key_rotation(self) -> None:
        _, pub1 = generate_ed25519_keypair()
        _, pub2 = generate_ed25519_keypair()
        did = build_did(pub1)
        ident = self.repo.create_identity(did, "rakshitha", "Rakshitha", pub1, key_fingerprint(pub1))
        t1 = self.trust.evaluate(ident, [], recent_failures=0, open_incidents=0, ledger_valid=True)
        self.assertEqual(t1["trust_score"], 80)

        rotated = self.repo.rotate_identity_key(did, pub2, key_fingerprint(pub2), "Routine rotation")
        assert rotated is not None
        self.assertEqual(rotated["key_version"], 2)
        t2 = self.trust.evaluate(rotated, [{"status": "ACTIVE"}], recent_failures=0, open_incidents=0, ledger_valid=True)
        self.assertEqual(t2["trust_score"], 100)

    def test_hybrid_revocation_persistence_and_rate_limiter(self) -> None:
        self.assertFalse(self.revocation.is_revoked("jti-123"))
        self.revocation.revoke("jti-123", reason="Unit test", did="did:zaalima:test")
        self.assertTrue(self.revocation.is_revoked("jti-123"))

        # Re-instantiate to verify SQLite persistence warms Bloom filter on restart
        reloaded_rev = RevocationService(self.repo, redis_url="redis://127.0.0.1:1")  # deliberate unreachable port
        self.assertIn("in-memory-bloom", reloaded_rev.backend)
        self.assertTrue(reloaded_rev.is_revoked("jti-123"))

        rl = RateLimiter(max_requests=2, window_seconds=60)
        self.assertTrue(rl.allow("10.0.0.1"))
        self.assertTrue(rl.allow("10.0.0.1"))
        self.assertFalse(rl.allow("10.0.0.1"))

    def test_all_10_attack_playground_scenarios(self) -> None:
        scenarios = self.playground.list_scenarios()
        self.assertEqual(len(scenarios), 10)
        for s in scenarios:
            res = self.playground.run(s["id"])
            self.assertTrue(res["blocked"], f"Scenario {s['id']} was not blocked: {res}")


if __name__ == "__main__":
    unittest.main()
