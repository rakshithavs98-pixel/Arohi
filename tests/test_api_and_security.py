"""End-to-end FastAPI integration and security tests (run locally with pytest)."""
import hashlib
import os
import tempfile
import unittest

from fastapi.testclient import TestClient

from app.config import Settings
from app.crypto.did import b64url_encode, generate_ed25519_keypair, sign_message
from app.main import create_app


class TestZaalimaAPIIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "api_test.db")
        self.key_path = os.path.join(self.tmpdir.name, "api_signing.pem")
        self.cfg = Settings(
            db_path=self.db_path,
            signing_key_path=self.key_path,
            redis_url="",
            dev_mode=True,
            admin_api_key="test-admin-secret",
        )
        self.app = create_app(
            db_path=self.db_path,
            redis_url="",
            signing_key_path=self.key_path,
            cfg=self.cfg,
        )
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_dashboard_and_oidc_metadata(self) -> None:
        self.assertEqual(self.client.get("/").status_code, 200)
        disc = self.client.get("/.well-known/openid-configuration")
        self.assertEqual(disc.status_code, 200)
        self.assertIn("S256", disc.json()["code_challenge_methods_supported"])
        jwks = self.client.get("/.well-known/jwks.json")
        self.assertEqual(jwks.json()["keys"][0]["alg"], "EdDSA")

    def test_full_did_lifecycle_oidc_pkce_and_revocation(self) -> None:
        priv, pub = generate_ed25519_keypair()
        reg = self.client.post("/did/register", json={"username": "rakshitha", "public_key_b64": pub})
        self.assertEqual(reg.status_code, 200)
        did = reg.json()["did"]
        self.assertIsNone(reg.json()["dev_private_key_b64"])

        # OIDC Authorization Code + PKCE S256 flow
        chal = self.client.post("/webauthn/login/options", json={"did": did}).json()
        sig = sign_message(priv, chal["nonce"])
        verifier = "my-super-secret-pkce-code-verifier-12345"
        challenge = b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())

        # Invalid redirect URI rejected
        bad_auth = self.client.post("/oauth/authorize", json={
            "client_id": "zaalima-mesh-clients",
            "redirect_uri": "https://evil.example.com/cb",
            "did": did,
            "challenge_id": chal["challenge_id"],
            "signature_b64": sig,
            "state": "xyz",
            "code_challenge": challenge,
        })
        self.assertEqual(bad_auth.status_code, 400)

        # Valid authorize + exchange
        auth = self.client.post("/oauth/authorize", json={
            "client_id": "zaalima-mesh-clients",
            "redirect_uri": "http://127.0.0.1:8000/callback",
            "did": did,
            "challenge_id": chal["challenge_id"],
            "signature_b64": sig,
            "state": "state123",
            "code_challenge": challenge,
            "nonce": "oidc-nonce-1",
        })
        self.assertEqual(auth.status_code, 200)
        code = auth.json()["code"]

        ex = self.client.post("/oauth/token/exchange", json={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": "zaalima-mesh-clients",
            "redirect_uri": "http://127.0.0.1:8000/callback",
            "code_verifier": verifier,
        })
        self.assertEqual(ex.status_code, 200)
        tok = ex.json()["access_token"]
        jti = ex.json()["jti"]

        # UserInfo works before revocation
        ui = self.client.get("/oauth/userinfo", headers={"Authorization": f"Bearer {tok}"})
        self.assertEqual(ui.status_code, 200)
        self.assertEqual(ui.json()["sub"], did)

        # Revoke -> UserInfo immediately rejected
        rev = self.client.post("/tokens/revoke", json={"jti": jti}, headers={"X-Admin-Key": "test-admin-secret"})
        self.assertEqual(rev.status_code, 200)
        ui2 = self.client.get("/oauth/userinfo", headers={"Authorization": f"Bearer {tok}"})
        self.assertEqual(ui2.status_code, 401)

    def test_attack_playground_endpoint(self) -> None:
        res = self.client.post("/api/attack-playground/run", json={"scenario": "replay_attack"})
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.json()["blocked"])


if __name__ == "__main__":
    unittest.main()
