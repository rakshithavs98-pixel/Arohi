"""Single-use cryptographic challenge manager and WebAuthn/FIDO2 options helper."""
import secrets
import time
import uuid
from typing import Any, Dict, Optional

try:
    import webauthn  # type: ignore
    WEBAUTHN_LIB_AVAILABLE = True
except ImportError:
    WEBAUTHN_LIB_AVAILABLE = False


class ChallengeManager:
    """Manages single-use cryptographic nonces and OAuth authorization codes with TTL."""

    def __init__(self, ttl_seconds: int = 120, auth_code_ttl: int = 180) -> None:
        self.ttl_seconds = ttl_seconds
        self.auth_code_ttl = auth_code_ttl
        self._challenges: Dict[str, Dict[str, Any]] = {}
        self._auth_codes: Dict[str, Dict[str, Any]] = {}

    def create_challenge(self, did: str) -> Dict[str, Any]:
        challenge_id = str(uuid.uuid4())
        nonce = secrets.token_urlsafe(32)
        expires_at = time.time() + self.ttl_seconds
        record = {
            "challenge_id": challenge_id,
            "did": did,
            "nonce": nonce,
            "expires_at": expires_at,
            "used": False,
        }
        self._challenges[challenge_id] = record
        return record

    def consume_challenge(self, challenge_id: str, did: str) -> Optional[str]:
        """Returns nonce exactly once if valid, matching DID, and unexpired; otherwise None."""
        record = self._challenges.get(challenge_id)
        if not record:
            return None
        if record["used"]:
            return None
        if record["did"] != did:
            return None
        if time.time() > record["expires_at"]:
            self._challenges.pop(challenge_id, None)
            return None
        record["used"] = True
        return str(record["nonce"])

    def expire_challenge_for_test(self, challenge_id: str) -> None:
        if challenge_id in self._challenges:
            self._challenges[challenge_id]["expires_at"] = time.time() - 10

    def create_auth_code(
        self,
        client_id: str,
        redirect_uri: str,
        did: str,
        code_challenge: str,
        scope: str,
        nonce: Optional[str],
        risk_score: int,
    ) -> str:
        code = secrets.token_urlsafe(32)
        self._auth_codes[code] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "did": did,
            "code_challenge": code_challenge,
            "scope": scope,
            "nonce": nonce,
            "risk_score": risk_score,
            "expires_at": time.time() + self.auth_code_ttl,
            "used": False,
        }
        return code

    def consume_auth_code(self, code: str) -> Optional[Dict[str, Any]]:
        rec = self._auth_codes.get(code)
        if not rec or rec["used"] or time.time() > rec["expires_at"]:
            return None
        rec["used"] = True
        return rec
