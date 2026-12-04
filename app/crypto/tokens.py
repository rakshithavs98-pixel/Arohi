"""Persistent EdDSA (Ed25519) JWT & OIDC ID Token service with JWKS export."""
import hashlib
import json
import os
import time
import uuid
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from app.crypto.did import b64url_decode, b64url_encode


class TokenError(Exception):
    pass


class EdDSATokenService:
    """Standards-aligned EdDSA (Ed25519) JWT issuer, verifier, and JWKS exporter."""

    def __init__(
        self,
        issuer: str,
        ttl_seconds: int = 900,
        key_path: Optional[str] = None,
    ) -> None:
        self.issuer = issuer
        self.ttl_seconds = ttl_seconds
        self.key_path = key_path
        self._private_key = self._load_or_create_key(key_path)
        self._public_key = self._private_key.public_key()
        pub_bytes = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.kid = f"zaalima-ed25519-{hashlib.sha256(pub_bytes).hexdigest()[:12]}"

    @staticmethod
    def _load_or_create_key(key_path: Optional[str]) -> ed25519.Ed25519PrivateKey:
        if key_path and os.path.exists(key_path):
            with open(key_path, "rb") as fh:
                loaded = serialization.load_pem_private_key(fh.read(), password=None)
                if isinstance(loaded, ed25519.Ed25519PrivateKey):
                    return loaded
        key = ed25519.Ed25519PrivateKey.generate()
        if key_path:
            os.makedirs(os.path.dirname(os.path.abspath(key_path)), exist_ok=True)
            pem = key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            with open(key_path, "wb") as fh:
                fh.write(pem)
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass
        return key

    def get_jwks(self) -> Dict[str, Any]:
        pub_bytes = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return {
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "alg": "EdDSA",
                    "use": "sig",
                    "kid": self.kid,
                    "x": b64url_encode(pub_bytes),
                }
            ]
        }

    def _sign_jwt(self, payload: Dict[str, Any]) -> str:
        header = {"alg": "EdDSA", "typ": "JWT", "kid": self.kid}
        header_b64 = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        payload_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = self._private_key.sign(signing_input)
        return f"{header_b64}.{payload_b64}.{b64url_encode(signature)}"

    def issue_token(
        self,
        subject_did: str,
        risk_score: int,
        auth_method: str = "did_ed25519",
        audience: str = "zaalima-mesh-clients",
        session_id: Optional[str] = None,
        trust_score: Optional[int] = None,
    ) -> Tuple[str, str, int]:
        now = int(time.time())
        exp = now + self.ttl_seconds
        jti = str(uuid.uuid4())
        payload: Dict[str, Any] = {
            "iss": self.issuer,
            "sub": subject_did,
            "aud": audience,
            "iat": now,
            "exp": exp,
            "jti": jti,
            "amr": [auth_method],
            "ztna_risk": risk_score,
        }
        if session_id:
            payload["sid"] = session_id
        if trust_score is not None:
            payload["trust_score"] = trust_score
        return self._sign_jwt(payload), jti, exp

    def issue_id_token(
        self,
        subject_did: str,
        username: str,
        audience: str,
        nonce: Optional[str] = None,
        auth_method: str = "did_ed25519",
    ) -> str:
        now = int(time.time())
        payload: Dict[str, Any] = {
            "iss": self.issuer,
            "sub": subject_did,
            "aud": audience,
            "iat": now,
            "exp": now + self.ttl_seconds,
            "preferred_username": username,
            "amr": [auth_method],
        }
        if nonce:
            payload["nonce"] = nonce
        return self._sign_jwt(payload)

    def verify_token(self, token: str, expected_audience: Optional[str] = None) -> Dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 3:
            raise TokenError("Malformed JWT structure")
        header_b64, payload_b64, sig_b64 = parts
        try:
            header = json.loads(b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
            sig = b64url_decode(sig_b64)
        except Exception as exc:
            raise TokenError("Invalid JWT encoding") from exc

        if header.get("alg") != "EdDSA":
            raise TokenError("Unsupported or insecure JWT algorithm (only EdDSA allowed)")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        try:
            self._public_key.verify(sig, signing_input)
        except InvalidSignature as exc:
            raise TokenError("Invalid JWT signature (possible forgery or tampering)") from exc

        now = int(time.time())
        if int(payload.get("exp", 0)) < now:
            raise TokenError("JWT has expired")
        if payload.get("iss") != self.issuer:
            raise TokenError("JWT issuer mismatch")
        if expected_audience and payload.get("aud") != expected_audience:
            raise TokenError("JWT audience mismatch")
        return payload
