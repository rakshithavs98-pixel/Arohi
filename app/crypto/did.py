"""Ed25519 cryptographic primitives, DID document builders, and PKCE S256 helpers."""
import base64
import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def generate_ed25519_keypair() -> Tuple[str, str]:
    """Generate an Ed25519 key pair returned as Base64URL (private, public)."""
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return b64url_encode(priv_bytes), b64url_encode(pub_bytes)


def validate_ed25519_public_key(public_key_b64: str) -> bool:
    try:
        raw = b64url_decode(public_key_b64)
        ed25519.Ed25519PublicKey.from_public_bytes(raw)
        return len(raw) == 32
    except Exception:
        return False


def key_fingerprint(public_key_b64: str) -> str:
    return hashlib.sha256(public_key_b64.encode("utf-8")).hexdigest()[:20]


def build_did(public_key_b64: str) -> str:
    return f"did:zaalima:{key_fingerprint(public_key_b64)}"


def build_did_document(
    did: str,
    username: str,
    public_key_b64: str,
    version: int = 1,
    status: str = "ACTIVE",
    previous_keys: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    key_id = f"{did}#key-{version}"
    now = datetime.now(timezone.utc).isoformat()
    verification_methods: List[Dict[str, Any]] = [
        {
            "id": key_id,
            "type": "Ed25519VerificationKey2020",
            "controller": did,
            "publicKeyBase64Url": public_key_b64,
            "version": version,
            "status": "ACTIVE" if status == "ACTIVE" else status,
        }
    ]
    if previous_keys:
        verification_methods.extend(previous_keys)

    return {
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "controller": did,
        "username": username,
        "status": status,
        "version": version,
        "updated": now,
        "verificationMethod": verification_methods,
        "authentication": [key_id] if status == "ACTIVE" else [],
    }


def sign_message(private_key_b64: str, message: str) -> str:
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(b64url_decode(private_key_b64))
    sig = priv.sign(message.encode("utf-8"))
    return b64url_encode(sig)


def verify_signature(public_key_b64: str, message: str, signature_b64: str) -> bool:
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(b64url_decode(public_key_b64))
        pub.verify(b64url_decode(signature_b64), message.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError, Exception):
        return False


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    computed = b64url_encode(digest)
    return computed == code_challenge
