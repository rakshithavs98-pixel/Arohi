"""Pydantic v2 request and response schemas for ZAALIMA IdP Mesh."""
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class DevicePosture(BaseModel):
    disk_encrypted: bool = True
    os_patched: bool = True
    rooted_or_jailbroken: bool = False
    device_name: str = "MacBook Air M1"
    user_agent: str = "Mozilla/5.0 (Macintosh; Intel Mac OS X)"


class DIDRegisterRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    display_name: Optional[str] = None
    public_key_b64: Optional[str] = Field(
        default=None,
        description="Client-generated Ed25519 public key (Base64URL). Required in non-dev mode.",
    )


class DIDRegisterResponse(BaseModel):
    did: str
    username: str
    display_name: str
    public_key_b64: str
    key_version: int
    status: str
    trust_score: int
    ledger_block_index: int
    ledger_block_hash: str
    did_document: Dict[str, Any]
    dev_private_key_b64: Optional[str] = Field(
        default=None,
        description="Only returned when public_key_b64 is omitted in DEV_MODE=true.",
    )


class DIDRotateKeyRequest(BaseModel):
    new_public_key_b64: str
    reason: str = "Scheduled key rotation"


class DIDStatusUpdateRequest(BaseModel):
    status: str = Field(..., pattern="^(ACTIVE|SUSPENDED|REVOKED)$")
    reason: str = "Administrative status update"


class ChallengeRequest(BaseModel):
    did: str


class ChallengeResponse(BaseModel):
    challenge_id: str
    nonce: str
    did: str
    expires_in: int
    rp_id: str


class WebAuthnRegisterVerifyRequest(BaseModel):
    did: str
    challenge_id: str
    credential_id: str
    public_key_b64: Optional[str] = None
    authenticator_type: str = "TouchID / Platform FIDO2"
    signature_b64: Optional[str] = None
    attestation_response: Optional[Dict[str, Any]] = None


class RiskFactor(BaseModel):
    signal: str
    impact: int
    severity: str
    detail: str


class ZTNAResult(BaseModel):
    risk_score: int
    decision: str
    severity: str
    recommended_action: str
    factors: List[RiskFactor]
    reasons: List[str]


class TokenIssueRequest(BaseModel):
    did: str
    challenge_id: str
    signature_b64: str
    ip_address: str = "127.0.0.1"
    device_posture: DevicePosture = Field(default_factory=DevicePosture)
    request_hour: Optional[int] = Field(default=None, ge=0, le=23)
    auth_method: str = "did_ed25519"
    client_id: str = "zaalima-mesh-clients"
    nonce: Optional[str] = None


class TokenResponse(BaseModel):
    access_token: str
    id_token: Optional[str] = None
    token_type: str = "Bearer"
    expires_in: int
    jti: str
    session_id: str
    did: str
    ztna: ZTNAResult


class RevokeRequest(BaseModel):
    jti: str
    reason: str = "Security officer revocation"


class OAuthClientCreateRequest(BaseModel):
    client_name: str = Field(..., min_length=2, max_length=100)
    redirect_uris: List[str] = Field(..., min_length=1)
    grant_types: List[str] = Field(default_factory=lambda: ["authorization_code"])
    scopes: List[str] = Field(default_factory=lambda: ["openid", "profile"])


class AuthorizeRequest(BaseModel):
    client_id: str
    redirect_uri: str
    did: str
    challenge_id: str
    signature_b64: str
    state: str
    code_challenge: str
    code_challenge_method: str = "S256"
    nonce: Optional[str] = None
    scope: str = "openid profile"
    ip_address: str = "127.0.0.1"
    device_posture: DevicePosture = Field(default_factory=DevicePosture)


class AuthCodeExchangeRequest(BaseModel):
    grant_type: str = "authorization_code"
    code: str
    client_id: str
    redirect_uri: str
    code_verifier: str


class IncidentUpdateRequest(BaseModel):
    status: str = Field(..., pattern="^(OPEN|INVESTIGATING|RESOLVED)$")
    resolution_notes: str = ""
    action: Optional[str] = Field(default=None, pattern="^(NONE|REVOKE_SESSIONS|SUSPEND_DID)$")


class AttackSimulationRequest(BaseModel):
    scenario: str
    target_did: Optional[str] = None
