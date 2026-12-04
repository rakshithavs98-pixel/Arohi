"""AROHI Decentralized Zero-Trust Identity Provider (IdP) Mesh — FastAPI Application."""
import os
import secrets
import uuid
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.config import Settings, settings as default_settings
from app.crypto.did import (
    build_did,
    build_did_document,
    generate_ed25519_keypair,
    key_fingerprint,
    sign_message,
    validate_ed25519_public_key,
    verify_pkce_s256,
    verify_signature,
)
from app.crypto.tokens import TokenError
from app.schemas.models import (
    AttackSimulationRequest,
    AuthCodeExchangeRequest,
    AuthorizeRequest,
    ChallengeRequest,
    ChallengeResponse,
    DIDRegisterRequest,
    DIDRegisterResponse,
    DIDRotateKeyRequest,
    DIDStatusUpdateRequest,
    IncidentUpdateRequest,
    OAuthClientCreateRequest,
    RevokeRequest,
    TokenIssueRequest,
    TokenResponse,
    WebAuthnRegisterVerifyRequest,
)
from app.services.container import ServiceContainer


def create_app(
    db_path: Optional[str] = None,
    redis_url: Optional[str] = None,
    signing_key_path: Optional[str] = None,
    cfg: Optional[Settings] = None,
) -> FastAPI:
    active_cfg = cfg or default_settings
    svc = ServiceContainer(
        db_path=db_path,
        redis_url=redis_url,
        signing_key_path=signing_key_path,
        cfg=active_cfg,
    )

    app = FastAPI(
        title="AROHI — Decentralized Zero-Trust Identity Provider Mesh",
        version="2.0.0",
        description="Passwordless Ed25519 DID + WebAuthn IdP with Adaptive ZTNA, Identity Trust Intelligence, Hash-Chained Ledger, and Hybrid Bloom Revocation.",
    )
    app.state.svc = svc

    app.add_middleware(
        CORSMiddleware,
        allow_origins=active_cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["*"],
    )

    base_dir = os.path.dirname(os.path.abspath(__file__))
    static_dir = os.path.join(base_dir, "static")
    templates_dir = os.path.join(base_dir, "templates")
    if os.path.isdir(static_dir):
        app.mount("/static", StaticFiles(directory=static_dir), name="static")
    templates = Jinja2Templates(directory=templates_dir)

    @app.middleware("http")
    async def security_and_rate_limit_middleware(request: Request, call_next):
        client_ip = request.client.host if request.client else "127.0.0.1"
        if not svc.rate_limiter.allow(client_ip):
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded. Please retry shortly."},
            )
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    # --- Helpers ---
    def _recompute_trust(did: str) -> Dict[str, Any]:
        ident = svc.repo.get_identity(did)
        if not ident:
            return {"trust_score": 0, "tier": "UNKNOWN", "factors": []}
        creds = svc.repo.list_webauthn_credentials(did)
        failures = svc.repo.count_recent_failures(did)
        incidents = [i for i in svc.repo.list_incidents(100) if i["did"] == did and i["status"] != "RESOLVED"]
        ledger_ok = svc.ledger.verify_chain().get("valid", False)
        result = svc.trust.evaluate(ident, creds, failures, len(incidents), ledger_ok)
        svc.repo.update_trust_score(did, result["trust_score"], result["factors"])
        return result

    def _require_admin(x_admin_key: Optional[str] = Header(default=None)) -> None:
        # Allow local dashboard UI calls in DEV_MODE when header matches or is omitted from localhost
        if x_admin_key == active_cfg.admin_api_key:
            return
        if active_cfg.dev_mode and x_admin_key is None:
            return
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing X-Admin-Key")

    def _extract_bearer(authorization: Optional[str] = Header(default=None)) -> str:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing Bearer token")
        return authorization.split(" ", 1)[1].strip()

    # =========================================================================
    # 1. OIDC / OAuth 2.0 Discovery, JWKS, Clients, Authorize + PKCE, UserInfo
    # =========================================================================
    @app.get("/.well-known/openid-configuration", tags=["OIDC / OAuth 2.0"])
    def openid_configuration() -> Dict[str, Any]:
        iss = active_cfg.issuer.rstrip("/")
        return {
            "issuer": iss,
            "authorization_endpoint": f"{iss}/oauth/authorize",
            "token_endpoint": f"{iss}/oauth/token",
            "token_exchange_endpoint": f"{iss}/oauth/token/exchange",
            "userinfo_endpoint": f"{iss}/oauth/userinfo",
            "jwks_uri": f"{iss}/.well-known/jwks.json",
            "revocation_endpoint": f"{iss}/tokens/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["EdDSA"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["openid", "profile"],
        }

    @app.get("/.well-known/jwks.json", tags=["OIDC / OAuth 2.0"])
    def jwks() -> Dict[str, Any]:
        return svc.tokens.get_jwks()

    @app.get("/api/clients", tags=["Developer Portal"])
    def list_clients() -> List[Dict[str, Any]]:
        return svc.repo.list_oauth_clients()

    @app.post("/api/clients", tags=["Developer Portal"], dependencies=[Depends(_require_admin)])
    def register_client(payload: OAuthClientCreateRequest) -> Dict[str, Any]:
        client_id = f"zaalima-{secrets.token_hex(6)}"
        client = svc.repo.create_oauth_client(
            client_id=client_id,
            client_name=payload.client_name,
            redirect_uris=payload.redirect_uris,
            grant_types=payload.grant_types,
            scopes=payload.scopes,
        )
        svc.repo.record_audit("CLIENT_REGISTER", "admin", "127.0.0.1", 0, "ALLOW", f"Registered client {client_id}")
        return client

    @app.post("/oauth/authorize", tags=["OIDC / OAuth 2.0"])
    def authorize(payload: AuthorizeRequest) -> Dict[str, Any]:
        client = svc.repo.get_oauth_client(payload.client_id)
        if not client:
            raise HTTPException(status_code=400, detail="Unknown OAuth client_id")
        if payload.redirect_uri not in client["redirect_uris"]:
            raise HTTPException(status_code=400, detail="Unregistered redirect_uri")
        if payload.code_challenge_method != "S256":
            raise HTTPException(status_code=400, detail="Only PKCE S256 is supported")

        ident = svc.repo.get_identity(payload.did)
        if not ident or ident["status"] != "ACTIVE":
            raise HTTPException(status_code=403, detail="Identity not found or not ACTIVE")

        nonce_val = svc.challenges.consume_challenge(payload.challenge_id, payload.did)
        if not nonce_val:
            svc.repo.record_audit("AUTH_REPLAY", payload.did, payload.ip_address, 85, "BLOCKED", "Invalid/reused challenge")
            raise HTTPException(status_code=401, detail="Invalid, expired, or replayed challenge")

        if not verify_signature(ident["current_public_key_b64"], nonce_val, payload.signature_b64):
            svc.repo.record_audit("AUTH_BAD_SIG", payload.did, payload.ip_address, 90, "BLOCKED", "Ed25519 signature invalid")
            raise HTTPException(status_code=401, detail="Invalid Ed25519 signature")

        ztna_res = svc.ztna.evaluate(
            ip_address=payload.ip_address,
            device_posture=payload.device_posture,
            recent_failures=svc.repo.count_recent_failures(payload.did),
        )
        if ztna_res.decision == "DENY":
            svc.repo.record_audit("LOGIN_DENY", payload.did, payload.ip_address, ztna_res.risk_score, "DENY", "; ".join(ztna_res.reasons))
            svc.repo.create_incident(
                "ZTNA_POLICY_BREACH", "CRITICAL", payload.did, payload.ip_address,
                f"Authorization blocked (risk={ztna_res.risk_score}): {'; '.join(ztna_res.reasons)}",
                ztna_res.recommended_action,
            )
            raise HTTPException(status_code=403, detail={"message": "Zero-Trust Policy Denied", "ztna": ztna_res.model_dump()})

        code = svc.challenges.create_auth_code(
            client_id=payload.client_id,
            redirect_uri=payload.redirect_uri,
            did=payload.did,
            code_challenge=payload.code_challenge,
            scope=payload.scope,
            nonce=payload.nonce,
            risk_score=ztna_res.risk_score,
        )
        svc.repo.record_audit("AUTH_CODE_ISSUED", payload.did, payload.ip_address, ztna_res.risk_score, "ALLOW", f"Issued code for {payload.client_id}")
        return {"code": code, "state": payload.state, "redirect_uri": payload.redirect_uri, "ztna": ztna_res.model_dump()}

    @app.post("/oauth/token/exchange", tags=["OIDC / OAuth 2.0"])
    def exchange_auth_code(payload: AuthCodeExchangeRequest) -> Dict[str, Any]:
        if payload.grant_type != "authorization_code":
            raise HTTPException(status_code=400, detail="Unsupported grant_type")
        rec = svc.challenges.consume_auth_code(payload.code)
        if not rec:
            raise HTTPException(status_code=400, detail="Invalid, expired, or already used authorization code")
        if rec["client_id"] != payload.client_id or rec["redirect_uri"] != payload.redirect_uri:
            raise HTTPException(status_code=400, detail="Client or redirect_uri mismatch")
        if not verify_pkce_s256(payload.code_verifier, rec["code_challenge"]):
            raise HTTPException(status_code=400, detail="PKCE S256 verification failed")

        ident = svc.repo.get_identity(rec["did"])
        if not ident or ident["status"] != "ACTIVE":
            raise HTTPException(status_code=403, detail="Identity is no longer active")

        session_id = f"sess-{uuid.uuid4().hex[:12]}"
        access_token, jti, exp = svc.tokens.issue_token(
            subject_did=rec["did"],
            risk_score=rec["risk_score"],
            auth_method="oidc_pkce_did",
            audience=payload.client_id,
            session_id=session_id,
            trust_score=ident["trust_score"],
        )
        id_token = svc.tokens.issue_id_token(
            subject_did=rec["did"],
            username=ident["username"],
            audience=payload.client_id,
            nonce=rec.get("nonce"),
            auth_method="oidc_pkce_did",
        )
        svc.repo.create_session(
            session_id=session_id,
            jti=jti,
            did=rec["did"],
            client_id=payload.client_id,
            ip_address="127.0.0.1",
            device_name="OIDC Relying Party",
            auth_method="oidc_pkce_did",
            risk_score=rec["risk_score"],
            expires_at=exp,
        )
        return {
            "access_token": access_token,
            "id_token": id_token,
            "token_type": "Bearer",
            "expires_in": active_cfg.token_ttl_seconds,
            "jti": jti,
            "session_id": session_id,
        }

    # =========================================================================
    # 2. DID Lifecycle Management
    # =========================================================================
    @app.post("/did/register", response_model=DIDRegisterResponse, tags=["DID Lifecycle"])
    def register_did(payload: DIDRegisterRequest) -> DIDRegisterResponse:
        dev_priv: Optional[str] = None
        if payload.public_key_b64:
            if not validate_ed25519_public_key(payload.public_key_b64):
                raise HTTPException(status_code=400, detail="Invalid Ed25519 public_key_b64")
            pub_b64 = payload.public_key_b64
        else:
            if not active_cfg.dev_mode:
                raise HTTPException(
                    status_code=400,
                    detail="public_key_b64 is required when DEV_MODE=false (server never generates user private keys in production).",
                )
            dev_priv, pub_b64 = generate_ed25519_keypair()

        did = build_did(pub_b64)
        if svc.repo.get_identity(did):
            raise HTTPException(status_code=409, detail="DID already registered")

        display = payload.display_name or payload.username
        doc = build_did_document(did, payload.username, pub_b64, version=1, status="ACTIVE")
        block = svc.ledger.anchor_did(did, doc, event_type="DID_REGISTER")
        ident = svc.repo.create_identity(
            did=did,
            username=payload.username,
            display_name=display,
            public_key_b64=pub_b64,
            fingerprint=key_fingerprint(pub_b64),
        )
        trust_info = _recompute_trust(did)
        svc.repo.record_audit("REGISTER", did, "127.0.0.1", 0, "ALLOW", f"Registered DID for {payload.username} at block #{block['block_index']}")
        return DIDRegisterResponse(
            did=did,
            username=ident["username"],
            display_name=ident["display_name"],
            public_key_b64=pub_b64,
            key_version=1,
            status="ACTIVE",
            trust_score=trust_info["trust_score"],
            ledger_block_index=block["block_index"],
            ledger_block_hash=block["block_hash"],
            did_document=doc,
            dev_private_key_b64=dev_priv,
        )

    @app.get("/api/identities", tags=["DID Lifecycle"])
    def list_identities() -> List[Dict[str, Any]]:
        return svc.repo.list_identities()

    @app.get("/did/{did}", tags=["DID Lifecycle"])
    def resolve_did(did: str) -> Dict[str, Any]:
        ident = svc.repo.get_identity(did)
        resolved = svc.ledger.resolve_did(did)
        if not ident or not resolved:
            raise HTTPException(status_code=404, detail="DID not found")
        return {
            "identity": ident,
            "ledger": resolved,
            "keys": svc.repo.list_identity_keys(did),
            "credentials": svc.repo.list_webauthn_credentials(did),
            "trust_history": svc.repo.get_trust_history(did),
        }

    @app.post("/did/{did}/rotate", tags=["DID Lifecycle"], dependencies=[Depends(_require_admin)])
    def rotate_did_key(did: str, payload: DIDRotateKeyRequest) -> Dict[str, Any]:
        if not validate_ed25519_public_key(payload.new_public_key_b64):
            raise HTTPException(status_code=400, detail="Invalid Ed25519 new_public_key_b64")
        ident = svc.repo.get_identity(did)
        if not ident:
            raise HTTPException(status_code=404, detail="DID not found")
        prev_keys = svc.repo.list_identity_keys(did)
        updated = svc.repo.rotate_identity_key(
            did, payload.new_public_key_b64, key_fingerprint(payload.new_public_key_b64), payload.reason
        )
        assert updated is not None
        doc = build_did_document(
            did=did,
            username=updated["username"],
            public_key_b64=updated["current_public_key_b64"],
            version=updated["key_version"],
            status=updated["status"],
            previous_keys=[
                {"id": k["key_id"], "publicKeyBase64Url": k["public_key_b64"], "version": k["version"], "status": "ROTATED"}
                for k in prev_keys
            ],
        )
        block = svc.ledger.anchor_did(did, doc, event_type="KEY_ROTATE")
        trust_info = _recompute_trust(did)
        svc.repo.record_audit("KEY_ROTATE", did, "127.0.0.1", 0, "ALLOW", f"Rotated to key v{updated['key_version']}: {payload.reason}")
        return {"identity": updated, "ledger_block": block, "trust": trust_info}

    @app.post("/did/{did}/status", tags=["DID Lifecycle"], dependencies=[Depends(_require_admin)])
    def update_did_status(did: str, payload: DIDStatusUpdateRequest) -> Dict[str, Any]:
        ident = svc.repo.get_identity(did)
        if not ident:
            raise HTTPException(status_code=404, detail="DID not found")
        updated = svc.repo.update_identity_status(did, payload.status)
        assert updated is not None
        doc = build_did_document(
            did=did,
            username=updated["username"],
            public_key_b64=updated["current_public_key_b64"],
            version=updated["key_version"],
            status=payload.status,
        )
        block = svc.ledger.anchor_did(did, doc, event_type=f"DID_{payload.status}")
        revoked_jtis: List[str] = []
        if payload.status in ("SUSPENDED", "REVOKED"):
            revoked_jtis = svc.repo.revoke_all_sessions_for_did(did, f"Identity {payload.status}: {payload.reason}")
            for jti in revoked_jtis:
                svc.revocation.revoke(jti, reason=f"Identity {payload.status}", did=did)
        trust_info = _recompute_trust(did)
        svc.repo.record_audit("DID_STATUS", did, "127.0.0.1", 0, "ALLOW", f"Status -> {payload.status} ({payload.reason})")
        return {"identity": updated, "ledger_block": block, "revoked_sessions": len(revoked_jtis), "trust": trust_info}

    @app.get("/did/{did}/history", tags=["DID Lifecycle"])
    def did_history(did: str) -> List[Dict[str, Any]]:
        return svc.ledger.get_did_history(did)

    @app.get("/did/{did}/trust", tags=["Identity Trust"])
    def did_trust(did: str) -> Dict[str, Any]:
        if not svc.repo.get_identity(did):
            raise HTTPException(status_code=404, detail="DID not found")
        return {"current": _recompute_trust(did), "history": svc.repo.get_trust_history(did)}

    # =========================================================================
    # 3. WebAuthn & Passwordless Authentication + ZTNA
    # =========================================================================
    @app.post("/webauthn/login/options", response_model=ChallengeResponse, tags=["WebAuthn & Auth"])
    def login_options(payload: ChallengeRequest) -> ChallengeResponse:
        ident = svc.repo.get_identity(payload.did)
        if not ident:
            raise HTTPException(status_code=404, detail="DID not found")
        if ident["status"] != "ACTIVE":
            raise HTTPException(status_code=403, detail=f"Identity is {ident['status']}")
        rec = svc.challenges.create_challenge(payload.did)
        return ChallengeResponse(
            challenge_id=rec["challenge_id"],
            nonce=rec["nonce"],
            did=payload.did,
            expires_in=active_cfg.challenge_ttl_seconds,
            rp_id=active_cfg.rp_id,
        )

    @app.post("/webauthn/register/verify", tags=["WebAuthn & Auth"])
    def register_webauthn(payload: WebAuthnRegisterVerifyRequest) -> Dict[str, Any]:
        ident = svc.repo.get_identity(payload.did)
        if not ident or ident["status"] != "ACTIVE":
            raise HTTPException(status_code=404, detail="Active DID not found")
        nonce = svc.challenges.consume_challenge(payload.challenge_id, payload.did)
        if not nonce:
            raise HTTPException(status_code=401, detail="Invalid or expired registration challenge")

        # Verify cryptographic proof of DID ownership when binding credential
        if payload.signature_b64:
            if not verify_signature(ident["current_public_key_b64"], nonce, payload.signature_b64):
                raise HTTPException(status_code=401, detail="Invalid Ed25519 signature binding credential")
        elif not active_cfg.dev_mode:
            raise HTTPException(status_code=400, detail="Cryptographic signature or WebAuthn attestation required")

        cred = svc.repo.save_webauthn_credential(
            did=payload.did,
            credential_id=payload.credential_id,
            public_key_b64=payload.public_key_b64 or ident["current_public_key_b64"],
            authenticator_type=payload.authenticator_type,
        )
        trust = _recompute_trust(payload.did)
        svc.repo.record_audit("WEBAUTHN_BIND", payload.did, "127.0.0.1", 0, "ALLOW", f"Bound {payload.authenticator_type}")
        return {"status": "registered", "credential": cred, "trust": trust}

    @app.post("/api/credentials/{credential_id}/revoke", tags=["WebAuthn & Auth"], dependencies=[Depends(_require_admin)])
    def revoke_credential(credential_id: str) -> Dict[str, Any]:
        ok = svc.repo.revoke_webauthn_credential(credential_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Credential not found")
        svc.repo.record_audit("CREDENTIAL_REVOKE", "admin", "127.0.0.1", 0, "ALLOW", f"Revoked credential {credential_id}")
        return {"status": "revoked", "credential_id": credential_id}

    @app.post("/oauth/token", response_model=TokenResponse, tags=["WebAuthn & Auth"])
    def issue_token(payload: TokenIssueRequest) -> TokenResponse:
        ident = svc.repo.get_identity(payload.did)
        if not ident:
            raise HTTPException(status_code=404, detail="DID not found")
        if ident["status"] != "ACTIVE":
            svc.repo.record_audit("LOGIN_DENY", payload.did, payload.ip_address, 95, "DENY", f"Identity status is {ident['status']}")
            raise HTTPException(status_code=403, detail=f"Identity is {ident['status']}")

        nonce = svc.challenges.consume_challenge(payload.challenge_id, payload.did)
        if not nonce:
            svc.repo.record_audit("REPLAY_BLOCKED", payload.did, payload.ip_address, 85, "BLOCKED", "Reused, unknown, or expired challenge")
            svc.repo.create_incident(
                "REPLAY_ATTACK", "HIGH", payload.did, payload.ip_address,
                "Blocked authentication attempt with replayed or expired challenge nonce.",
                "Investigate client origin and rotate DID key if compromise is suspected.",
            )
            _recompute_trust(payload.did)
            raise HTTPException(status_code=401, detail="Invalid, expired, or replayed challenge")

        if not verify_signature(ident["current_public_key_b64"], nonce, payload.signature_b64):
            svc.repo.record_audit("SIG_INVALID", payload.did, payload.ip_address, 90, "BLOCKED", "Ed25519 signature verification failed")
            svc.repo.create_incident(
                "INVALID_SIGNATURE", "HIGH", payload.did, payload.ip_address,
                "Cryptographic Ed25519 signature mismatch on login challenge.",
                "Possible MITM tampering or rogue key attempt. Inspect network path.",
            )
            _recompute_trust(payload.did)
            raise HTTPException(status_code=401, detail="Invalid cryptographic signature")

        recent_failures = svc.repo.count_recent_failures(payload.did)
        ztna_res = svc.ztna.evaluate(
            ip_address=payload.ip_address,
            device_posture=payload.device_posture,
            request_hour=payload.request_hour,
            recent_failures=recent_failures,
        )

        if ztna_res.decision == "DENY":
            svc.repo.record_audit("LOGIN_DENY", payload.did, payload.ip_address, ztna_res.risk_score, "DENY", "; ".join(ztna_res.reasons))
            svc.repo.create_incident(
                "ZTNA_POLICY_BREACH", "CRITICAL", payload.did, payload.ip_address,
                f"Zero-Trust denied login (score={ztna_res.risk_score}): {'; '.join(ztna_res.reasons)}",
                ztna_res.recommended_action,
            )
            _recompute_trust(payload.did)
            raise HTTPException(status_code=403, detail={"message": "Zero-Trust Policy Denied", "ztna": ztna_res.model_dump()})

        if ztna_res.decision == "STEP_UP" and payload.auth_method != "webauthn_biometric":
            svc.repo.record_audit("LOGIN_STEP_UP", payload.did, payload.ip_address, ztna_res.risk_score, "STEP_UP", "; ".join(ztna_res.reasons))
            raise HTTPException(
                status_code=403,
                detail={"message": "Step-up hardware/biometric authentication required", "ztna": ztna_res.model_dump()},
            )

        session_id = f"sess-{uuid.uuid4().hex[:12]}"
        access_token, jti, exp = svc.tokens.issue_token(
            subject_did=payload.did,
            risk_score=ztna_res.risk_score,
            auth_method=payload.auth_method,
            audience=payload.client_id,
            session_id=session_id,
            trust_score=ident["trust_score"],
        )
        id_token = svc.tokens.issue_id_token(
            subject_did=payload.did,
            username=ident["username"],
            audience=payload.client_id,
            nonce=payload.nonce,
            auth_method=payload.auth_method,
        )
        svc.repo.create_session(
            session_id=session_id,
            jti=jti,
            did=payload.did,
            client_id=payload.client_id,
            ip_address=payload.ip_address,
            device_name=payload.device_posture.device_name,
            auth_method=payload.auth_method,
            risk_score=ztna_res.risk_score,
            expires_at=exp,
        )
        svc.repo.record_audit("LOGIN_ALLOW", payload.did, payload.ip_address, ztna_res.risk_score, "ALLOW", f"Issued JWT jti={jti[:8]}")
        return TokenResponse(
            access_token=access_token,
            id_token=id_token,
            expires_in=active_cfg.token_ttl_seconds,
            jti=jti,
            session_id=session_id,
            did=payload.did,
            ztna=ztna_res,
        )

    @app.get("/oauth/userinfo", tags=["OIDC / OAuth 2.0"])
    def userinfo(token: str = Depends(_extract_bearer)) -> Dict[str, Any]:
        try:
            claims = svc.tokens.verify_token(token)
        except TokenError as exc:
            svc.repo.record_audit("TOKEN_INVALID", "unknown", "127.0.0.1", 95, "BLOCKED", str(exc))
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        jti = str(claims.get("jti", ""))
        if svc.revocation.is_revoked(jti):
            svc.repo.record_audit("REVOKED_TOKEN_USE", claims["sub"], "127.0.0.1", 80, "BLOCKED", f"Revoked jti={jti[:8]}")
            raise HTTPException(status_code=401, detail="Token has been revoked")

        ident = svc.repo.get_identity(claims["sub"])
        if not ident or ident["status"] != "ACTIVE":
            raise HTTPException(status_code=403, detail="Identity is suspended or revoked")

        return {
            "sub": claims["sub"],
            "preferred_username": ident["username"],
            "name": ident["display_name"],
            "trust_score": ident["trust_score"],
            "ztna_risk": claims.get("ztna_risk"),
            "amr": claims.get("amr", []),
            "jti": jti,
        }

    # =========================================================================
    # 4. Sessions, Revocation, Ledger, Incidents, Trust Graph, Playground
    # =========================================================================
    @app.get("/api/sessions", tags=["Sessions & Revocation"])
    def list_sessions() -> List[Dict[str, Any]]:
        return svc.repo.list_sessions(50)

    @app.post("/tokens/revoke", tags=["Sessions & Revocation"], dependencies=[Depends(_require_admin)])
    def revoke_token(payload: RevokeRequest) -> Dict[str, Any]:
        sess = svc.repo.get_session_by_jti(payload.jti)
        did = sess["did"] if sess else "unknown"
        svc.revocation.revoke(payload.jti, reason=payload.reason, did=did)
        svc.repo.record_audit("REVOKE", did, "127.0.0.1", 0, "REVOKED", f"Revoked jti={payload.jti[:8]} ({payload.reason})")
        return {"status": "revoked", "jti": payload.jti, "backend": svc.revocation.backend}

    @app.get("/ledger/verify", tags=["Ledger"])
    def verify_ledger() -> Dict[str, Any]:
        return svc.ledger.verify_chain()

    @app.get("/ledger/blocks", tags=["Ledger"])
    def list_ledger_blocks(limit: int = 50) -> List[Dict[str, Any]]:
        return svc.ledger.list_blocks(limit=limit)

    @app.get("/api/incidents", tags=["Security Incidents"])
    def list_incidents() -> List[Dict[str, Any]]:
        return svc.repo.list_incidents(50)

    @app.post("/api/incidents/{incident_id}", tags=["Security Incidents"], dependencies=[Depends(_require_admin)])
    def update_incident(incident_id: int, payload: IncidentUpdateRequest) -> Dict[str, Any]:
        inc = svc.repo.update_incident(incident_id, payload.status, payload.resolution_notes)
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        if payload.action == "REVOKE_SESSIONS" and inc["did"]:
            jtis = svc.repo.revoke_all_sessions_for_did(inc["did"], f"Incident #{incident_id} response")
            for jti in jtis:
                svc.revocation.revoke(jti, reason=f"Incident #{incident_id}", did=inc["did"])
        elif payload.action == "SUSPEND_DID" and inc["did"]:
            svc.repo.update_identity_status(inc["did"], "SUSPENDED")
            jtis = svc.repo.revoke_all_sessions_for_did(inc["did"], f"Incident #{incident_id} suspension")
            for jti in jtis:
                svc.revocation.revoke(jti, reason=f"Incident #{incident_id}", did=inc["did"])
            _recompute_trust(inc["did"])
        svc.repo.record_audit("INCIDENT_UPDATE", inc["did"], "127.0.0.1", 0, "ALLOW", f"Incident #{incident_id} -> {payload.status} (action={payload.action})")
        return inc

    @app.get("/api/trust-graph", tags=["Identity Trust"])
    def trust_graph() -> Dict[str, Any]:
        identities = svc.repo.list_identities()
        creds = svc.repo.list_webauthn_credentials()
        incidents = svc.repo.list_incidents(50)
        nodes: List[Dict[str, Any]] = []
        edges: List[Dict[str, Any]] = []
        for ident in identities:
            nodes.append({
                "id": ident["did"],
                "type": "DID",
                "label": ident["username"],
                "status": ident["status"],
                "trust_score": ident["trust_score"],
            })
        for c in creds:
            cid = f"cred:{c['credential_id'][:10]}"
            nodes.append({"id": cid, "type": "DEVICE", "label": c["authenticator_type"], "status": c["status"]})
            edges.append({"source": c["did"], "target": cid, "relation": "BOUND_DEVICE"})
        for inc in incidents:
            iid = f"inc:{inc['id']}"
            nodes.append({"id": iid, "type": "INCIDENT", "label": inc["incident_type"], "status": inc["status"], "severity": inc["severity"]})
            edges.append({"source": inc["did"], "target": iid, "relation": "TRIGGERED"})
        return {"nodes": nodes, "edges": edges}

    @app.get("/api/attack-playground/scenarios", tags=["Attack Playground"])
    def playground_scenarios() -> List[Dict[str, str]]:
        return svc.playground.list_scenarios()

    @app.post("/api/attack-playground/run", tags=["Attack Playground"])
    def run_attack_simulation(payload: AttackSimulationRequest) -> Dict[str, Any]:
        if not active_cfg.dev_mode:
            raise HTTPException(status_code=403, detail="Attack Playground is only available when DEV_MODE=true")
        result = svc.playground.run(payload.scenario)
        svc.repo.record_audit(
            "ATTACK_SIMULATION",
            payload.target_did or "playground",
            "127.0.0.1",
            int(result.get("risk_score", 0)),
            "BLOCKED" if result.get("blocked") else "ALLOW",
            f"[{payload.scenario}] {result.get('actual', '')}",
        )
        return result

    @app.get("/api/admin/overview", tags=["Admin"])
    def admin_overview() -> Dict[str, Any]:
        return {
            "metrics": svc.repo.dashboard_metrics(),
            "ledger_integrity": svc.ledger.verify_chain(),
            "revocation": svc.revocation.stats(),
            "recent_events": svc.repo.recent_audits(30),
            "identities": svc.repo.list_identities(),
            "sessions": svc.repo.list_sessions(25),
            "incidents": svc.repo.list_incidents(25),
        }

    @app.get("/api/settings", tags=["Admin"])
    def get_settings() -> Dict[str, Any]:
        return {
            "issuer": active_cfg.issuer,
            "rp_id": active_cfg.rp_id,
            "dev_mode": active_cfg.dev_mode,
            "token_ttl_seconds": active_cfg.token_ttl_seconds,
            "challenge_ttl_seconds": active_cfg.challenge_ttl_seconds,
            "ztna_step_up_threshold": active_cfg.ztna_step_up_threshold,
            "ztna_deny_threshold": active_cfg.ztna_deny_threshold,
            "revocation_backend": svc.revocation.stats(),
            "jwks_kid": svc.tokens.kid,
        }

    # --- Development-only local helpers ---
    @app.post("/dev/keygen", tags=["Dev Helpers"])
    def dev_keygen() -> Dict[str, str]:
        if not active_cfg.dev_mode:
            raise HTTPException(status_code=403, detail="Disabled when DEV_MODE=false")
        priv, pub = generate_ed25519_keypair()
        return {"private_key_b64": priv, "public_key_b64": pub, "did": build_did(pub)}

    @app.post("/dev/sign", tags=["Dev Helpers"])
    def dev_sign(body: Dict[str, str]) -> Dict[str, str]:
        if not active_cfg.dev_mode:
            raise HTTPException(status_code=403, detail="Disabled when DEV_MODE=false")
        return {"signature_b64": sign_message(body["private_key_b64"], body["nonce"])}

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "dashboard.html")

    return app


app = create_app()
