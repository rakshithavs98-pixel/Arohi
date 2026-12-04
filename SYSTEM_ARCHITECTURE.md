# AROHI — System Architecture

## 1. Modular Monolith Architecture
ZAALIMA uses a clean 6-layer modular monolithic architecture inside FastAPI so it runs locally with zero external cloud dependencies while maintaining clear service boundaries.

```mermaid
flowchart TB
    UI[Presentation Layer: 9-View SOC Dashboard & SVG Trust Graph]
    API[API Layer: FastAPI OIDC, DID, WebAuthn, ZTNA & Admin Routes]
    SVC[Application Services: Container, Attack Playground, Incident Logic]
    SEC[Security & Crypto: Ed25519 DID, EdDSA JWT, ZTNA, Trust Engine, Revocation]
    DATA[Data Layer: SQLite DatabaseRepository + SHA-256 Hash-Chained Ledger]
    INFRA[Infrastructure: Optional Redis Bloom, Docker, Traefik TLS]

    UI --> API --> SVC --> SEC --> DATA
    SEC --> INFRA
```

## 2. DID Registration & Ledger Anchoring Sequence
```mermaid
sequenceDiagram
    participant C as Client / Browser
    participant API as FastAPI IdP
    participant L as SHA-256 Ledger
    participant DB as SQLite Repo

    C->>API: POST /did/register (username, public_key_b64)
    API->>API: Validate Ed25519 key & derive did:zaalima:<fp>
    API->>L: anchor_did(did, did_document, DID_REGISTER)
    L-->>API: block_index, block_hash
    API->>DB: create_identity + initial identity_key + trust_score
    API-->>C: 200 OK (DID, block_hash, trust_score)
```

## 3. Passwordless Authentication & ZTNA Evaluation Flow
```mermaid
sequenceDiagram
    participant C as Client + TouchID/Key
    participant API as FastAPI IdP
    participant CH as ChallengeManager
    participant ZT as ZTNA Engine
    participant TOK as EdDSA Token Service

    C->>API: POST /webauthn/login/options {did}
    API->>CH: create_challenge(did)
    CH-->>C: challenge_id, nonce (120s TTL)
    C->>C: Sign nonce with Ed25519 / WebAuthn
    C->>API: POST /oauth/token {did, challenge_id, signature_b64, posture}
    API->>CH: consume_challenge (single-use)
    API->>API: Verify Ed25519 signature against active DID key
    API->>ZT: evaluate(ip, posture, hour, recent_failures)
    alt risk >= 70 (DENY)
        API-->>C: 403 Forbidden + Create Security Incident
    else 40 <= risk < 70 (STEP_UP)
        API-->>C: 403 Step-Up Required
    else risk < 40 (ALLOW)
        API->>TOK: issue_token + issue_id_token (EdDSA)
        API-->>C: 200 OK (access_token, id_token, jti, session_id)
    end
```

## 4. Hybrid Token Revocation & Verification Flow
```mermaid
flowchart LR
    REQ[GET /oauth/userinfo + Bearer JWT] --> VER[Verify EdDSA Sig, iss, exp]
    VER --> BF{In Bloom Filter?}
    BF -- No --> ID[Check DID status == ACTIVE]
    BF -- Yes --> SQL{In SQLite revoked_tokens?}
    SQL -- Yes --> REJ[401 Token Revoked]
    SQL -- No (False Positive) --> ID
    ID -- ACTIVE --> OK[200 OK UserInfo]
    ID -- SUSPENDED/REVOKED --> FORB[403 Identity Inactive]
```
