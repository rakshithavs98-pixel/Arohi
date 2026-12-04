# AROHI — Technology Stack Specification

## 1. Runtime & Backend Framework
- **Python 3.11+** (native ARM64 on MacBook Air M1): Core runtime for cryptographic operations, API orchestration, and automated testing.
- **FastAPI + Uvicorn + Pydantic v2**: Async REST & OIDC/OAuth 2.0 API layer with strict schema validation and automatic OpenAPI documentation (`/docs`).
- **python-dotenv**: Loads local `.env` environment settings cleanly without hardcoding secrets.

## 2. Frontend Technologies
- **Jinja2 + HTML5 + CSS3 + Vanilla JavaScript**: Lightweight, zero-build-step cybersecurity SOC dashboard (`app/templates/dashboard.html`, `app/static/css/styles.css`, `app/static/js/app.js`). Runs directly via FastAPI with no Node.js/Webpack toolchain required.
- **Native SVG Visualization**: Powers the live Identity Trust Network graph directly from backend SQLite records.

## 3. Cryptography, DIDs & Authentication
- **`cryptography` (Ed25519)**: Generates and verifies Ed25519 asymmetric keys for `did:zaalima:<fingerprint>` identifiers and EdDSA JWT signing.
- **Persistent EdDSA JWT + JWKS (`app/crypto/tokens.py`)**: Signs short-lived access tokens and OIDC ID tokens using a persisted PKCS8 PEM Ed25519 key (`data/idp_signing_key.pem`) and exports public JWK metadata at `/.well-known/jwks.json`.
- **OIDC / OAuth 2.0 with PKCE S256**: Implements discovery metadata, client registration, strict `redirect_uri` checks, authorization code issuance, PKCE `S256` verification, and `/oauth/userinfo`.
- **WebAuthn / FIDO2**: Uses the browser `navigator.credentials.create` WebAuthn API (TouchID / Windows Hello compatible on `localhost`/HTTPS) with cryptographic DID challenge binding and a clearly labeled local development fallback.

## 4. Database, Ledger & Revocation
- **SQLite (`sqlite3`)**: Zero-setup persistent relational storage (`data/zaalima_idp.db`) storing identities, historical key versions, trust history, WebAuthn credentials, OAuth clients, sessions, authoritative revocations, audit events, and security incidents.
- **Append-Only SHA-256 Hash-Chained Ledger (`app/ledger/blockchain.py`)**: Simulated tamper-evident ledger anchoring every DID registration, key rotation, and status update with full chain verification.
- **Hybrid Redis + SQLite Bloom Filter (`app/security/revocation.py`)**: Uses Redis `SETBIT`/`GETBIT` Bloom Filter acceleration when `REDIS_URL` is configured, backed by an authoritative SQLite `revoked_tokens` table to eliminate false positives and handle Redis outages gracefully.

## 5. Security, Testing & Deployment
- **Adaptive ZTNA Engine (`app/security/ztna.py`) & Identity Trust Engine (`app/security/trust.py`)**: Deterministic, explainable policy engines separating per-login risk from long-term identity trust.
- **unittest / pytest + HTTPX (`TestClient`)**: Automated unit, API integration, and security regression tests.
- **Docker + Docker Compose + Traefik v3.1**: Optional containerized deployment stack with automatic TLS termination.

## 6. Existing vs. Newly Introduced Technologies
| Component | Original MVP | ZAALIMA v2.0 |
| :--- | :--- | :--- |
| FastAPI, Uvicorn, Pydantic v2, cryptography, SQLite, Redis, Jinja2, Docker, Traefik | Retained | Retained & modularized |
| `python-dotenv` | Not used | Added for `.env` management |
| Modular CSS/JS + SVG Trust Graph | Inline single-file HTML | Separated static assets & 9-view SOC UI |
| Persistent Ed25519 PEM Key + PKCE S256 | Ephemeral in-memory key | Persisted across restarts + OAuth PKCE |
