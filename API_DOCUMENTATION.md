# AROHI — API Documentation

Interactive OpenAPI Swagger UI is served at `http://127.0.0.1:8000/docs`.

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/.well-known/openid-configuration` | OIDC discovery metadata |
| `GET` | `/.well-known/jwks.json` | Public Ed25519 JWK set |
| `POST` | `/did/register` | Register DID (client `public_key_b64` or `DEV_MODE` keygen) |
| `GET` | `/did/{did}` | Resolve DID, ledger block, keys, credentials, trust history |
| `POST` | `/did/{did}/rotate` | Rotate Ed25519 key & anchor new version to ledger |
| `POST` | `/did/{did}/status` | Update DID status (`ACTIVE`, `SUSPENDED`, `REVOKED`) |
| `GET` | `/did/{did}/trust` | Current Identity Trust Score & history |
| `POST` | `/webauthn/login/options` | Issue single-use 32-byte cryptographic challenge |
| `POST` | `/webauthn/register/verify` | Bind WebAuthn / TouchID credential to DID |
| `POST` | `/oauth/authorize` | OAuth 2.0 Authorization Code issuance with PKCE `S256` & ZTNA |
| `POST` | `/oauth/token/exchange` | Exchange auth code + PKCE verifier for access + ID tokens |
| `POST` | `/oauth/token` | Direct passwordless DID challenge-response token issuance |
| `GET` | `/oauth/userinfo` | Protected userinfo (checks EdDSA sig, revocation, DID status) |
| `POST` | `/tokens/revoke` | Instant token revocation (SQLite + Bloom Filter) |
| `GET` | `/ledger/verify` | Verify full SHA-256 hash chain from Genesis |
| `GET` | `/ledger/blocks` | List recent anchored ledger blocks |
| `GET` | `/api/trust-graph` | Live nodes & edges for Identity Trust Network |
| `GET/POST` | `/api/attack-playground/*` | List and execute 10 local security simulations |
| `GET/POST` | `/api/incidents*` | List and resolve security incidents |
| `GET/POST` | `/api/clients` | List and register OAuth 2.0 clients |
| `GET` | `/api/admin/overview` | Aggregated SOC dashboard metrics & audit logs |
