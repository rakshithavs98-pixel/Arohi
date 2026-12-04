# AROHI — System Design Document

## 1. Project Overview & Problem Statement
Centralized password databases create single points of compromise where credential theft, phishing, and stale session tokens expose connected applications. ZAALIMA replaces password tables with **Ed25519 Decentralized Identifiers (DIDs)**, **WebAuthn/FIDO2 device binding**, a **tamper-evident SHA-256 hash-chained ledger**, an **Adaptive Zero-Trust policy engine**, **Dynamic Identity Trust scoring**, and **hybrid Bloom Filter + SQLite token revocation**.

## 2. User Roles
- **End User (Identity Holder):** Registers a DID with a public key, binds a WebAuthn authenticator (e.g., TouchID), authenticates passwordlessly via challenge-response, and accesses OIDC-protected resources.
- **Security Officer (SOC Admin):** Monitors authentication risk, investigates incidents, revokes active sessions, rotates/suspends/revokes DIDs, verifies ledger integrity, and runs local Attack Playground checks.
- **Application Developer:** Registers OAuth 2.0 / OIDC clients with strict `redirect_uri` allowlists and consumes `/.well-known/openid-configuration` and `/.well-known/jwks.json`.

## 3. Database Design (SQLite)
1. `identities` — Primary DID record (`did`, `username`, `current_public_key_b64`, `key_version`, `status`, `trust_score`).
2. `identity_keys` — Full historical key versions (`ACTIVE`, `ROTATED`, `REVOKED`).
3. `trust_history` — Audit trail of Identity Trust Score recalculations and factor deltas.
4. `webauthn_credentials` — Bound FIDO2/WebAuthn authenticators per DID.
5. `oauth_clients` — Registered OIDC relying parties and allowed redirect URIs.
6. `sessions` — Active and revoked sessions linked by `session_id` and `jti`.
7. `revoked_tokens` — Authoritative revocation store confirming Bloom Filter hits.
8. `audit_events` — Immutable log of auth attempts, ZTNA decisions, revocations, and admin actions.
9. `security_incidents` — Grouped security alerts with severity, status, and resolution actions.
10. `did_ledger` — Append-only SHA-256 hash-chained blocks storing canonical JSON DID documents.

## 4. Workflows
- **DID Lifecycle:** Register -> Anchor to Ledger -> Optional WebAuthn Bind -> Key Rotation (increments version & preserves old key) -> Suspend/Restore or Permanent Revoke (auto-revokes all active sessions).
- **Zero-Trust Policy Evaluation:** Evaluates IP reputation, advisory device posture, time-of-day, recent failure velocity, and user-agent. Outputs `ALLOW` (<40), `STEP_UP` (40–69), or `DENY` (>=70) with factor-by-factor explanations.
- **Identity Trust vs. Login Risk:** Login Risk (`ztna_risk`) scores a single request context; Identity Trust (`trust_score`) scores the long-term health of a DID across key hygiene, WebAuthn binding, failures, open incidents, and ledger integrity.
- **Revocation:** Revoking a `jti` writes to SQLite `revoked_tokens` and sets `k=5` bits in the Redis/in-memory Bloom Filter. Protected endpoints check the Bloom Filter first (O(k) fast path) and confirm positive hits against SQLite to eliminate false positives.

## 5. Threat Model & Mitigations
| Threat | Mitigation |
| :--- | :--- |
| Replay Attack | Single-use 32-byte random nonces with 120s TTL deleted immediately upon consumption. |
| Forged JWT / `alg:none` | Strict `EdDSA` allowlist verified against persisted Ed25519 key; issuer/audience/expiry enforced. |
| MITM Payload Tampering | Ed25519 signatures bind exact nonce; Traefik enforces TLS in containerized deployments. |
| Stolen Active JWT | Instant session revocation via hybrid Bloom Filter + SQLite checked on `/oauth/userinfo`. |
| Ledger Key Tampering | `/ledger/verify` recomputes every SHA-256 hash link from Genesis to head. |
| Brute Force / Abuse | Sliding-window rate limiter + failure velocity risk escalation + automatic incident creation. |

## 6. Limitations & Honest Scope
- The ledger is a **local simulated tamper-evident SQLite hash chain**, not a public distributed blockchain.
- Client-reported device posture fields are **advisory signals**, not hardware-attested MDM proofs.
- ZTNA and Identity Trust are **deterministic, explainable rule engines**, not trained ML models.
- Local development runs over HTTP on `127.0.0.1:8000`; TLS/MITM transport security requires Traefik/HTTPS.
