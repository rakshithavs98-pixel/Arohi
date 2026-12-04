# AROHI — Security Audit & Honest Limitations

## Implemented Security Controls
- **No Password Storage:** Authentication is strictly asymmetric Ed25519 / WebAuthn.
- **No Server-Side Private Key Persistence for Users:** Production mode (`DEV_MODE=false`) rejects registration without a client-provided `public_key_b64`.
- **Persistent Server Signing Key:** IdP Ed25519 key is stored with `0600` permissions in `data/idp_signing_key.pem`.
- **Replay & Downgrade Resistance:** Single-use nonces (120s TTL), strict `EdDSA` algorithm enforcement (`alg:none` rejected), and PKCE `S256` verification.
- **False-Positive-Free Revocation:** Bloom Filter accelerates negative checks while SQLite `revoked_tokens` acts as the authoritative source of truth.
- **Hardening Middleware:** Sliding-window rate limiting, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Cache-Control: no-store`, and `X-Admin-Key` protection.

## Explicit Limitations
1. **Simulated Ledger:** SQLite SHA-256 hash chain detects tampering locally but does not provide decentralized consensus.
2. **Advisory Device Posture:** Client-supplied posture flags are not cryptographically attested by an OS/MDM enclave.
3. **Local HTTP Development:** TLS/MITM transport security is provided by Traefik in Docker deployments, not verified during local HTTP testing.
4. **WebAuthn Attestation:** Browser `navigator.credentials.create` works on `localhost` with TouchID; full FIDO2 MDS3 attestation chain validation is outside local MVP scope.
