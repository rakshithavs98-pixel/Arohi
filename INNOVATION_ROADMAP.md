# AROHI — Innovation Roadmap

## Implemented Signature Innovations (v2.0)
1. **Adaptive Zero-Trust Intelligence Engine:** Deterministic, explainable risk scoring with configurable weights, factor breakdown, and `ALLOW` / `STEP_UP` / `DENY` decisions.
2. **Dynamic Identity Trust Intelligence:** Per-DID 0–100 trust score with historical tracking, separated from single-login ZTNA risk.
3. **Advanced DID Lifecycle Management:** Full key rotation preserving historical keys, suspension/restoration, permanent revocation with cascading session kill, and ledger anchoring.
4. **Identity Trust Network Visualization:** Interactive SVG graph built from live SQLite records of DIDs, WebAuthn devices, and security incidents.
5. **Interactive Security Attack Playground:** 10 real local attack simulations wired directly to live crypto, ZTNA, ledger, and revocation services.
6. **Security Incident Intelligence:** Automated incident creation and audited SOC resolution actions.
7. **Developer Integration Portal:** OIDC discovery, Ed25519 JWKS, OAuth client registration, and PKCE S256 authorization code exchange.

## Future Scope (v3.0+)
- Multi-node IdP federation with signed gossip/consensus for distributed DID anchoring.
- Hardware attestation verification (Apple App Attest / WebAuthn MDS3 root certificates).
- Continuous session risk re-evaluation via WebSocket/SSE telemetry streams.
