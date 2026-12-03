# AROHI — Decentralized Zero-Trust Identity Provider (IdP) Mesh v2.0

A modular, locally runnable Python 3.11+ FastAPI passwordless Identity Provider combining **Ed25519 DIDs**, **WebAuthn/FIDO2**, **OIDC/OAuth 2.0 with PKCE S256**, a **tamper-evident SHA-256 hash-chained SQLite ledger**, an **Adaptive Zero-Trust Intelligence Engine**, **Dynamic Identity Trust Scoring**, **Hybrid Bloom Filter + SQLite Revocation**, and a **9-view Cybersecurity SOC Dashboard**.

## Quickstart in VS Code (macOS Apple Silicon M1)

```bash
cd zaalima-zt-idp
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
python run.py
```

- **SOC Dashboard:** http://127.0.0.1:8000
- **Interactive OpenAPI Docs:** http://127.0.0.1:8000/docs
- **OIDC Discovery:** http://127.0.0.1:8000/.well-known/openid-configuration

## Running Automated Tests

```bash
# Core cryptographic, ledger, ZTNA, trust, revocation & playground unit tests
python -m unittest tests/test_core_crypto_and_ledger.py -v

# Full FastAPI integration & security tests
pytest -v
```

## Optional Demo Seeder
```bash
python scripts/seed_demo.py
```

## Optional Docker + Traefik + Redis Stack
```bash
docker compose up --build
```

## Documentation Index
- `TECH_STACK.md` — Full stack and technology justifications
- `FILE_STRUCTURE.md` — Directory tree and module responsibilities
- `SYSTEM_DESIGN.md` — Data models, workflows, and threat model
- `SYSTEM_ARCHITECTURE.md` — Layered architecture and Mermaid diagrams
- `API_DOCUMENTATION.md` — Complete HTTP endpoint reference
- `SECURITY_AUDIT.md` — Controls, hardening notes, and honest limitations
- `DEPLOYMENT_GUIDE.md` — Local M1, Redis, WebAuthn, and Docker instructions
- `TESTING_REPORT.md` — Test coverage and verification results
- `INNOVATION_ROADMAP.md` — Signature innovations and future extensions
