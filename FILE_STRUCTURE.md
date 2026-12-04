# AROHI — Project File Structure

```text
zaalima-zt-idp/
├── README.md                              # Quickstart, M1 VS Code setup, and overview
├── TECH_STACK.md                          # Detailed technology choices & justifications
├── FILE_STRUCTURE.md                      # Complete directory tree and file responsibilities
├── SYSTEM_DESIGN.md                       # Functional/non-functional design, data models, threat model
├── SYSTEM_ARCHITECTURE.md                 # Layered architecture & Mermaid sequence/flow diagrams
├── INNOVATION_ROADMAP.md                  # Implemented signature innovations & future roadmap
├── API_DOCUMENTATION.md                   # Endpoint reference for OIDC, DID, ZTNA, SOC & Playground
├── SECURITY_AUDIT.md                      # Security controls, known limitations & hardening notes
├── DEPLOYMENT_GUIDE.md                    # Local venv + optional Docker/Traefik/Redis guide
├── TESTING_REPORT.md                      # Executed tests, results & local verification steps
├── requirements.txt                       # Python 3.11+ dependencies
├── .env.example                           # Environment variable template
├── .gitignore                             # Excludes venv, data/, .env, caches
├── run.py                                 # One-command local Uvicorn launcher
├── Dockerfile                             # Slim Python 3.11 container image
├── docker-compose.yml                     # Optional Traefik + FastAPI IdP + Redis stack
├── traefik/
│   └── traefik.yml                        # Reverse proxy & TLS configuration
├── scripts/
│   └── seed_demo.py                       # Optional demo identity seeder
├── app/
│   ├── __init__.py
│   ├── config.py                          # Settings & configurable ZTNA risk weights
│   ├── main.py                            # FastAPI routes, middleware, CORS & admin guard
│   ├── schemas/
│   │   └── models.py                      # Pydantic v2 request/response contracts
│   ├── crypto/
│   │   ├── did.py                         # Ed25519 keygen, DID docs, signatures & PKCE S256
│   │   └── tokens.py                      # Persistent EdDSA JWT/ID-token issuer & JWKS
│   ├── ledger/
│   │   └── blockchain.py                  # Append-only SHA-256 hash-chained SQLite ledger
│   ├── repositories/
│   │   └── database.py                    # SQLite schema & CRUD for all 9 relational tables
│   ├── auth/
│   │   └── webauthn_flow.py               # Single-use nonce & OAuth auth code manager
│   ├── security/
│   │   ├── ztna.py                        # Adaptive Zero-Trust risk scoring engine
│   │   ├── trust.py                       # Dynamic Identity Trust Intelligence engine
│   │   ├── revocation.py                  # Hybrid Bloom Filter + authoritative SQLite store
│   │   └── rate_limit.py                  # Sliding-window API rate limiter
│   ├── services/
│   │   ├── container.py                   # Dependency wiring container
│   │   └── attack_playground.py           # 10 real local security attack simulations
│   ├── templates/
│   │   └── dashboard.html                 # 9-view cybersecurity SOC web interface
│   └── static/
│       ├── css/styles.css                 # Dark navy/cyan cybersecurity UI styling
│       └── js/app.js                      # Dashboard API bindings, WebAuthn & SVG trust graph
└── tests/
    ├── __init__.py
    ├── test_core_crypto_and_ledger.py     # Unit tests (crypto, ledger, ZTNA, trust, revocation, playground)
    └── test_api_and_security.py           # FastAPI end-to-end API, OIDC/PKCE & security tests
```
