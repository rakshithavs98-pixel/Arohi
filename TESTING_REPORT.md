# AROHI — Testing & Verification Report

## 1. Tests Executed in Build Sandbox
Environment: Python 3.10.16 (`cryptography`, `pydantic`, `sqlite3`, `jinja2` installed; `fastapi`, `httpx`, `pytest`, `redis` not installed in sandbox).

- **Static Bytecode Compilation (`py_compile`):** 18 / 18 Python files passed with 0 syntax errors.
- **Core Unit Test Suite (`python -m unittest tests/test_core_crypto_and_ledger.py -v`):** **8 / 8 PASSED (0 failed)** in 0.096s:
  1. `test_ed25519_did_and_signature_verification` — PASS
  2. `test_pkce_s256_verification` — PASS
  3. `test_persistent_signing_key_and_jwt_validation` — PASS
  4. `test_ledger_anchoring_history_and_tamper_detection` — PASS
  5. `test_ztna_decision_boundaries` — PASS (`ALLOW`, `STEP_UP`, `DENY`)
  6. `test_identity_trust_engine_and_key_rotation` — PASS
  7. `test_hybrid_revocation_persistence_and_rate_limiter` — PASS (including unreachable Redis outage fallback)
  8. `test_all_10_attack_playground_scenarios` — PASS (all 10 real attack simulations blocked)

## 2. Local Verification Required After Extraction
Because `fastapi`, `uvicorn`, `httpx`, and `pytest` are not preinstalled in the cloud sandbox, run the following in your local VS Code virtual environment after `pip install -r requirements.txt`:

```bash
pytest -v
```
This executes `tests/test_api_and_security.py` covering live HTTP startup, dashboard rendering, OIDC discovery/JWKS, PKCE S256 token exchange, invalid redirect URI rejection, revocation enforcement on `/oauth/userinfo`, and Attack Playground API endpoints.

## 3. Note on Penetration Testing vs. Simulations
The Attack Playground and automated test suites execute **real local security regression checks** against the cryptographic, ZTNA, ledger, and revocation engines. They are not a substitute for an external production penetration test or TLS/MITM network audit.
