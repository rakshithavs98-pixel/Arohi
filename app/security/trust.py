"""Dynamic Identity Trust Intelligence Engine (separate from per-login ZTNA risk)."""
from typing import Any, Dict, List


class IdentityTrustEngine:
    """Calculates an explainable 0-100 trust score for a DID based on lifecycle and history."""

    def evaluate(
        self,
        identity: Dict[str, Any],
        webauthn_creds: List[Dict[str, Any]],
        recent_failures: int,
        open_incidents: int,
        ledger_valid: bool,
    ) -> Dict[str, Any]:
        score = 80
        factors: List[Dict[str, Any]] = []

        status = identity.get("status", "ACTIVE")
        if status == "REVOKED":
            return {
                "trust_score": 0,
                "tier": "REVOKED",
                "factors": [{"factor": "identity_status", "delta": -80, "detail": "Identity has been permanently revoked"}],
            }
        if status == "SUSPENDED":
            score -= 50
            factors.append({"factor": "identity_status", "delta": -50, "detail": "Identity is currently suspended"})
        else:
            factors.append({"factor": "identity_status", "delta": 0, "detail": "Identity status is ACTIVE"})

        active_creds = [c for c in webauthn_creds if c.get("status") == "ACTIVE"]
        if active_creds:
            score += 15
            factors.append(
                {
                    "factor": "webauthn_binding",
                    "delta": +15,
                    "detail": f"{len(active_creds)} active hardware/platform WebAuthn credential(s) bound",
                }
            )
        else:
            factors.append(
                {"factor": "webauthn_binding", "delta": 0, "detail": "No WebAuthn authenticator registered yet"}
            )

        if int(identity.get("key_version", 1)) > 1:
            score += 5
            factors.append(
                {
                    "factor": "key_hygiene",
                    "delta": +5,
                    "detail": f"Key rotation practiced (version {identity['key_version']})",
                }
            )

        if recent_failures > 0:
            penalty = min(recent_failures * 8, 30)
            score -= penalty
            factors.append(
                {
                    "factor": "auth_failures",
                    "delta": -penalty,
                    "detail": f"{recent_failures} blocked/denied authentication event(s)",
                }
            )

        if open_incidents > 0:
            penalty = min(open_incidents * 15, 35)
            score -= penalty
            factors.append(
                {
                    "factor": "open_incidents",
                    "delta": -penalty,
                    "detail": f"{open_incidents} unresolved security incident(s)",
                }
            )

        if not ledger_valid:
            score -= 40
            factors.append(
                {
                    "factor": "ledger_integrity",
                    "delta": -40,
                    "detail": "Ledger hash-chain integrity check failed",
                }
            )

        score = max(0, min(100, score))
        if score >= 80:
            tier = "HIGH_TRUST"
        elif score >= 50:
            tier = "MODERATE_TRUST"
        else:
            tier = "LOW_TRUST"

        return {"trust_score": score, "tier": tier, "factors": factors}
