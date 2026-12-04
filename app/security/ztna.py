"""Adaptive Zero-Trust Intelligence Engine (explainable, deterministic risk scoring)."""
from datetime import datetime, timezone
from typing import List, Optional

from app.config import Settings, settings as default_settings
from app.schemas.models import DevicePosture, RiskFactor, ZTNAResult


BLOCKLISTED_IPS = {
    "185.220.101.1",   # Simulated Tor exit node
    "203.0.113.66",    # Simulated known credential-stuffing host
    "198.51.100.99",   # Simulated botnet IP
}

SUSPICIOUS_PREFIXES = ("185.220.", "45.155.", "198.51.100.")
SUSPICIOUS_USER_AGENTS = ("sqlmap", "nikto", "curl/", "python-requests", "hydra")


class ZTNAPolicyEngine:
    """Deterministic, explainable Zero-Trust Network Access risk evaluation engine.

    Note: Client-reported device posture fields are evaluated as advisory signals,
    not cryptographically verified hardware attestation.
    """

    def __init__(self, cfg: Optional[Settings] = None) -> None:
        self.cfg = cfg or default_settings

    def evaluate(
        self,
        ip_address: str,
        device_posture: DevicePosture,
        request_hour: Optional[int] = None,
        recent_failures: int = 0,
    ) -> ZTNAResult:
        w = self.cfg.weights
        score = 0
        factors: List[RiskFactor] = []

        # 1. IP Reputation
        if ip_address in BLOCKLISTED_IPS:
            score += w.blocklisted_ip
            factors.append(
                RiskFactor(
                    signal="ip_reputation",
                    impact=w.blocklisted_ip,
                    severity="CRITICAL",
                    detail=f"Blocklisted high-risk IP address ({ip_address})",
                )
            )
        elif ip_address.startswith(SUSPICIOUS_PREFIXES):
            score += w.suspicious_ip_range
            factors.append(
                RiskFactor(
                    signal="ip_reputation",
                    impact=w.suspicious_ip_range,
                    severity="MEDIUM",
                    detail=f"Elevated-risk IP subnet ({ip_address})",
                )
            )
        else:
            factors.append(
                RiskFactor(
                    signal="ip_reputation",
                    impact=0,
                    severity="LOW",
                    detail=f"Clean IP reputation ({ip_address})",
                )
            )

        # 2. Device Posture (advisory client-reported signals)
        if device_posture.rooted_or_jailbroken:
            score += w.rooted_device
            factors.append(
                RiskFactor(
                    signal="device_posture",
                    impact=w.rooted_device,
                    severity="CRITICAL",
                    detail="Device reported as rooted or jailbroken",
                )
            )
        if not device_posture.disk_encrypted:
            score += w.unencrypted_disk
            factors.append(
                RiskFactor(
                    signal="disk_encryption",
                    impact=w.unencrypted_disk,
                    severity="MEDIUM",
                    detail="Full-disk encryption disabled",
                )
            )
        if not device_posture.os_patched:
            score += w.unpatched_os
            factors.append(
                RiskFactor(
                    signal="os_patch_level",
                    impact=w.unpatched_os,
                    severity="MEDIUM",
                    detail="Operating system security patches outdated",
                )
            )

        # 3. Time-of-Day Anomaly (00:00 - 05:00 UTC/local)
        hour = request_hour if request_hour is not None else datetime.now(timezone.utc).hour
        if 0 <= hour <= 5:
            score += w.off_hours
            factors.append(
                RiskFactor(
                    signal="time_of_day",
                    impact=w.off_hours,
                    severity="LOW",
                    detail=f"Off-hours authentication window ({hour:02d}:00)",
                )
            )

        # 4. Failed Attempt Velocity
        if recent_failures >= 3:
            score += w.failed_attempts_spike
            factors.append(
                RiskFactor(
                    signal="auth_velocity",
                    impact=w.failed_attempts_spike,
                    severity="HIGH",
                    detail=f"Elevated prior failed attempts ({recent_failures} recorded)",
                )
            )

        # 5. Suspicious User-Agent
        ua_lower = (device_posture.user_agent or "").lower()
        if any(sig in ua_lower for sig in SUSPICIOUS_USER_AGENTS):
            score += w.unusual_user_agent
            factors.append(
                RiskFactor(
                    signal="user_agent",
                    impact=w.unusual_user_agent,
                    severity="MEDIUM",
                    detail=f"Automated or unusual client user-agent ({device_posture.user_agent})",
                )
            )

        score = min(score, 100)
        if score >= self.cfg.ztna_deny_threshold:
            decision = "DENY"
            severity = "CRITICAL"
            action = "Block authentication, log security incident, and alert security officer."
        elif score >= self.cfg.ztna_step_up_threshold:
            decision = "STEP_UP"
            severity = "MEDIUM"
            action = "Require hardware WebAuthn/TouchID step-up verification before issuing token."
        else:
            decision = "ALLOW"
            severity = "LOW"
            action = "Issue short-lived EdDSA JWT and monitor session events."

        return ZTNAResult(
            risk_score=score,
            decision=decision,
            severity=severity,
            recommended_action=action,
            factors=factors,
            reasons=[f.detail for f in factors],
        )
