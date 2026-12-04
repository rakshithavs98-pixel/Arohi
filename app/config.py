"""Centralized environment configuration for ZAALIMA IdP Mesh."""
import os
from dataclasses import dataclass, field
from typing import List

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def _parse_list(raw: str) -> List[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass
class ZTNAWeights:
    blocklisted_ip: int = 75
    suspicious_ip_range: int = 35
    rooted_device: int = 65
    unencrypted_disk: int = 25
    unpatched_os: int = 20
    off_hours: int = 15
    failed_attempts_spike: int = 30
    unusual_user_agent: int = 15


@dataclass
class Settings:
    issuer: str = field(default_factory=lambda: os.getenv("IDP_ISSUER", "http://127.0.0.1:8000"))
    rp_id: str = field(default_factory=lambda: os.getenv("RP_ID", "localhost"))
    rp_name: str = field(default_factory=lambda: os.getenv("RP_NAME", "ZAALIMA Zero-Trust IdP Mesh"))
    origin: str = field(default_factory=lambda: os.getenv("ORIGIN", "http://127.0.0.1:8000"))
    db_path: str = field(default_factory=lambda: os.getenv("DB_PATH", "data/zaalima_idp.db"))
    signing_key_path: str = field(default_factory=lambda: os.getenv("SIGNING_KEY_PATH", "data/idp_signing_key.pem"))
    redis_url: str = field(default_factory=lambda: os.getenv("REDIS_URL", ""))
    token_ttl_seconds: int = field(default_factory=lambda: int(os.getenv("TOKEN_TTL_SECONDS", "900")))
    challenge_ttl_seconds: int = field(default_factory=lambda: int(os.getenv("CHALLENGE_TTL_SECONDS", "120")))
    auth_code_ttl_seconds: int = field(default_factory=lambda: int(os.getenv("AUTH_CODE_TTL_SECONDS", "180")))
    ztna_step_up_threshold: int = field(default_factory=lambda: int(os.getenv("ZTNA_STEP_UP_THRESHOLD", "40")))
    ztna_deny_threshold: int = field(default_factory=lambda: int(os.getenv("ZTNA_DENY_THRESHOLD", "70")))
    admin_api_key: str = field(default_factory=lambda: os.getenv("ADMIN_API_KEY", "zaalima-local-admin-key-change-me"))
    dev_mode: bool = field(default_factory=lambda: os.getenv("DEV_MODE", "true").lower() == "true")
    cors_origins: List[str] = field(
        default_factory=lambda: _parse_list(os.getenv("CORS_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000"))
    )
    rate_limit_per_minute: int = field(default_factory=lambda: int(os.getenv("RATE_LIMIT_PER_MINUTE", "120")))
    weights: ZTNAWeights = field(default_factory=ZTNAWeights)


settings = Settings()
