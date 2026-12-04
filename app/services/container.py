"""Service container wiring repositories, cryptography, ledger, ZTNA, trust, and revocation."""
from typing import Optional

from app.auth.webauthn_flow import ChallengeManager
from app.config import Settings, settings as default_settings
from app.crypto.tokens import EdDSATokenService
from app.ledger.blockchain import SimulatedDIDLedger
from app.repositories.database import DatabaseRepository
from app.security.rate_limit import RateLimiter
from app.security.revocation import RevocationService
from app.security.trust import IdentityTrustEngine
from app.security.ztna import ZTNAPolicyEngine
from app.services.attack_playground import AttackPlaygroundService


class ServiceContainer:
    def __init__(
        self,
        db_path: Optional[str] = None,
        redis_url: Optional[str] = None,
        signing_key_path: Optional[str] = None,
        cfg: Optional[Settings] = None,
    ) -> None:
        self.cfg = cfg or default_settings
        effective_db = db_path if db_path is not None else self.cfg.db_path
        effective_redis = redis_url if redis_url is not None else self.cfg.redis_url
        effective_key = signing_key_path if signing_key_path is not None else self.cfg.signing_key_path

        self.repo = DatabaseRepository(effective_db)
        self.ledger = SimulatedDIDLedger(effective_db)
        self.tokens = EdDSATokenService(
            issuer=self.cfg.issuer,
            ttl_seconds=self.cfg.token_ttl_seconds,
            key_path=effective_key,
        )
        self.ztna = ZTNAPolicyEngine(self.cfg)
        self.trust = IdentityTrustEngine()
        self.revocation = RevocationService(self.repo, redis_url=effective_redis)
        self.challenges = ChallengeManager(
            ttl_seconds=self.cfg.challenge_ttl_seconds,
            auth_code_ttl=self.cfg.auth_code_ttl_seconds,
        )
        self.rate_limiter = RateLimiter(max_requests=self.cfg.rate_limit_per_minute, window_seconds=60)
        self.playground = AttackPlaygroundService(
            tokens=self.tokens,
            ztna=self.ztna,
            revocation=self.revocation,
            challenges=self.challenges,
        )
