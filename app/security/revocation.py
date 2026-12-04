"""Authoritative SQLite + Redis/In-Memory Bloom Filter Token Revocation Engine."""
import hashlib
from typing import Any, Dict, List, Optional

from app.repositories.database import DatabaseRepository


class RevocationService:
    """Hybrid token revocation:
    1. Fast-path k-hash Bloom Filter (Redis SETBIT/GETBIT or local bytearray)
    2. Authoritative SQLite `revoked_tokens` table to eliminate Bloom Filter false positives
       and guarantee persistence across restarts or Redis outages.
    """

    def __init__(
        self,
        repo: DatabaseRepository,
        redis_url: str = "",
        bit_size: int = 65536,
        num_hashes: int = 5,
    ) -> None:
        self.repo = repo
        self.bit_size = bit_size
        self.num_hashes = num_hashes
        self.redis_key = "zaalima:idp:revoked_jti_bloom"
        self._bits = bytearray(bit_size // 8)
        self._redis = None
        self.backend = "sqlite+in-memory-bloom"
        self.redis_error: Optional[str] = None

        if redis_url:
            try:
                import redis  # type: ignore

                client = redis.Redis.from_url(redis_url, socket_connect_timeout=1)
                client.ping()
                self._redis = client
                self.backend = "sqlite+redis-bloom"
            except Exception as exc:
                self._redis = None
                self.redis_error = f"Redis unavailable ({exc}); running in local SQLite+Bloom fallback mode."

        # Warm Bloom filter from authoritative SQLite records on startup
        for jti in self.repo.list_revoked_jtis():
            self._bloom_add(jti)

    def _positions(self, item: str) -> List[int]:
        positions: List[int] = []
        for i in range(self.num_hashes):
            digest = hashlib.sha256(f"{i}:{item}".encode("utf-8")).digest()
            idx = int.from_bytes(digest[:4], "big") % self.bit_size
            positions.append(idx)
        return positions

    def _bloom_add(self, jti: str) -> None:
        positions = self._positions(jti)
        if self._redis is not None:
            try:
                pipe = self._redis.pipeline()
                for pos in positions:
                    pipe.setbit(self.redis_key, pos, 1)
                pipe.execute()
                return
            except Exception as exc:
                self.redis_error = f"Redis write failed ({exc}); fell back to local Bloom."
                self._redis = None
                self.backend = "sqlite+in-memory-bloom"
        for pos in positions:
            self._bits[pos // 8] |= 1 << (pos % 8)

    def _bloom_might_contain(self, jti: str) -> bool:
        positions = self._positions(jti)
        if self._redis is not None:
            try:
                pipe = self._redis.pipeline()
                for pos in positions:
                    pipe.getbit(self.redis_key, pos)
                results = pipe.execute()
                return all(bool(bit) for bit in results)
            except Exception as exc:
                self.redis_error = f"Redis read failed ({exc}); checking authoritative SQLite."
                return True  # Fail-safe to authoritative check
        return all(bool(self._bits[pos // 8] & (1 << (pos % 8))) for pos in positions)

    def revoke(self, jti: str, reason: str = "Security officer revocation", did: Optional[str] = None) -> None:
        self.repo.mark_token_revoked(jti, reason, did=did)
        self._bloom_add(jti)

    def is_revoked(self, jti: str) -> bool:
        # Bloom filter fast-path: if definitely not in Bloom, skip DB lookup
        if not self._bloom_might_contain(jti):
            return False
        # Confirm against authoritative SQLite store (eliminates Bloom false positives)
        return self.repo.is_token_revoked_authoritative(jti)

    def stats(self) -> Dict[str, Any]:
        return {
            "backend": self.backend,
            "bit_size": self.bit_size,
            "num_hashes": self.num_hashes,
            "revoked_tokens": len(self.repo.list_revoked_jtis()),
            "redis_error": self.redis_error,
        }
