from __future__ import annotations

import math
import threading
import time
from typing import Protocol

from ..config import Settings
from ..errors import AppError


class RateLimiter(Protocol):
    def hit(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""

    def close(self) -> None: ...


class InMemoryRateLimiter:
    """Fixed-window limiter for tests and single-process development."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[float, int]] = {}

    def hit(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            if len(self._entries) > 50_000:
                self._entries = {
                    k: v for k, v in self._entries.items() if now - v[0] < 86_400
                }
            window_start, count = self._entries.get(key, (now, 0))
            if now - window_start >= window_seconds:
                window_start, count = now, 0
            count += 1
            self._entries[key] = (window_start, count)
            retry_after = max(1, math.ceil(window_seconds - (now - window_start)))
            return count <= limit, retry_after

    def close(self) -> None:
        return None


class RedisRateLimiter:
    """Fixed-window limiter shared by API replicas. Fails closed if Redis is unavailable."""

    def __init__(self, redis_url: str) -> None:
        import redis

        self._client = redis.Redis.from_url(
            redis_url, decode_responses=True, socket_timeout=2, socket_connect_timeout=2
        )

    def hit(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        redis_key = f"dharma-trace:ratelimit:{key}"
        try:
            count = int(self._client.incr(redis_key))
            if count == 1:
                self._client.expire(redis_key, window_seconds)
            ttl = int(self._client.ttl(redis_key))
        except Exception as exc:  # redis exceptions share no common import-safe base
            raise AppError(
                503,
                "rate_limiter.unavailable",
                "Request protection is temporarily unavailable. Try again shortly.",
            ) from exc
        return count <= limit, max(1, ttl)

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:
            pass


def build_rate_limiter(settings: Settings) -> RateLimiter:
    if settings.redis_url:
        return RedisRateLimiter(settings.redis_url)
    return InMemoryRateLimiter()


def enforce_rate_limit(
    limiter: RateLimiter,
    settings: Settings,
    *,
    key: str,
    limit: int,
    window_seconds: int,
) -> None:
    if not settings.rate_limit_enabled:
        return
    allowed, retry_after = limiter.hit(key, limit, window_seconds)
    if not allowed:
        raise AppError(
            429,
            "rate_limit.exceeded",
            "Too many requests. Try again later.",
            details={"retry_after_seconds": retry_after},
            headers={"Retry-After": str(retry_after)},
        )
