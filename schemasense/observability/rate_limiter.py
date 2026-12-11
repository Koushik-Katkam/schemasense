"""Thread-Safe In-Memory & Redis Sliding-Window Rate Limiters for SchemaSense API Gateway.

Protects against denial of service, resource exhaustion, and high-frequency
unauthorized polling. Uses atomic Redis Lua sorted-set sliding windows when Redis
is configured, with explicit fail-closed or local-dev fallback semantics.
"""

from __future__ import annotations

import hashlib
import logging
import math
import threading
import time
from typing import Any, Tuple

from schemasense.config import get_platform_config

logger = logging.getLogger("schemasense.observability.rate_limiter")

_REDIS_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now - window

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
    local earliest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local reset_sec = math.ceil(window)
    if earliest and #earliest >= 2 then
        reset_sec = math.max(1, math.ceil(window - (now - tonumber(earliest[2]))))
    end
    return {0, 0, reset_sec}
end

redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, math.ceil(window * 1000))
local remaining = limit - count - 1
return {1, remaining, math.ceil(window)}
"""


class RateLimiter:
    """In-memory sliding-window rate limiter per principal/client key."""

    def __init__(
        self,
        default_limit_per_minute: int = 120,
        window_seconds: float = 60.0,
    ) -> None:
        self.default_limit = default_limit_per_minute
        self.window_seconds = window_seconds
        self._records: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def check(
        self,
        key: str,
        limit: int | None = None,
        now: float | None = None,
    ) -> Tuple[bool, int, int]:
        """Checks if a request under ``key`` is allowed."""
        current_time = time.time() if now is None else now
        effective_limit = limit if limit is not None else self.default_limit
        cutoff = current_time - self.window_seconds

        with self._lock:
            timestamps = self._records.get(key, [])
            valid_timestamps = [t for t in timestamps if t > cutoff]

            if len(valid_timestamps) >= effective_limit:
                earliest = valid_timestamps[0]
                reset_seconds = max(
                    1, int(math.ceil(self.window_seconds - (current_time - earliest)))
                )
                self._records[key] = valid_timestamps
                return False, 0, reset_seconds

            valid_timestamps.append(current_time)
            self._records[key] = valid_timestamps
            remaining = effective_limit - len(valid_timestamps)
            reset_seconds = int(self.window_seconds)
            return True, remaining, reset_seconds

    def reset(self) -> None:
        """Clears all rate limit records (for test isolation)."""
        with self._lock:
            self._records.clear()


class RedisRateLimiter:
    """Distributed atomic Redis Lua sliding-window rate limiter with bounded fallback."""

    def __init__(
        self,
        redis_url: str | None = None,
        *,
        redis_client: Any | None = None,
        default_limit_per_minute: int = 120,
        window_seconds: float = 60.0,
        fail_closed: bool = False,
        fallback_limiter: RateLimiter | None = None,
    ) -> None:
        self.redis_url = redis_url
        self.default_limit = default_limit_per_minute
        self.window_seconds = window_seconds
        self.fail_closed = fail_closed
        self._client = redis_client
        self._fallback = fallback_limiter or RateLimiter(
            default_limit_per_minute=default_limit_per_minute,
            window_seconds=window_seconds,
        )
        self._seq = 0
        self._seq_lock = threading.Lock()

    def _get_client(self) -> Any:
        if self._client is None:
            if not self.redis_url:
                raise RuntimeError("Redis URL not configured for RedisRateLimiter.")
            import redis as redis_lib

            self._client = redis_lib.from_url(
                self.redis_url,
                socket_connect_timeout=1.5,
                socket_timeout=1.5,
            )
        return self._client

    def _next_member(self, now: float) -> str:
        with self._seq_lock:
            self._seq += 1
            return f"{now:.6f}:{self._seq}"

    def check(
        self,
        key: str,
        limit: int | None = None,
        now: float | None = None,
    ) -> Tuple[bool, int, int]:
        """Checks rate limit atomically via Redis Lua sliding window."""
        current_time = time.time() if now is None else now
        effective_limit = limit if limit is not None else self.default_limit
        hashed_key = hashlib.sha256(key.encode("utf-8")).hexdigest()
        redis_key = f"schemasense:ratelimit:{hashed_key}"
        member = self._next_member(current_time)

        try:
            client = self._get_client()
            raw = client.eval(
                _REDIS_SLIDING_WINDOW_LUA,
                1,
                redis_key,
                f"{current_time:.6f}",
                f"{self.window_seconds:.6f}",
                str(effective_limit),
                member,
            )
            allowed = bool(int(raw[0]))
            remaining = max(0, int(raw[1]))
            reset_seconds = max(1, int(raw[2]))
            return allowed, remaining, reset_seconds
        except Exception as exc:  # noqa: BLE001
            if self.fail_closed:
                logger.error("Redis rate limiter failure (fail-closed): %s", exc)
                return False, 0, max(1, int(math.ceil(self.window_seconds)))
            logger.warning(
                "Redis rate limiter unreachable (%s); using local fallback.", exc
            )
            return self._fallback.check(key, limit=limit, now=now)

    def reset(self) -> None:
        self._fallback.reset()
        if self._client is not None:
            try:
                keys = list(self._client.keys("schemasense:ratelimit:*"))
                if keys:
                    self._client.delete(*keys)
            except Exception:  # noqa: BLE001
                pass


_GLOBAL_RATE_LIMITER: RateLimiter | None = None
_GLOBAL_REDIS_LIMITER: RedisRateLimiter | None = None
_GLOBAL_REDIS_URL: str | None = None


def reset_platform_rate_limiters() -> None:
    """Resets global in-memory and Redis rate limiters (for test isolation)."""
    global _GLOBAL_RATE_LIMITER, _GLOBAL_REDIS_LIMITER, _GLOBAL_REDIS_URL
    if _GLOBAL_RATE_LIMITER is not None:
        _GLOBAL_RATE_LIMITER.reset()
    _GLOBAL_RATE_LIMITER = None
    _GLOBAL_REDIS_LIMITER = None
    _GLOBAL_REDIS_URL = None


def get_platform_rate_limiter(
    limit_per_minute: int = 120,
) -> RateLimiter | RedisRateLimiter:
    """Returns Redis-backed distributed limiter when Redis is configured, else local RateLimiter."""
    global _GLOBAL_RATE_LIMITER, _GLOBAL_REDIS_LIMITER, _GLOBAL_REDIS_URL
    cfg = get_platform_config()

    if cfg.is_advanced_mode and cfg.redis_url:
        if (
            _GLOBAL_REDIS_LIMITER is None
            or _GLOBAL_REDIS_URL != cfg.redis_url
            or _GLOBAL_REDIS_LIMITER.default_limit != limit_per_minute
        ):
            _GLOBAL_REDIS_LIMITER = RedisRateLimiter(
                redis_url=cfg.redis_url,
                default_limit_per_minute=limit_per_minute,
                fail_closed=bool(cfg.strict_startup),
            )
            _GLOBAL_REDIS_URL = cfg.redis_url
        return _GLOBAL_REDIS_LIMITER

    if _GLOBAL_RATE_LIMITER is None:
        _GLOBAL_RATE_LIMITER = RateLimiter(default_limit_per_minute=limit_per_minute)
    return _GLOBAL_RATE_LIMITER
