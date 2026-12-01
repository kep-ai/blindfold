"""Exponential backoff with jitter for HTTP 429 / rate-limit errors."""
from __future__ import annotations

import logging
import random
import time
from typing import Callable, TypeVar

log = logging.getLogger("agent.retry")
T = TypeVar("T")

_MARKERS = ("429", "resource_exhausted", "rate limit", "rate-limit", "ratelimit", "too many requests", "quota",
            "unavailable", "overloaded", "high demand", "deadline_exceeded")
_RETRY_STATUS = {429, 500, 502, 503, 504}


def status_of(exc: BaseException) -> int | None:
    for attr in ("status_code", "code", "http_status", "status"):
        v = getattr(exc, attr, None)
        if isinstance(v, int) and not isinstance(v, bool):
            return v
    return None


def _network_error_types() -> tuple[type, ...]:
    """Transient transport failures, classified by type (not message)."""
    names = ("TimeoutException", "RemoteProtocolError", "ConnectError", "ReadTimeout", "ConnectTimeout", "ReadError",
             "WriteError", "WriteTimeout", "PoolTimeout", "ConnectionError")
    out: list[type] = [ConnectionError, TimeoutError]
    for modname in ("httpx", "httpx2", "httpcore"):
        try:
            mod = __import__(modname)
        except ImportError:
            continue
        out += [getattr(mod, n) for n in names if isinstance(getattr(mod, n, None), type)]
    return tuple(out)


def is_retryable(exc: BaseException) -> bool:
    """429 / rate limits and transient server errors (500, 502, 503, 504). Other 4xx fail fast."""
    if isinstance(exc, _network_error_types()):
        return True
    cause = exc.__cause__ or exc.__context__
    if cause is not None and cause is not exc and isinstance(cause, _network_error_types()):
        return True
    status = status_of(exc)
    if status is not None:
        if status in _RETRY_STATUS:
            return True
        if 400 <= status < 500:
            return False
    text = f"{type(exc).__name__} {exc}".lower()
    return any(m in text for m in _MARKERS)


is_rate_limit = is_retryable  # backwards-compatible name


def backoff_delay(attempt: int, base: float, cap: float, rng: Callable[[], float]) -> float:
    """attempt is 0-based. Full-ish jitter: half fixed, half random, capped."""
    raw = min(cap, base * (2 ** attempt))
    return raw / 2 + (raw / 2) * rng()


def call_with_backoff(
    fn: Callable[[], T],
    *,
    max_retries: int = 5,
    base: float = 1.0,
    cap: float = 20.0,
    sleep: Callable[[float], None] = time.sleep,
    rng: Callable[[], float] = random.random,
    retryable: Callable[[BaseException], bool] = is_retryable,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> T:
    attempt = 0
    while True:
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001
            if not retryable(exc) or attempt >= max_retries:
                raise
            delay = backoff_delay(attempt, base, cap, rng)
            if deadline is not None and clock() + delay >= deadline:
                raise  # wall-clock budget spent: give up with the last error
            log.info("transient LLM error (%s, status=%s); retry %d/%d in %.1fs",
                     type(exc).__name__, status_of(exc), attempt + 1, max_retries, delay)
            sleep(delay)
            attempt += 1
