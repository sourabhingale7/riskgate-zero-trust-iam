"""The decision cache -- Redis-backed, with an in-process fallback.

Zero Trust requires a decision on **every** request, which makes the Policy Engine a
per-request dependency of every protected resource. Caching is therefore not an
optimisation to be added later; it is what keeps a per-request architecture affordable.

Two commitments make caching safe here rather than merely fast:

**The cache key is the decision's inputs.** Not the subject, not the session, not the
token: the normalised feature vector plus the configuration fingerprint. Two requests
share a cached answer only if the model would have computed the identical answer for
them. A configuration change invalidates the whole cache implicitly, because the
fingerprint is part of every key.

**The TTL is bounded by policy, not by convenience.** A cached decision is a decision
made in the past, and the whole point of continuous evaluation is that certificate
lifecycle state changes *during* a session. A five-second TTL means a revocation takes
effect within five seconds rather than within a session; a five-minute TTL would
quietly reintroduce the gap the architecture exists to close. The default comes from
`service.decision_cache.ttl_seconds` and the loader refuses anything unreasonable.

Redis being unavailable is never fatal. The engine degrades to an in-process cache and
says so on ``/health``, because an engine that stops deciding because its cache is down
has turned an optimisation into a single point of failure.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple

try:  # pragma: no cover - exercised by whichever branch the environment provides
    import redis as _redis_module
except ImportError:  # pragma: no cover
    _redis_module = None  # type: ignore[assignment]


@dataclass(frozen=True)
class CacheStats:
    """What the cache has actually been doing, for /health and the desktop client."""

    backend: str
    hits: int
    misses: int
    stores: int
    errors: int
    ttl_seconds: float

    @property
    def hit_rate(self) -> float:
        total = self.hits + self.misses
        return 0.0 if total == 0 else self.hits / total

    def to_dict(self) -> Dict[str, Any]:
        return {
            "backend": self.backend,
            "hits": self.hits,
            "misses": self.misses,
            "stores": self.stores,
            "errors": self.errors,
            "ttl_seconds": self.ttl_seconds,
            "hit_rate": round(self.hit_rate, 4),
        }


class DecisionCache:
    """A TTL cache over scored decisions, keyed by the inputs that produced them."""

    def __init__(
        self,
        url: Optional[str] = None,
        ttl_seconds: float = 5.0,
        config_fingerprint: str = "",
        enabled: bool = True,
        namespace: str = "riskgate:decision",
    ) -> None:
        self._ttl = max(0.0, float(ttl_seconds))
        self._enabled = enabled and self._ttl > 0
        self._fingerprint = config_fingerprint
        self._namespace = namespace

        self._lock = threading.Lock()
        self._local: Dict[str, Tuple[float, Dict[str, Any]]] = {}
        self._hits = 0
        self._misses = 0
        self._stores = 0
        self._errors = 0

        self._redis = self._connect(url)

    # -- connection ----------------------------------------------------------

    def _connect(self, url: Optional[str]):
        if not self._enabled or not url or _redis_module is None:
            return None

        try:
            client = _redis_module.Redis.from_url(
                url,
                socket_connect_timeout=1.0,
                socket_timeout=1.0,
                decode_responses=True,
            )
            client.ping()
            return client
        except Exception:
            # A cache that cannot be reached is a cache that is not used. It is not
            # a reason to stop deciding, and /health reports the degraded backend.
            self._errors += 1
            return None

    @property
    def backend(self) -> str:
        if not self._enabled:
            return "disabled"
        return "redis" if self._redis is not None else "in-process"

    @property
    def available(self) -> bool:
        return self._enabled

    # -- keying --------------------------------------------------------------

    def key_for(self, features: Mapping[str, float]) -> str:
        """The cache key: the feature vector plus the configuration fingerprint.

        Two requests share an answer only when the model would compute the identical
        answer for both. Including the fingerprint means a policy change invalidates
        every entry without anyone having to remember to flush.
        """
        canonical = ",".join(f"{k}={float(v):.17f}" for k, v in sorted(features.items()))
        digest = hashlib.sha256(f"{self._fingerprint}\x1f{canonical}".encode("utf-8")).hexdigest()
        return f"{self._namespace}:{digest}"

    # -- operations ----------------------------------------------------------

    def get(self, features: Mapping[str, float]) -> Optional[Dict[str, Any]]:
        if not self._enabled:
            return None

        key = self.key_for(features)

        if self._redis is not None:
            try:
                raw = self._redis.get(key)
                if raw is not None:
                    with self._lock:
                        self._hits += 1
                    return json.loads(raw)
            except Exception:
                with self._lock:
                    self._errors += 1
                self._redis = None  # fall back for the rest of this process's life
            else:
                with self._lock:
                    self._misses += 1
                return None

        with self._lock:
            entry = self._local.get(key)
            if entry is not None and (time.monotonic() - entry[0]) <= self._ttl:
                self._hits += 1
                return dict(entry[1])

            if entry is not None:
                del self._local[key]

            self._misses += 1
            return None

    def put(self, features: Mapping[str, float], payload: Mapping[str, Any]) -> None:
        if not self._enabled:
            return

        key = self.key_for(features)

        # The audit record is deliberately NOT cached. Every request must produce its
        # own chain entry with its own sequence number, or the audit log would show
        # fewer decisions than were actually made -- which is the one thing an audit
        # log must never do.
        cacheable = {k: v for k, v in payload.items() if k not in ("audit",)}

        if self._redis is not None:
            try:
                self._redis.setex(key, max(1, int(self._ttl)), json.dumps(cacheable))
                with self._lock:
                    self._stores += 1
                return
            except Exception:
                with self._lock:
                    self._errors += 1
                self._redis = None

        with self._lock:
            self._local[key] = (time.monotonic(), dict(cacheable))
            self._stores += 1

            # Bound the fallback so a long-running process cannot grow without limit.
            if len(self._local) > 10_000:
                cutoff = time.monotonic() - self._ttl
                self._local = {k: v for k, v in self._local.items() if v[0] > cutoff}

    def clear(self) -> None:
        """Drop every entry. Used by the tests and after a policy change."""
        with self._lock:
            self._local.clear()

        if self._redis is not None:
            try:
                for key in self._redis.scan_iter(f"{self._namespace}:*"):
                    self._redis.delete(key)
            except Exception:
                with self._lock:
                    self._errors += 1

    def stats(self) -> CacheStats:
        with self._lock:
            return CacheStats(
                backend=self.backend,
                hits=self._hits,
                misses=self._misses,
                stores=self._stores,
                errors=self._errors,
                ttl_seconds=self._ttl,
            )
