"""Queries the certification authority for revocation state.

In the laboratory the certification authority itself serves the responder role; no
separate OCSP container is deployed. This module is the engine's client for it.

The important property is what happens when the authority **cannot** be reached, and
the answer is the one the whole of S4.8 is about: ``unknown``, never ``good``. Where
most TLS clients soft-fail -- proceeding as though an unreachable responder had
answered "good" -- this returns an answer that scores 0.5 and contributes 0.165 to the
core. The uncertainty appears in the score and in the audit envelope instead of
disappearing.

Precedence, when both sources have an opinion:

1. the **local registry** wins if it says ``revoked``. A revocation the engine has been
   told about is not overturned by an authority that has not caught up, because the
   safe direction is to keep refusing.
2. otherwise the **authority** is asked, and its answer is used.
3. if neither can speak for the serial, the answer is ``unknown``.

Nothing here can produce ``good`` from an absence of evidence.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

import httpx

GOOD = "good"
UNKNOWN = "unknown"
REVOKED = "revoked"


@dataclass(frozen=True)
class AuthorityAnswer:
    """What the certification authority said, and how long it took to say it."""

    serial: str
    state: str
    detail: str
    elapsed_ms: float
    reachable: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "serial": self.serial,
            "status": self.state,
            "detail": self.detail,
            "elapsed_ms": round(self.elapsed_ms, 4),
            "authority_reachable": self.reachable,
        }


class StepCaClient:
    """A revocation client for step-ca, which fails visible rather than silent."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        timeout_seconds: float = 2.0,
        verify_tls: bool = False,
        health_cache_seconds: float = 10.0,
    ) -> None:
        self._base_url = base_url.rstrip("/") if base_url else None

        # The laboratory authority signs its own certificate, and the engine reaches it
        # over the Compose network. Verification is off here for that reason and that
        # reason only; a production deployment would pin the authority's root.
        self._verify = verify_tls
        self._timeout = timeout_seconds

        self._lock = threading.Lock()
        self._health_cache: Optional[tuple[float, bool]] = None
        self._health_cache_seconds = health_cache_seconds
        self._queries = 0
        self._unreachable = 0

    @property
    def configured(self) -> bool:
        return self._base_url is not None

    @property
    def base_url(self) -> Optional[str]:
        return self._base_url

    # -- health --------------------------------------------------------------

    def reachable(self) -> bool:
        """Whether the authority answered its health endpoint recently."""
        if not self.configured:
            return False

        with self._lock:
            cached = self._health_cache
            if cached is not None and (time.monotonic() - cached[0]) < self._health_cache_seconds:
                return cached[1]

        healthy = False
        try:
            response = httpx.get(f"{self._base_url}/health", timeout=self._timeout, verify=self._verify)
            healthy = response.status_code == 200
        except Exception:
            healthy = False

        with self._lock:
            self._health_cache = (time.monotonic(), healthy)

        return healthy

    # -- revocation ----------------------------------------------------------

    def check(self, serial: str) -> AuthorityAnswer:
        """Ask the authority about one serial.

        Every failure path returns ``unknown``. There is deliberately no branch in
        this method that produces ``good`` because something went wrong.
        """
        started = time.perf_counter()

        if not self.configured:
            return AuthorityAnswer(
                serial=serial,
                state=UNKNOWN,
                detail="no certification authority is configured",
                elapsed_ms=(time.perf_counter() - started) * 1000.0,
                reachable=False,
            )

        with self._lock:
            self._queries += 1

        try:
            # step-ca exposes revocation over its own API. A 200 with revoked=true is
            # a revocation; a 404 means the authority does not know this serial, which
            # is not the same as vouching for it.
            response = httpx.get(
                f"{self._base_url}/revocations/{serial}",
                timeout=self._timeout,
                verify=self._verify,
            )
            elapsed = (time.perf_counter() - started) * 1000.0

            if response.status_code == 200:
                body = response.json() if response.content else {}
                revoked = bool(body.get("revoked", True))
                return AuthorityAnswer(
                    serial=serial,
                    state=REVOKED if revoked else GOOD,
                    detail="the authority answered for this serial",
                    elapsed_ms=elapsed,
                    reachable=True,
                )

            if response.status_code == 404:
                return AuthorityAnswer(
                    serial=serial,
                    state=UNKNOWN,
                    detail="the authority does not recognise this serial",
                    elapsed_ms=elapsed,
                    reachable=True,
                )

            return AuthorityAnswer(
                serial=serial,
                state=UNKNOWN,
                detail=f"the authority returned HTTP {response.status_code}",
                elapsed_ms=elapsed,
                reachable=True,
            )
        except httpx.TimeoutException:
            with self._lock:
                self._unreachable += 1
            return AuthorityAnswer(
                serial=serial,
                state=UNKNOWN,
                detail=f"the authority did not answer within {self._timeout:.0f}s",
                elapsed_ms=(time.perf_counter() - started) * 1000.0,
                reachable=False,
            )
        except Exception as exc:
            with self._lock:
                self._unreachable += 1
            return AuthorityAnswer(
                serial=serial,
                state=UNKNOWN,
                detail=f"the authority could not be reached: {type(exc).__name__}",
                elapsed_ms=(time.perf_counter() - started) * 1000.0,
                reachable=False,
            )

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "configured": self.configured,
                "base_url": self._base_url,
                "queries": self._queries,
                "unreachable": self._unreachable,
                "fail_mode": "visible",
            }
