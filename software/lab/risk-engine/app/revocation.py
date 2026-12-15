"""Revocation state, evaluated continuously and encoded fail-visible.

This is the other half of the novel claim. Certificate lifecycle state is not merely
*read* from the certificate (see :mod:`app.certificates`) -- one part of it, revocation,
lives outside the certificate and changes **during a session**. Consulting it once at
handshake leaves exactly the gap continuous evaluation is meant to close: a certificate
revoked mid-session continues to underpin an access decision until that session ends of
its own accord.

Here it is consulted on **every request**. Revoke a certificate and the very next
request through the enforcement point is denied -- not the next session, the next
request. That is what "continuous verification" has to mean to be worth saying.

Two design commitments, both load-bearing:

**Fail-visible, never soft-fail.** Where status cannot be determined -- the responder
is unreachable, the query times out, the authority does not recognise the serial -- the
answer is ``unknown``, which the feature map scores at 0.5 and which therefore
contributes 0.33 x 0.5 = 0.165 to the core. It is *visible in the score and in the
audit envelope*. The alternative, which most TLS clients adopt, is to proceed as if the
answer had been "good": an unreachable responder becomes an invisible pass.

**Unknown is the default, not good.** Every path that fails returns ``unknown``. There
is no code path in this module that turns an absence of evidence into evidence of
absence.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, Optional, Set

GOOD = "good"
UNKNOWN = "unknown"
REVOKED = "revoked"


@dataclass(frozen=True)
class RevocationAnswer:
    """What the lookup concluded, and why."""

    serial: str
    state: str
    source: str
    detail: str
    elapsed_ms: float
    from_cache: bool = False

    @property
    def responder_unreachable(self) -> bool:
        return self.state == UNKNOWN

    def to_dict(self) -> Dict[str, object]:
        return {
            "serial": self.serial,
            "status": self.state,
            "source": self.source,
            "detail": self.detail,
            "elapsed_ms": round(self.elapsed_ms, 4),
            "from_cache": self.from_cache,
            "fail_mode": "visible",
        }


class RevocationRegistry:
    """The authority's revocation state, as the Policy Engine sees it.

    In the laboratory the certification authority itself serves the responder role; no
    separate OCSP container is deployed. The registry is the engine's view of that
    authority: serials it has been told are revoked, serials it has been told are good,
    and -- crucially -- everything else, which is ``unknown``.

    Thread-safe. Backed by a file so that revocations survive an engine restart, which
    matters because a revocation that is forgotten on restart is a revocation that
    silently becomes an allow.
    """

    def __init__(
        self,
        path: Optional[Path | str] = None,
        known_good: Optional[Iterable[str]] = None,
        cache_ttl_seconds: float = 5.0,
        authority: Optional[object] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._path = Path(path) if path is not None else None
        self._revoked: Set[str] = set()
        self._known_good: Set[str] = {self._normalise(s) for s in (known_good or ())}
        self._cache: Dict[str, tuple[float, RevocationAnswer]] = {}
        self._cache_ttl = max(0.0, cache_ttl_seconds)

        # The certification authority, consulted when the local registry has nothing
        # to say. Optional so the registry remains usable and testable standalone.
        self._authority = authority

        # Serials the deployment already knows are revoked, injected for demonstrations
        # and for the acceptance checks.
        seeded = os.environ.get("RISKGATE_REVOKED_SERIALS", "")
        for serial in seeded.split(","):
            if serial.strip():
                self._revoked.add(self._normalise(serial))

        if self._path is not None and self._path.exists():
            for line in self._path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    self._revoked.add(self._normalise(line))

    @staticmethod
    def _normalise(serial: str) -> str:
        """Serials arrive in mixed case, sometimes colon-separated. Compare canonically."""
        return serial.strip().replace(":", "").replace(" ", "").upper().lstrip("0") or "0"

    # -- queries -------------------------------------------------------------

    def check(self, serial: Optional[str]) -> RevocationAnswer:
        """The revocation state of one serial. Never raises; never guesses ``good``."""
        started = time.perf_counter()

        if not serial or not serial.strip():
            return RevocationAnswer(
                serial=serial or "",
                state=UNKNOWN,
                source="registry",
                detail="no serial was presented, so nothing could be checked",
                elapsed_ms=(time.perf_counter() - started) * 1000.0,
            )

        key = self._normalise(serial)

        with self._lock:
            cached = self._cache.get(key)
            if cached is not None and (time.monotonic() - cached[0]) <= self._cache_ttl:
                answer = cached[1]
                return RevocationAnswer(
                    serial=answer.serial,
                    state=answer.state,
                    source=answer.source,
                    detail=answer.detail,
                    elapsed_ms=(time.perf_counter() - started) * 1000.0,
                    from_cache=True,
                )

            # Precedence. A revocation the engine has been told about is NOT overturned
            # by an authority that has not caught up: the safe direction is to keep
            # refusing, so the local revocation set is consulted first and wins.
            if key in self._revoked:
                state, detail, source = (
                    REVOKED,
                    "the certification authority has revoked this certificate",
                    "registry",
                )
            elif key in self._known_good:
                state, detail, source = (
                    GOOD,
                    "the certification authority vouches for this certificate",
                    "registry",
                )
            else:
                state, detail, source = self._ask_authority(serial)

            answer = RevocationAnswer(
                serial=serial,
                state=state,
                source=source,
                detail=detail,
                elapsed_ms=(time.perf_counter() - started) * 1000.0,
            )

            if self._cache_ttl > 0:
                self._cache[key] = (time.monotonic(), answer)

            return answer

    # -- mutations -----------------------------------------------------------

    def revoke(self, serial: str) -> RevocationAnswer:
        """Mark a serial revoked, effective on the **next request**.

        The cache entry is dropped rather than updated, so nothing can serve a stale
        `good` after a revocation. This is the operation that demonstrates the whole
        argument: revoke, then re-request, and the decision has changed without the
        session ending.
        """
        key = self._normalise(serial)

        with self._lock:
            self._revoked.add(key)
            self._known_good.discard(key)
            self._cache.pop(key, None)
            self._persist()

        return RevocationAnswer(
            serial=serial,
            state=REVOKED,
            source="step-ca",
            detail="revoked; effective on the next request",
            elapsed_ms=0.0,
        )

    def vouch(self, serial: str) -> RevocationAnswer:
        """Record that the authority vouches for a serial (laboratory convenience)."""
        key = self._normalise(serial)

        with self._lock:
            self._known_good.add(key)
            self._revoked.discard(key)
            self._cache.pop(key, None)
            self._persist()

        return RevocationAnswer(
            serial=serial,
            state=GOOD,
            source="step-ca",
            detail="the authority vouches for this certificate",
            elapsed_ms=0.0,
        )

    def reinstate(self, serial: str) -> None:
        """Undo a revocation. Laboratory only; real PKI has no such operation."""
        key = self._normalise(serial)
        with self._lock:
            self._revoked.discard(key)
            self._cache.pop(key, None)
            self._persist()

    def forget(self, serial: str) -> RevocationAnswer:
        """Return a serial to the state of never having been asked about.

        Not a PKI operation -- there is no "un-know" in the real world. It exists so a
        demonstration can *establish* the precondition it claims to be showing, rather
        than inheriting whatever state an earlier run happened to leave behind. A demo
        whose opening line depends on the order the demos were run in is a demo that
        will eventually assert something false in front of an examiner.

        Note what this does NOT do: it never fabricates a `good`. Forgetting a serial
        moves it to `unknown`, which is the cautious direction.
        """
        key = self._normalise(serial)

        with self._lock:
            self._known_good.discard(key)
            self._revoked.discard(key)
            self._cache.pop(key, None)
            self._persist()

        return RevocationAnswer(
            serial=serial,
            state=UNKNOWN,
            source="registry",
            detail="the registry has been returned to never having asked",
            elapsed_ms=0.0,
        )

    @property
    def revoked_serials(self) -> Set[str]:
        with self._lock:
            return set(self._revoked)

    def _ask_authority(self, serial: str) -> tuple[str, str, str]:
        """Consult the certification authority for a serial the registry does not know.

        Returns ``unknown`` on every failure path. There is deliberately no branch
        here that turns an unreachable or silent authority into a ``good`` answer --
        that is precisely the soft-fail the revocation feature is designed to refuse.
        """
        if self._authority is None:
            return (UNKNOWN, "the authority has not answered for this serial", "registry")

        try:
            answer = self._authority.check(serial)
        except Exception as exc:
            return (UNKNOWN, f"the authority could not be consulted: {type(exc).__name__}", "step-ca")

        return (answer.state, answer.detail, "step-ca")

    def _persist(self) -> None:
        """Write the revocation set. A revocation forgotten on restart becomes an allow."""
        if self._path is None:
            return

        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._path.write_text("\n".join(sorted(self._revoked)) + "\n", encoding="utf-8")
        except OSError:
            # A read-only volume must not stop the engine deciding. The in-memory set
            # remains authoritative for this process's lifetime.
            pass
