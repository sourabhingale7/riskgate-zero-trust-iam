"""The CAEP audit envelope and its hash chain -- Thesis S5.7, Derivation Appendix B step 8.

Each decision produces a structured event written to a JSON Lines log. The envelope is
aligned with the OpenID Continuous Access Evaluation Profile and records the subject,
resource, decision, score, per-feature contributions, the name of any floor that fired,
a monotonically increasing sequence number and a timestamp.

The log is **tamper-evident, not merely append-only**: each record carries the SHA-256
hash of its predecessor together with its own, so the file forms a chain that cannot be
edited, reordered or truncated in the middle without detection. ``GET /audit/verify``
recomputes the chain rather than trusting the stored hashes.

The canonical payload encoding here is byte-identical to the .NET implementation in
``RiskGate.Core.Audit.CaepEvent``, so a chain written by either engine verifies under
the other.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence


class AuditChainConflictError(RuntimeError):
    """Raised when a second process is found writing to the same audit log."""

#: The hash the first record links to. Fixed, so a chain's start is verifiable.
GENESIS_HASH = "0" * 64

#: ASCII unit separator: cannot occur in any field, so the canonical encoding is
#: unambiguous and two different records cannot canonicalise identically.
_FS = "\x1f"

CAEP_EVENT_TYPE = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"


def _number(value: float) -> str:
    """The canonical numeric encoding: fixed-point, 17 decimal places.

    This is *specified*, not inherited from either language's default. Left to
    their defaults, Python's ``repr`` renders 0.0 as ``'0.0'`` while .NET's
    round-trip format renders it as ``'0'``, and their exponent notation differs in
    both case and digit count. Either divergence would make a record written by one
    engine unverifiable by the other, defeating the point of a portable audit
    envelope.

    Seventeen decimal places is exact for every value this envelope carries:
    scores, contributions and normalised features all live in [0, 1].

    Must stay byte-identical to ``CaepEvent.CanonicalNumber`` in RiskGate.Core.
    """
    return f"{float(value):.17f}"


@dataclass(frozen=True)
class CaepEvent:
    """One decision, recorded as a CAEP event."""

    sequence: int
    timestamp: str
    subject: str
    resource: str
    decision: str
    score: float
    linear_score: float
    floor_value: float
    weighted_contributions: Mapping[str, float]
    features: Mapping[str, float]
    fired_floors: Sequence[str]
    previous_hash: str
    hash: str = ""
    event_type: str = CAEP_EVENT_TYPE

    # -- canonical form and hashing -----------------------------------------

    def canonical_payload(self) -> str:
        """Every field except the hash itself, serialised deterministically."""
        parts = [
            str(self.sequence),
            self.timestamp,
            self.subject,
            self.resource,
            self.decision,
            _number(self.score),
            _number(self.linear_score),
            _number(self.floor_value),
            "".join(f"{k}={_number(v)}," for k, v in sorted(self.weighted_contributions.items())),
            "".join(f"{k}={_number(v)}," for k, v in sorted(self.features.items())),
            ",".join(self.fired_floors),
            self.previous_hash,
        ]
        return _FS.join(parts)

    def compute_hash(self) -> str:
        """SHA-256 of the canonical payload, lower-case hex."""
        return hashlib.sha256(self.canonical_payload().encode("utf-8")).hexdigest()

    def hash_is_intact(self) -> bool:
        return self.hash == self.compute_hash()

    def sealed(self) -> "CaepEvent":
        """Return a copy with its hash computed."""
        return CaepEvent(
            sequence=self.sequence,
            timestamp=self.timestamp,
            subject=self.subject,
            resource=self.resource,
            decision=self.decision,
            score=self.score,
            linear_score=self.linear_score,
            floor_value=self.floor_value,
            weighted_contributions=dict(self.weighted_contributions),
            features=dict(self.features),
            fired_floors=list(self.fired_floors),
            previous_hash=self.previous_hash,
            hash=self.compute_hash(),
            event_type=self.event_type,
        )

    # -- serialisation -------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_type": self.event_type,
            "seq": self.sequence,
            "timestamp": self.timestamp,
            "subject": self.subject,
            "resource": self.resource,
            "decision": self.decision,
            "score": self.score,
            "linear_score": self.linear_score,
            "floor_value": self.floor_value,
            "weighted_contributions": dict(self.weighted_contributions),
            "features": dict(self.features),
            "fired_floors": list(self.fired_floors),
            "prev_hash": self.previous_hash,
            "hash": self.hash,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=False)

    @staticmethod
    def from_dict(payload: Mapping[str, Any]) -> "CaepEvent":
        return CaepEvent(
            sequence=int(payload["seq"]),
            timestamp=str(payload["timestamp"]),
            subject=str(payload["subject"]),
            resource=str(payload["resource"]),
            decision=str(payload["decision"]),
            score=float(payload["score"]),
            linear_score=float(payload["linear_score"]),
            floor_value=float(payload["floor_value"]),
            weighted_contributions={k: float(v) for k, v in payload["weighted_contributions"].items()},
            features={k: float(v) for k, v in payload["features"].items()},
            fired_floors=list(payload["fired_floors"]),
            previous_hash=str(payload["prev_hash"]),
            hash=str(payload.get("hash", "")),
            event_type=str(payload.get("event_type", CAEP_EVENT_TYPE)),
        )

    @staticmethod
    def from_json(line: str) -> "CaepEvent":
        return CaepEvent.from_dict(json.loads(line))


@dataclass(frozen=True)
class ChainVerification:
    """The outcome of recomputing an audit chain."""

    intact: bool
    records_checked: int
    head_hash: str
    first_broken_sequence: Optional[int] = None
    reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "intact": self.intact,
            "records_checked": self.records_checked,
            "head_hash": self.head_hash,
            "first_broken_sequence": self.first_broken_sequence,
            "reason": self.reason,
        }


class AuditChain:
    """A tamper-evident CAEP audit log, persisted as JSON Lines.

    Thread-safe: concurrent request handlers may append without interleaving records
    or racing on the head hash, which is what makes the sequence numbers meaningful
    under load.
    """

    def __init__(self, path: Optional[Path | str] = None, retain_in_memory: int = 500) -> None:
        self._lock = threading.Lock()
        self._path = Path(path) if path is not None else None
        self._records: List[CaepEvent] = []
        self._retain = retain_in_memory
        self._head = GENESIS_HASH
        self._sequence = 0

        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            if self._path.exists():
                for line in self._path.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    record = CaepEvent.from_json(line)
                    self._records.append(record)
                    self._head = record.hash
                    self._sequence = max(self._sequence, record.sequence)
                self._trim()

    @property
    def head_hash(self) -> str:
        with self._lock:
            return self._head

    @property
    def count(self) -> int:
        with self._lock:
            return self._sequence

    def append(
        self,
        subject: str,
        resource: str,
        result: Any,
        timestamp: Optional[datetime] = None,
    ) -> CaepEvent:
        """Append one decision to the chain and return the sealed record.

        An audit chain has exactly one writer. A second process appending to the same
        file would carry its own sequence counter and its own head hash, and the two
        interleaved streams would produce a chain that fails verification -- correctly,
        but confusingly, because nothing was tampered with. The guard below notices the
        situation and names it, rather than leaving a maintainer to infer it from a
        sequence number that jumps backwards.
        """
        with self._lock:
            self._detect_foreign_writer()
            self._sequence += 1
            moment = (timestamp or datetime.now(timezone.utc)).astimezone(timezone.utc)

            record = CaepEvent(
                sequence=self._sequence,
                timestamp=moment.strftime("%Y-%m-%dT%H:%M:%S.%f0Z"),
                subject=subject,
                resource=resource,
                decision=result.decision,
                score=result.composite_score,
                linear_score=result.linear_score,
                floor_value=result.floor_value,
                weighted_contributions=dict(result.contributions),
                features=dict(result.features),
                fired_floors=[f.name for f in result.fired_floors],
                previous_hash=self._head,
            ).sealed()

            self._records.append(record)
            self._head = record.hash
            self._trim()

            if self._path is not None:
                with self._path.open("a", encoding="utf-8") as handle:
                    handle.write(record.to_json() + "\n")

            return record

    def recent(self, count: int = 50) -> List[CaepEvent]:
        """The most recent records, newest last."""
        with self._lock:
            return list(self._records[-count:])

    def verify(self) -> ChainVerification:
        """Recompute the chain and report whether it is intact.

        When the chain is backed by a file the whole file is verified; the in-memory
        window is only a cache and verifying it alone would silently skip records.
        """
        if self._path is not None and self._path.exists():
            return verify_file(self._path)

        with self._lock:
            return verify_records(self._records)

    def _detect_foreign_writer(self) -> None:
        """Refuse to append behind another writer.

        Cheap: reads only the tail of the file, and only when the chain is
        file-backed. If the last record on disk is not the one this instance wrote,
        some other process owns the log.
        """
        # Deliberately NOT skipped when this instance has written nothing yet: a
        # second writer's very first append is precisely the dangerous case, and at
        # that moment its head is still the genesis hash while the file is not empty.
        if self._path is None or not self._path.exists():
            return

        try:
            with self._path.open("rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                if size == 0:
                    return

                # 4 KiB comfortably covers one record; a short file is read whole.
                window = min(size, 4096)
                handle.seek(size - window)
                tail = handle.read(window).decode("utf-8", errors="replace")
        except OSError:
            # An unreadable log must not take the decision path down with it.
            return

        lines = [line for line in tail.splitlines() if line.strip()]
        if not lines:
            return

        try:
            last = CaepEvent.from_json(lines[-1])
        except (json.JSONDecodeError, KeyError, ValueError):
            return

        if last.hash != self._head:
            raise AuditChainConflictError(
                f"{self._path} was last written by another process "
                f"(its head is {last.hash[:16]}..., this instance holds {self._head[:16]}...). "
                "An audit chain has exactly one writer; point this process at its own log "
                "via RISKGATE_AUDIT_PATH."
            )

    def _trim(self) -> None:
        if self._retain > 0 and len(self._records) > self._retain:
            del self._records[: len(self._records) - self._retain]


def verify_records(records: Sequence[CaepEvent]) -> ChainVerification:
    """Verify a sequence of records forms an unbroken chain from genesis."""
    expected_previous = GENESIS_HASH
    expected_sequence = 0

    for record in records:
        expected_sequence += 1

        if record.sequence != expected_sequence:
            return ChainVerification(
                False,
                expected_sequence - 1,
                expected_previous,
                record.sequence,
                f"Sequence number is {record.sequence} where {expected_sequence} was expected: "
                "a record has been removed or reordered.",
            )

        if record.previous_hash != expected_previous:
            return ChainVerification(
                False,
                expected_sequence - 1,
                expected_previous,
                record.sequence,
                "The prev_hash link does not match the preceding record: "
                "the chain has been cut or reordered.",
            )

        if not record.hash_is_intact():
            return ChainVerification(
                False,
                expected_sequence - 1,
                expected_previous,
                record.sequence,
                "The record's own hash does not match its contents: the record has been edited.",
            )

        expected_previous = record.hash

    return ChainVerification(True, len(records), expected_previous)


def verify_file(path: Path | str) -> ChainVerification:
    """Verify a chain read from disk without loading it into a live instance."""
    target = Path(path)
    if not target.exists():
        return ChainVerification(False, 0, GENESIS_HASH, None, f"Audit log not found: {target}")

    records: List[CaepEvent] = []
    for line_number, line in enumerate(target.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            records.append(CaepEvent.from_json(line))
        except (json.JSONDecodeError, KeyError, ValueError) as exc:
            return ChainVerification(
                False, len(records), GENESIS_HASH, None,
                f"Line {line_number} is not a valid record: {exc}",
            )

    return verify_records(records)
