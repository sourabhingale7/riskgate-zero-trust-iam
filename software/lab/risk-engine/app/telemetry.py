"""Ships the CAEP audit stream to Elasticsearch for search and retention.

Layer 8 of the architecture. The hash-chained JSON Lines log on disk is the
authoritative record; Elasticsearch is the *search* surface over it, which is what
makes an audit trail usable by a SIEM rather than merely present on a volume.

The design commitment that matters: **telemetry must never be able to stall an
authorisation decision.** A search cluster that is slow, full, or gone is an
operational inconvenience; a Policy Engine that blocks on it becomes a single point of
failure for every protected resource in the estate. So shipping is:

- **buffered** -- records accumulate in a bounded queue and leave in batches;
- **off the request path** -- a background worker drains the queue, never the handler;
- **lossy under pressure, and honest about it** -- when the queue is full the oldest
  records are dropped and the drop count is reported on ``/health``, rather than
  applying back-pressure to the decision path or silently pretending nothing was lost.

Losing a *searchable copy* of an audit record is acceptable because the authoritative
hash-chained log on disk has not lost it. That asymmetry is the whole reason the disk
log is the primary and this is the secondary.
"""

from __future__ import annotations

import json
import queue
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional

import httpx


@dataclass(frozen=True)
class ShipperStats:
    """What the shipper has actually managed to do."""

    enabled: bool
    endpoint: Optional[str]
    queued: int
    shipped: int
    dropped: int
    failures: int
    last_error: Optional[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "endpoint": self.endpoint,
            "queued": self.queued,
            "shipped": self.shipped,
            "dropped": self.dropped,
            "failures": self.failures,
            "last_error": self.last_error,
        }


class AuditShipper:
    """A background batch shipper for CAEP audit events."""

    def __init__(
        self,
        endpoint: Optional[str] = None,
        index: str = "riskgate-audit",
        batch_size: int = 50,
        flush_interval_seconds: float = 2.0,
        queue_size: int = 5000,
        timeout_seconds: float = 3.0,
    ) -> None:
        self._endpoint = endpoint.rstrip("/") if endpoint else None
        self._index = index
        self._batch_size = max(1, batch_size)
        self._flush_interval = max(0.1, flush_interval_seconds)
        self._timeout = timeout_seconds

        self._queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=queue_size)
        self._lock = threading.Lock()
        self._shipped = 0
        self._dropped = 0
        self._failures = 0
        self._last_error: Optional[str] = None

        self._stopping = threading.Event()
        self._worker: Optional[threading.Thread] = None

        if self._endpoint:
            self._worker = threading.Thread(
                target=self._run, name="riskgate-audit-shipper", daemon=True
            )
            self._worker.start()

    @property
    def enabled(self) -> bool:
        return self._endpoint is not None

    # -- the request path ----------------------------------------------------

    def ship(self, record: Mapping[str, Any]) -> None:
        """Enqueue one record. Returns immediately, always.

        This is called from the decision path, so it must not block, must not raise,
        and must not do I/O. Under pressure it drops the oldest record and counts it.
        """
        if not self.enabled:
            return

        payload = dict(record)

        try:
            self._queue.put_nowait(payload)
        except queue.Full:
            # Drop the OLDEST, not the newest: recent decisions are more useful to an
            # investigator than stale ones, and the authoritative log has both anyway.
            try:
                self._queue.get_nowait()
                self._queue.put_nowait(payload)
            except (queue.Empty, queue.Full):
                pass

            with self._lock:
                self._dropped += 1

    # -- the background worker -----------------------------------------------

    def _run(self) -> None:  # pragma: no cover - timing-dependent background loop
        while not self._stopping.is_set():
            batch = self._drain(self._batch_size, self._flush_interval)
            if batch:
                self._send(batch)

        remaining = self._drain(self._batch_size * 4, 0.0)
        if remaining:
            self._send(remaining)

    def _drain(self, limit: int, wait: float):
        batch = []
        deadline = time.monotonic() + wait

        while len(batch) < limit:
            timeout = max(0.0, deadline - time.monotonic())
            try:
                batch.append(self._queue.get(timeout=timeout) if timeout > 0 else self._queue.get_nowait())
            except queue.Empty:
                break

        return batch

    def _send(self, batch) -> None:
        if not self._endpoint:
            return

        # The Elasticsearch bulk format: one action line, one document line.
        lines = []
        for record in batch:
            lines.append(json.dumps({"index": {"_index": self._index}}))
            lines.append(json.dumps(record))
        body = "\n".join(lines) + "\n"

        try:
            response = httpx.post(
                f"{self._endpoint}/_bulk",
                content=body.encode("utf-8"),
                headers={"Content-Type": "application/x-ndjson"},
                timeout=self._timeout,
            )

            if response.status_code >= 300:
                raise httpx.HTTPError(f"HTTP {response.status_code}: {response.text[:200]}")

            with self._lock:
                self._shipped += len(batch)
                self._last_error = None
        except Exception as exc:
            with self._lock:
                self._failures += 1
                self._dropped += len(batch)
                self._last_error = str(exc)[:300]

    # -- lifecycle -----------------------------------------------------------

    def flush(self, timeout_seconds: float = 5.0) -> None:
        """Block until the queue drains or the timeout elapses. Tests and shutdown only."""
        deadline = time.monotonic() + timeout_seconds
        while not self._queue.empty() and time.monotonic() < deadline:
            time.sleep(0.05)

    def close(self) -> None:
        self._stopping.set()
        if self._worker is not None:
            self._worker.join(timeout=5.0)

    def stats(self) -> ShipperStats:
        with self._lock:
            return ShipperStats(
                enabled=self.enabled,
                endpoint=self._endpoint,
                queued=self._queue.qsize(),
                shipped=self._shipped,
                dropped=self._dropped,
                failures=self._failures,
                last_error=self._last_error,
            )
