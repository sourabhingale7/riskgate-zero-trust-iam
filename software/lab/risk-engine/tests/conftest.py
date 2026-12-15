"""Test-session setup.

Importing ``app.main`` constructs the process-wide :class:`AuditChain` against
``RISKGATE_AUDIT_PATH``. Inside the container that variable points at the *live*
audit log, so a test session run with ``docker compose exec`` would become a second
writer to a log the running server is already appending to. Two writers means two
independent sequence counters, and the chain correctly reports the result as broken.

An audit chain has exactly one writer, by construction. This module enforces that for
the test session by redirecting the suite to a throwaway log **before** ``app.main`` is
imported anywhere. It must therefore stay in ``conftest.py``, which pytest loads first.
"""

from __future__ import annotations

import os
import tempfile
import uuid
from pathlib import Path

# Redirect before any test module imports app.main.
_SESSION_LOG = Path(tempfile.gettempdir()) / f"riskgate-test-audit-{uuid.uuid4().hex}.jsonl"
os.environ["RISKGATE_AUDIT_PATH"] = str(_SESSION_LOG)


def pytest_sessionfinish(session, exitstatus) -> None:  # noqa: ARG001 - pytest hook signature
    """Remove the throwaway audit log, but never fail the run over it."""
    try:
        _SESSION_LOG.unlink(missing_ok=True)
    except OSError:
        pass
