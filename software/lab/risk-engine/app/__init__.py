"""RiskGate Policy Engine.

The containerised FastAPI implementation of the Policy Engine of NIST SP 800-207.
It reads the same ``config/risk_config.yaml`` as the .NET engine, so the two
implementations cannot drift apart in their weights, thresholds or floors.
"""

__version__ = "1.0.0"

__all__ = ["__version__"]
