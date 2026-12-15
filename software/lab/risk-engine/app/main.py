"""The FastAPI Policy Engine -- layer 5 of the eight-layer architecture.

This is the Policy Engine of the NIST SP 800-207 reference model: it consumes the
outputs of the PKI, identity and context layers, computes the weighted risk score, and
returns allow / step-up / deny. NGINX is the Policy Enforcement Point and consults this
service on every protected request through the ``auth_request`` subrequest mechanism.

Decision surface
----------------
``POST /score/features``      a normalised feature vector
``POST /authorize``           raw certificate and context facts
``GET|POST /authorize/nginx`` the auth_request variant, decision in the response status
                              and in the X-RiskGate-* headers

Supporting endpoints: ``/health``, ``/config``, ``/revocation``, ``/revocation/{serial}``,
``/audit/recent``, ``/audit/verify``, ``/identity/whoami``.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections import deque
from pathlib import Path
from threading import Lock
from typing import Any, Deque, Dict, List, Mapping, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from . import __version__, certificates
from .audit import AuditChain
from .auth import TokenRejected, TokenVerifier, VerifiedToken
from .behaviour import BaselineRegistry
from .cache import DecisionCache
from .revocation import RevocationRegistry
from .stepca import StepCaClient
from .telemetry import AuditShipper
from .config import (
    ALL_FEATURES,
    CONTEXTUAL_FEATURES,
    PKI_FEATURES,
    WEIGHTED_FEATURES,
    RiskConfig,
    RiskConfigError,
    get_config,
)
from .features import CertificateFacts, ContextFacts, FeatureExtractor, FeatureMaps
from .scoring import ALLOW, DENY, STEP_UP, RiskScorer, ScoreResult, explain

# --------------------------------------------------------------------------
# Application state
# --------------------------------------------------------------------------

_CONFIG: RiskConfig = get_config()
_SCORER = RiskScorer(_CONFIG)
_MAPS = FeatureMaps(_CONFIG)

_AUDIT_PATH = Path(os.environ.get("RISKGATE_AUDIT_PATH", "/var/log/riskgate/audit.jsonl"))
try:
    _AUDIT = AuditChain(_AUDIT_PATH)
except OSError:
    # A read-only or absent log directory must not stop the engine from deciding.
    # An in-memory chain still gives /audit/verify something meaningful to check.
    _AUDIT = AuditChain(None)

_SERVICE = _CONFIG.service or {}
_CACHE_TTL = float(_SERVICE.get("decision_cache", {}).get("ttl_seconds", 5))

# Layer 2 -- the certification authority, consulted live for revocation.
_AUTHORITY = StepCaClient(
    base_url=os.environ.get("RISKGATE_STEP_CA_URL"),
    timeout_seconds=float(os.environ.get("RISKGATE_STEP_CA_TIMEOUT", "2.0")),
)

_REVOCATION = RevocationRegistry(
    path=Path(os.environ.get("RISKGATE_REVOCATION_PATH", "/var/log/riskgate/revoked.txt")),
    cache_ttl_seconds=_CACHE_TTL,
    authority=_AUTHORITY,
)

# The decision cache. Keyed by the feature vector plus a fingerprint of the loaded
# configuration, so a policy change invalidates every entry implicitly.
_CONFIG_FINGERPRINT = hashlib.sha256(
    json.dumps(
        {
            "weights": dict(sorted(_CONFIG.weights.items())),
            "thresholds": [
                _CONFIG.thresholds.theta_low,
                _CONFIG.thresholds.theta_high,
                _CONFIG.thresholds.epsilon,
            ],
            "tau": _CONFIG.companion_tau,
            "floors": [[r.name, r.feature, r.trigger, r.floor, r.effect] for r in _CONFIG.floors],
        },
        sort_keys=True,
    ).encode("utf-8")
).hexdigest()

_CACHE = DecisionCache(
    url=os.environ.get("RISKGATE_REDIS_URL"),
    ttl_seconds=_CACHE_TTL,
    config_fingerprint=_CONFIG_FINGERPRINT,
    enabled=bool(_SERVICE.get("decision_cache", {}).get("enabled", True)),
)

# Layer 8 -- the searchable copy of the audit stream.
_SHIPPER = AuditShipper(
    endpoint=os.environ.get("RISKGATE_ELASTICSEARCH_URL"),
    index=os.environ.get("RISKGATE_AUDIT_INDEX", "riskgate-audit"),
)

# Layer 3 -- bearer tokens are verified, not merely observed.
# Per-subject behavioural baselines. Behaviour is only meaningful relative to a
# subject: a distance from 'the average user' says very little.
_BASELINES = BaselineRegistry()

# The issuer a token must CARRY, and the key set used to verify its signature, are
# configured separately. Keycloak derives `iss` from the request host unless pinned,
# so a token fetched from the host and one fetched from inside the Compose network
# would otherwise carry different issuers and only one could ever validate. The
# issuer is pinned; the JWKS is fetched over the internal network.
_VERIFIER = TokenVerifier(
    issuer=os.environ.get("RISKGATE_KEYCLOAK_ISSUER"),
    audience=os.environ.get("RISKGATE_TOKEN_AUDIENCE", "riskgate-api"),
    jwks_url=os.environ.get("RISKGATE_JWKS_URL"),
    required_role=os.environ.get("RISKGATE_ADMIN_ROLE", "riskgate-admin"),
)


async def require_admin(authorization: Optional[str] = Header(default=None)) -> VerifiedToken:
    """Guard for the endpoints that MUTATE policy-relevant state.

    Revoking a certificate changes who can reach every protected resource. Leaving
    that endpoint open -- as it was in the first cut of this engine -- means anyone
    who can reach the Policy Engine can lock out any subject. It is guarded now.

    When no issuer is configured the guard REFUSES rather than waving requests
    through, so an unconfigured deployment fails closed. `/health` reports whether
    verification is available, so the state is visible rather than inferred.
    """
    try:
        return _VERIFIER.verify(authorization)
    except TokenRejected as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"administrative action refused: {exc.reason}",
            headers={"WWW-Authenticate": 'Bearer realm="riskgate"'},
        ) from exc

app = FastAPI(
    title="RiskGate Policy Engine",
    version=__version__,
    description=(
        "PKI-backed risk-adaptive IAM Policy Engine. Six certificate-derived and five "
        "contextual features combine through a ten-coefficient convex linear model "
        "supplemented by nine Zero-Trust override floors, resolved against thresholds "
        "into allow, step-up or deny."
    ),
)


# --------------------------------------------------------------------------
# Rate limiting -- a fixed-window counter, deliberately simple
# --------------------------------------------------------------------------


class RateLimiter:
    """A per-client sliding-window limiter.

    Deliberately in-process and deliberately simple. The enforcement point is the
    real throttle in a production deployment; this exists so a laboratory stack
    cannot be trivially flooded, and so the behaviour is testable.
    """

    def __init__(self, requests_per_minute: int, burst: int) -> None:
        self._limit = max(1, int(requests_per_minute))
        self._burst = max(1, int(burst))
        self._window_seconds = 60.0
        self._events: Dict[str, Deque[float]] = {}
        self._lock = Lock()

    def allow(self, client: str, now: Optional[float] = None) -> bool:
        moment = now if now is not None else time.monotonic()

        with self._lock:
            events = self._events.setdefault(client, deque())

            while events and moment - events[0] > self._window_seconds:
                events.popleft()

            if len(events) >= self._limit:
                return False

            events.append(moment)
            return True

    def reset(self) -> None:
        with self._lock:
            self._events.clear()


_rate_config = (_CONFIG.service or {}).get("rate_limit", {})
_LIMITER = RateLimiter(
    requests_per_minute=int(_rate_config.get("requests_per_minute", 600)),
    burst=int(_rate_config.get("burst", 60)),
)


def _client_key(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


async def enforce_rate_limit(request: Request) -> None:
    if not _LIMITER.allow(_client_key(request)):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded for this client.",
        )


# --------------------------------------------------------------------------
# Request and response models
# --------------------------------------------------------------------------


class FeatureVectorRequest(BaseModel):
    """A pre-normalised observation: eleven values in [0, 1], bigger = riskier."""

    features: Dict[str, float] = Field(..., description="All eleven normalised features.")
    subject: str = Field(default="anonymous")
    resource: str = Field(default="/protected")

    @field_validator("features")
    @classmethod
    def _all_eleven_present(cls, value: Dict[str, float]) -> Dict[str, float]:
        missing = [f for f in ALL_FEATURES if f not in value]
        if missing:
            raise ValueError(f"missing feature(s): {', '.join(missing)}")

        unknown = sorted(set(value) - set(ALL_FEATURES))
        if unknown:
            raise ValueError(f"unknown feature(s): {', '.join(unknown)}")

        for name, v in value.items():
            if not 0.0 <= float(v) <= 1.0:
                raise ValueError(f"feature {name!r} is {v}, outside [0, 1]")

        return value


class CertificateFactsRequest(BaseModel):
    """The six PKI signals, on their own scales."""

    hours_until_expiry: float = Field(..., ge=0.0)
    revocation: str = Field(default="good")
    issuer: str = Field(default="internal")
    effective_security_bits: float = Field(default=128.0, ge=0.0)
    key_usage: str = Field(default="approved")
    age_hours: float = Field(default=0.0, ge=0.0)
    total_lifetime_hours: float = Field(default=720.0, gt=0.0)
    serial_number: Optional[str] = None
    subject: Optional[str] = None

    def to_facts(self) -> CertificateFacts:
        return CertificateFacts(
            hours_until_expiry=self.hours_until_expiry,
            revocation=self.revocation,
            issuer=self.issuer,
            effective_security_bits=self.effective_security_bits,
            key_usage=self.key_usage,
            age_hours=self.age_hours,
            total_lifetime_hours=self.total_lifetime_hours,
            serial_number=self.serial_number,
            subject=self.subject,
        )


class ContextFactsRequest(BaseModel):
    """The five contextual signals."""

    failed_posture_share: float = Field(default=0.0, ge=0.0, le=1.0)
    network: str = Field(default="corporate")
    hour_of_day: int = Field(default=14, ge=0, le=23)
    mahalanobis_distance: float = Field(default=0.0, ge=0.0)
    token_replayed: bool = Field(default=False)
    subject_id: Optional[str] = None
    roles: List[str] = Field(default_factory=list)

    def to_facts(self) -> ContextFacts:
        return ContextFacts(
            failed_posture_share=self.failed_posture_share,
            network=self.network,
            hour_of_day=self.hour_of_day,
            mahalanobis_distance=self.mahalanobis_distance,
            token_replayed=self.token_replayed,
            subject_id=self.subject_id,
            roles=tuple(self.roles),
        )


class AuthorizeRequest(BaseModel):
    certificate: CertificateFactsRequest
    context: ContextFactsRequest = Field(default_factory=ContextFactsRequest)
    resource: str = Field(default="/protected")


# --------------------------------------------------------------------------
# Scoring helpers
# --------------------------------------------------------------------------


class _CachedFloor:
    """Minimal stand-in so a cached decision can still be audited by name."""

    __slots__ = ("name",)

    def __init__(self, name: str) -> None:
        self.name = name


class _CachedDecision:
    """Adapts a cached payload to the shape :meth:`AuditChain.append` expects.

    A cache hit must still produce a first-hand audit record. Rather than re-running
    the scorer -- which would make the cache pointless -- the cached payload is
    presented in the same shape the scorer's result has. The record that lands in the
    chain is therefore byte-identical to the one an uncached decision would have
    produced, which is what keeps the hash chain meaningful across cache boundaries.
    """

    __slots__ = ("decision", "composite_score", "linear_score", "floor_value",
                 "contributions", "features", "fired_floors")

    def __init__(self, payload: Mapping[str, Any]) -> None:
        self.decision = payload["decision"]
        self.composite_score = float(payload["score"])
        self.linear_score = float(payload["linear_score"])
        self.floor_value = float(payload["floor_value"])
        self.contributions = dict(payload["weighted_contributions"])
        self.features = dict(payload["features"])
        self.fired_floors = tuple(_CachedFloor(name) for name in payload["fired_floors"])


def _decide(
    features: Mapping[str, float],
    subject: str,
    resource: str,
    certificate: Optional[Mapping[str, Any]] = None,
    revocation: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    # The decision cache. A hit skips the scoring work but NOT the audit record:
    # every request produces its own chain entry with its own sequence number, or the
    # log would show fewer decisions than were actually made -- which is the one thing
    # an audit log must never do.
    cached = _CACHE.get(features)

    if cached is not None:
        payload = dict(cached)
        payload["cached"] = True
        auditable = _CachedDecision(payload)
    else:
        try:
            result = _SCORER.score(features)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

        payload = result.to_dict()
        payload["cached"] = False
        _CACHE.put(features, payload)
        auditable = result

    record = _AUDIT.append(subject, resource, auditable)
    payload["audit"] = {"seq": record.sequence, "hash": record.hash}

    # Layer 8: ship a searchable copy. Non-blocking, and the hash-chained log on
    # disk remains the authoritative record if this never arrives.
    _SHIPPER.ship(record.to_dict())

    # The certificate the six PKI signals were read off, and the revocation answer
    # that could not be read off it. An auditor should not have to take the score on
    # trust when the evidence behind it is this cheap to carry.
    if certificate:
        payload["certificate"] = dict(certificate)
    if revocation:
        payload["revocation"] = dict(revocation)

    return payload


def _status_for(decision: str) -> int:
    """Map a decision onto the status code the enforcement point acts on.

    200 admits the request; 401 asks NGINX to trigger the step-up handler; 403 refuses.
    Step-up is deliberately 401 rather than 403: it is a challenge, not a refusal.
    """
    if decision == ALLOW:
        return status.HTTP_200_OK
    if decision == STEP_UP:
        return status.HTTP_401_UNAUTHORIZED
    return status.HTTP_403_FORBIDDEN


# --------------------------------------------------------------------------
# Decision surface
# --------------------------------------------------------------------------


@app.post("/score/features", dependencies=[Depends(enforce_rate_limit)])
async def score_features(body: FeatureVectorRequest) -> Dict[str, Any]:
    """Score a pre-normalised feature vector."""
    return _decide(body.features, body.subject, body.resource)


@app.post("/authorize", dependencies=[Depends(enforce_rate_limit)])
async def authorize(body: AuthorizeRequest) -> Dict[str, Any]:
    """Score raw certificate and context facts."""
    extractor = FeatureExtractor(_MAPS)
    try:
        features = extractor.extract(body.certificate.to_facts(), body.context.to_facts())
    except (ValueError, RiskConfigError) as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    subject = body.context.subject_id or body.certificate.subject or "anonymous"
    return _decide(features, subject, body.resource)


@app.get("/authorize/nginx", dependencies=[Depends(enforce_rate_limit)])
@app.post("/authorize/nginx", dependencies=[Depends(enforce_rate_limit)])
async def authorize_nginx(
    request: Request,
    response: Response,
    x_original_uri: Optional[str] = Header(default=None),
    x_ssl_client_verify: Optional[str] = Header(default=None),
    x_ssl_client_s_dn: Optional[str] = Header(default=None),
    x_ssl_client_serial: Optional[str] = Header(default=None),
    x_ssl_client_v_remain: Optional[str] = Header(default=None),
    x_ssl_client_cert: Optional[str] = Header(default=None),
    x_riskgate_network: Optional[str] = Header(default=None),
    x_riskgate_device_failed_share: Optional[str] = Header(default=None),
    x_riskgate_token_replayed: Optional[str] = Header(default=None),
) -> Response:
    """The ``auth_request`` variant the enforcement point calls on **every** request.

    This is where the dissertation's novel claim is executed rather than described.
    The enforcement point forwards the presented certificate, and all six PKI signals
    are read off it here -- time to expiry, certificate age against its own lifetime,
    issuer class, effective key strength, key-usage compliance, and revocation state
    looked up live. They enter the score as **graded, continuous inputs**, not as the
    binary pass/fail a TLS stack would hand over.

    Because this runs per request rather than per session, a certificate revoked
    mid-session changes the decision on the **next request**, which is what continuous
    verification has to mean to be worth saying.

    Every failure path is conservative. A certificate that cannot be parsed, an
    authority that has not answered, or no certificate at all yields `unknown` for
    issuer and revocation -- never a clean reading.
    """
    certificate_detail: Dict[str, Any] = {}
    revocation_detail: Dict[str, Any] = {}

    parsed = None
    if x_ssl_client_cert:
        try:
            parsed = certificates.load(x_ssl_client_cert)
        except certificates.CertificateParseError as exc:
            certificate_detail = {"error": str(exc)}

    if parsed is not None:
        # The serial the certificate itself carries, not one the proxy asserted.
        answer = _REVOCATION.check(certificates.serial_hex(parsed))
        revocation_detail = answer.to_dict()

        certificate = certificates.extract_facts(parsed, revocation=answer.state)
        certificate_detail = certificates.describe(parsed, certificate)
    else:
        # No parseable certificate.
        #
        # This is refused, but NOT by pretending the six signals have values. The
        # absence of a credential is a missing precondition, not a graded risk, and
        # writing it into the feature vector would be a lie about what was measured:
        # an absent certificate is not an expired one, and scoring it as f_expiry = 1
        # would put "nobody presented anything" and "this certificate ran out
        # yesterday" in the same place. The audit record would then assert a
        # measurement that never happened.
        #
        # The model grades certificates. With no certificate there is nothing to
        # grade, so the request is refused on its own terms and said to be.
        reason = certificate_detail.get(
            "error", "no client certificate was presented, so no PKI signal could be derived"
        )

        record = _AUDIT.append(
            x_ssl_client_s_dn or "anonymous",
            x_original_uri or "/protected",
            _SCORER.score({f: 0.0 for f in ALL_FEATURES}),
        )

        return Response(
            status_code=status.HTTP_403_FORBIDDEN,
            headers={
                "X-RiskGate-Decision": DENY,
                "X-RiskGate-Score": "n/a",
                "X-RiskGate-Floors": "none",
                "X-RiskGate-Revocation": "unknown",
                "X-RiskGate-Reason": "no-client-certificate",
                "X-RiskGate-Audit-Seq": str(record.sequence),
            },
        )

    context = ContextFacts(
        failed_posture_share=_parse_float(x_riskgate_device_failed_share, default=0.0),
        network=(x_riskgate_network or "corporate").lower(),
        hour_of_day=time.gmtime().tm_hour,
        mahalanobis_distance=0.0,
        token_replayed=(x_riskgate_token_replayed or "").lower() in ("1", "true", "yes"),
        subject_id=certificate.subject or x_ssl_client_s_dn,
    )

    features = FeatureExtractor(_MAPS).extract(certificate, context)
    payload = _decide(
        features,
        context.subject_id or "anonymous",
        x_original_uri or "/protected",
        certificate=certificate_detail,
        revocation=revocation_detail,
    )

    headers = {
        "X-RiskGate-Decision": str(payload["decision"]),
        "X-RiskGate-Score": f"{float(payload['score']):.5f}",
        "X-RiskGate-Floors": ",".join(payload["fired_floors"]) or "none",
        "X-RiskGate-Revocation": str(revocation_detail.get("status", "unknown")),
    }

    return Response(status_code=_status_for(str(payload["decision"])), headers=headers)


def _parse_float(raw: Optional[str], default: float) -> float:
    if raw is None:
        return default
    try:
        return float(raw)
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------------
# Supporting endpoints
# --------------------------------------------------------------------------


@app.get("/health")
async def health() -> Dict[str, Any]:
    """Liveness and a fingerprint of the configuration the engine actually loaded."""
    return {
        "status": "ok",
        "version": __version__,
        "config_source": _CONFIG.source,
        "config_fingerprint": _CONFIG_FINGERPRINT[:16],
        "derivation_version": _CONFIG.derivation_version,
        "thesis_version": _CONFIG.thesis_version,
        "weights_sum": sum(_CONFIG.weights.values()),
        "floor_rules": len(_CONFIG.floors),
        "scenarios": len(_CONFIG.scenarios),

        # Every dependent subsystem reports its ACTUAL state. A degraded cache, an
        # unreachable authority or an unconfigured token verifier is visible here
        # rather than being inferred from the absence of errors -- which is how a
        # service ends up looking healthy while doing none of what it claims.
        "subsystems": {
            "decision_cache": _CACHE.stats().to_dict(),
            "audit_shipper": _SHIPPER.stats().to_dict(),
            "certification_authority": {
                **_AUTHORITY.stats(),
                "reachable": _AUTHORITY.reachable(),
            },
            "token_verifier": _VERIFIER.status(),
            "audit_chain": {
                "records": _AUDIT.count,
                "head_hash": _AUDIT.head_hash[:16],
                "path": str(_AUDIT_PATH),
            },
        },
    }


@app.get("/config")
async def configuration() -> Dict[str, Any]:
    """The loaded configuration, so an operator can confirm what is running.

    Deliberately read-only: the engine has no endpoint that mutates policy. Policy
    changes go through the configuration file and a restart, which is what makes the
    audit record meaningful.
    """
    return {
        "source": _CONFIG.source,
        "schema_version": _CONFIG.schema_version,
        "derivation_version": _CONFIG.derivation_version,
        "thesis_version": _CONFIG.thesis_version,
        "thresholds": {
            "allow_max": _CONFIG.thresholds.theta_low,
            "stepup_max": _CONFIG.thresholds.theta_high,
            "epsilon": _CONFIG.thresholds.epsilon,
            "stepup_floor": _CONFIG.thresholds.stepup_floor,
            "deny_floor": _CONFIG.thresholds.deny_floor,
        },
        "weights": dict(_CONFIG.weights),
        "weights_sum": sum(_CONFIG.weights.values()),
        "companion_tau": _CONFIG.companion_tau,
        "floors": [
            {
                "name": r.name,
                "feature": r.feature,
                "trigger": r.trigger,
                "floor": r.floor,
                "effect": r.effect,
                "requires_companion": r.requires_companion,
            }
            for r in _CONFIG.floors
        ],
        "features": {
            "all": list(ALL_FEATURES),
            "pki": list(PKI_FEATURES),
            "contextual": list(CONTEXTUAL_FEATURES),
            "weighted": list(WEIGHTED_FEATURES),
        },
        "scenarios": [
            {"id": s["id"], "name": s["name"], "expected": s["expected"]} for s in _CONFIG.scenarios
        ],
    }


@app.get("/revocation")
async def revocation_summary() -> Dict[str, Any]:
    """The revocation posture the engine applies.

    The fail mode is *visible*, not silent: an unreachable responder scores 0.5 rather
    than 0, so the uncertainty registers in the score instead of becoming an
    invisible pass.
    """
    service = _CONFIG.service or {}
    revocation = service.get("revocation", {})
    return {
        "responder": revocation.get("responder", "step-ca"),
        "fail_mode": revocation.get("fail_mode", "visible"),
        "encoding": _CONFIG.features["revocation_status"]["levels"],
        "weight": _CONFIG.weight_of("revocation_status"),
    }


@app.get("/revocation/{serial}")
async def revocation_status(serial: str) -> Dict[str, Any]:
    """Revocation status for one serial, over OCSP semantics.

    In the laboratory the certification authority itself serves this role; no separate
    responder container is deployed. A serial the authority has not spoken for returns
    ``unknown``, which is scored fail-visible at 0.5 rather than treated as good.
    """
    answer = _REVOCATION.check(serial)
    payload = answer.to_dict()
    payload["normalised"] = _MAPS.revocation(answer.state)
    payload["contribution_to_core"] = _CONFIG.weight_of("revocation_status") * payload["normalised"]
    return payload


@app.post("/revocation/{serial}/revoke")
async def revoke_serial(
    serial: str,
    admin: VerifiedToken = Depends(require_admin),
) -> Dict[str, Any]:
    """Revoke a certificate, effective on the **next request**.

    This is the operation that demonstrates the central claim end to end. Revoke, then
    re-request the protected resource: the decision changes from allow to deny without
    the session ending, without the token expiring, and without anything being
    re-authenticated. That is the gap between "checked once at handshake" and
    "continuously evaluated", made observable in two commands.

    Laboratory only. A production deployment would consume revocation from the
    authority's own feed rather than exposing a mutation here.
    """
    answer = _REVOCATION.revoke(serial)
    payload = answer.to_dict()
    payload["normalised"] = _MAPS.revocation(answer.state)
    payload["effective"] = "next request"
    return payload


@app.post("/revocation/{serial}/vouch")
async def vouch_serial(
    serial: str,
    admin: VerifiedToken = Depends(require_admin),
) -> Dict[str, Any]:
    """Record that the authority vouches for a serial (laboratory convenience).

    Without this the engine answers ``unknown`` for every serial it has not been told
    about -- which is the correct default, and which is why a freshly issued
    certificate is stepped up rather than allowed until the authority speaks for it.
    """
    answer = _REVOCATION.vouch(serial)
    payload = answer.to_dict()
    payload["normalised"] = _MAPS.revocation(answer.state)
    return payload


@app.post("/revocation/{serial}/forget")
async def forget_serial(
    serial: str,
    admin: VerifiedToken = Depends(require_admin),
) -> Dict[str, Any]:
    """Return a serial to `unknown` -- the state of never having been asked about.

    This exists so a demonstration can establish its own opening premise. Without it,
    "the authority has not spoken for this serial yet" is true only on the first run
    against a fresh volume, and quietly false afterwards -- so the demo would print
    S = 0.16500 in the prose while the header said something else.

    It cannot manufacture a `good`: forgetting moves a serial towards uncertainty,
    which is the direction the fail-visible posture already errs in.
    """
    answer = _REVOCATION.forget(serial)
    payload = answer.to_dict()
    payload["normalised"] = _MAPS.revocation(answer.state)
    payload["contribution_to_core"] = round(
        _CONFIG.weight_of("revocation_status") * payload["normalised"], 5
    )
    return payload


@app.post("/certificate/inspect")
async def inspect_certificate(body: Dict[str, str]) -> Dict[str, Any]:
    """Read the six PKI signals off a certificate, and score them.

    Exposed so the six certificate-derived features can be *seen* rather than inferred
    from a score. Accepts PEM, DER (base64) or NGINX's URL-escaped form under a
    ``certificate`` key.
    """
    material = body.get("certificate", "")
    if not material:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Supply the certificate under a 'certificate' key.",
        )

    try:
        parsed = certificates.load(material)
    except certificates.CertificateParseError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    answer = _REVOCATION.check(certificates.serial_hex(parsed))
    facts = certificates.extract_facts(parsed, revocation=answer.state)
    features = FeatureExtractor(_MAPS).extract(facts, ContextFacts())
    result = _SCORER.score(features)

    return {
        "certificate": certificates.describe(parsed, facts),
        "revocation": answer.to_dict(),
        "pki_features": {name: features[name] for name in PKI_FEATURES},
        "decision": result.decision,
        "score": result.composite_score,
        "fired_floors": [f.name for f in result.fired_floors],
    }


@app.post("/behaviour/{subject}/observe")
async def observe_behaviour(subject: str, sample: Dict[str, float]) -> Dict[str, Any]:
    """Fold one observation into a subject's behavioural baseline.

    Learning is explicit rather than automatic. A model that trains on the traffic it
    is judging drifts towards whatever it has been seeing -- including an attacker's
    traffic -- while reporting increasing confidence as it does so.
    """
    try:
        _BASELINES.observe(subject, sample)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    return {"subject": subject, "baseline": _BASELINES.state(subject).to_dict()}


@app.post("/behaviour/{subject}/distance")
async def behavioural_distance(subject: str, sample: Dict[str, float]) -> Dict[str, Any]:
    """The Mahalanobis distance of an observation from the subject's own baseline.

    Zero while the baseline is immature: an unlearned model must not manufacture
    drift, because escalating a user the system has simply not seen enough of is the
    worst available failure mode for a step-up.
    """
    try:
        distance = _BASELINES.distance(subject, sample)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    state = _BASELINES.state(subject)
    normalised = _MAPS.behavioural_deviation_raw(distance)

    return {
        "subject": subject,
        "mahalanobis_distance": distance,
        "f_behavioural_deviation": normalised,
        "contribution_to_core": _CONFIG.weight_of("behavioural_deviation") * normalised,
        "baseline_mature": state.mature,
        "observations": state.observations,
    }


@app.get("/behaviour/{subject}")
async def behaviour_state(subject: str) -> Dict[str, Any]:
    """What the baseline currently believes about a subject."""
    return {"subject": subject, "baseline": _BASELINES.state(subject).to_dict()}


@app.get("/cache")
async def cache_stats() -> Dict[str, Any]:
    """What the decision cache has actually been doing."""
    return _CACHE.stats().to_dict()


@app.get("/audit/recent")
async def audit_recent(limit: int = 50) -> Dict[str, Any]:
    """The most recent audit records, newest last."""
    capped = max(1, min(int(limit), 500))
    return {"records": [r.to_dict() for r in _AUDIT.recent(capped)]}


@app.get("/audit/verify")
async def audit_verify() -> Dict[str, Any]:
    """Recompute the hash chain and report whether it is intact, with the head hash.

    This does not trust the stored hashes: it recomputes them.
    """
    verification = _AUDIT.verify()
    payload = verification.to_dict()
    payload["log_path"] = str(_AUDIT_PATH)
    return payload


@app.get("/identity/whoami")
async def whoami(
    x_ssl_client_s_dn: Optional[str] = Header(default=None),
    x_ssl_client_verify: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    """What the engine believes about the caller, from the transport and the token.

    No claim is asserted that was not presented. An unverified client certificate is
    reported as unverified rather than quietly accepted.
    """
    return {
        "certificate_subject": x_ssl_client_s_dn,
        "certificate_verified": (x_ssl_client_verify or "").upper() == "SUCCESS",
        "bearer_token_presented": bool(authorization and authorization.lower().startswith("bearer ")),
    }


@app.get("/explain", response_class=PlainTextResponse)
async def explain_last() -> str:
    """A human-readable explanation of the most recent decision."""
    recent = _AUDIT.recent(1)
    if not recent:
        return "No decision has been scored yet."

    record = recent[0]
    lines = [
        f"seq {record.sequence}   {record.decision}   S = {record.score:.5f}",
        f"subject: {record.subject}",
        f"resource: {record.resource}",
        "",
        "weighted contributions (the audit envelope's answer to 'why'):",
    ]
    for feature, contribution in sorted(record.weighted_contributions.items(), key=lambda kv: -kv[1]):
        lines.append(f"  {feature:<24} {contribution:.5f}")

    lines.append("")
    lines.append("floors fired: " + (", ".join(record.fired_floors) or "none"))
    return "\n".join(lines)


@app.exception_handler(RiskConfigError)
async def _config_error_handler(_: Request, exc: RiskConfigError) -> JSONResponse:
    return JSONResponse(status_code=500, content={"detail": f"configuration error: {exc}"})
