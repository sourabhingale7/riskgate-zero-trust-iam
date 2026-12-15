"""The decision surface, the audit chain and the rate limiter.

End-to-end over the FastAPI application, including the ``auth_request`` path the
enforcement point actually calls.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import config as cfg
from app.audit import (
    GENESIS_HASH,
    AuditChain,
    AuditChainConflictError,
    CaepEvent,
    verify_file,
    verify_records,
)
from app.auth import VerifiedToken
from app.main import _LIMITER, RateLimiter, app, require_admin
from app.scoring import ALLOW, DENY, STEP_UP, RiskScorer


@pytest.fixture(scope="module")
def client():
    """A client whose administrative actions are authorised.

    ``/revocation/{serial}/revoke`` and ``/vouch`` mutate policy-relevant state and
    are guarded by :func:`require_admin`. Overriding the dependency here lets the
    tests exercise the behaviour *behind* the guard; the guard itself is tested
    separately and explicitly in `test_unauthenticated_client` below, so neither is
    taken on trust.
    """
    app.dependency_overrides[require_admin] = lambda: VerifiedToken(
        subject="uat-admin",
        username="riskgate-operator",
        roles=("riskgate-admin", "riskgate-user"),
        audience=("riskgate-api",),
        issuer="test",
        expires_at=2 ** 31,
    )

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


@pytest.fixture()
def unauthenticated_client():
    """A client with no administrative authority at all.

    The override is RESTORED afterwards, not merely popped. Popping it would leave
    every subsequent `client` test running unauthenticated: their administrative POSTs
    would quietly return 401, the state they were setting up would never change, and
    they would pass anyway because they only assert on the decision that follows.
    Order-dependent fixtures do not fail loudly -- they weaken assertions silently.
    """
    previous = app.dependency_overrides.pop(require_admin, None)

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        if previous is not None:
            app.dependency_overrides[require_admin] = previous


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    """The limiter is process-wide; a noisy test must not fail an unrelated one."""
    _LIMITER.reset()
    yield
    _LIMITER.reset()


def _demo_certificate():
    """A genuine, healthy client certificate: RSA-2048, internal CA, clientAuth.

    Issued per call so tests never share revocation state through a fixed serial.
    """
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(65537, 2048)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "demo-client")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "RiskGate Internal CA")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=28))
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .sign(key, hashes.SHA256())
    )

    return certificate, certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _zero():
    return {f: 0.0 for f in cfg.ALL_FEATURES}


def _only(feature: str, value: float = 1.0):
    vector = _zero()
    vector[feature] = value
    return vector


# ==========================================================================
# /health and /config
# ==========================================================================


def test_health_reports_the_configuration_the_engine_loaded(client):
    response = client.get("/health")
    assert response.status_code == 200

    body = response.json()
    assert body["status"] == "ok"
    assert body["config_source"].endswith("risk_config.yaml")
    assert body["weights_sum"] == pytest.approx(1.0, abs=1e-12)
    assert body["floor_rules"] == 9
    assert body["scenarios"] == 7


def test_config_exposes_the_weights_thresholds_and_floors(client):
    body = client.get("/config").json()

    assert body["thresholds"]["allow_max"] == pytest.approx(0.30)
    assert body["thresholds"]["stepup_max"] == pytest.approx(0.65)
    assert body["thresholds"]["epsilon"] == pytest.approx(0.01)
    assert body["thresholds"]["stepup_floor"] == pytest.approx(0.31)
    assert body["thresholds"]["deny_floor"] == pytest.approx(0.66)
    assert body["companion_tau"] == pytest.approx(0.40)
    assert len(body["floors"]) == 9
    assert len(body["weights"]) == 10


def test_config_lists_the_feature_partition(client):
    features = client.get("/config").json()["features"]

    assert len(features["all"]) == 11
    assert len(features["pki"]) == 6
    assert len(features["contextual"]) == 5
    assert len(features["weighted"]) == 10
    assert cfg.TOKEN_REPLAY not in features["weighted"]


def test_config_is_read_only(client):
    """The engine has no endpoint that mutates policy, which is what makes the audit meaningful."""
    assert client.post("/config").status_code == 405


# ==========================================================================
# /score/features
# ==========================================================================


def test_scoring_a_clean_vector_allows(client):
    response = client.post("/score/features", json={"features": _zero()})
    assert response.status_code == 200

    body = response.json()
    assert body["decision"] == ALLOW
    assert body["score"] == pytest.approx(0.0, abs=1e-12)
    assert body["fired_floors"] == []


def test_scoring_a_revoked_vector_denies(client):
    body = client.post("/score/features", json={"features": _only(cfg.REVOCATION_STATUS, 1.0)}).json()

    assert body["decision"] == DENY
    assert body["score"] == pytest.approx(0.66, abs=1e-12)
    assert "revocation_deny_floor" in body["fired_floors"]


def test_scoring_a_replayed_token_steps_up(client):
    body = client.post("/score/features", json={"features": _only(cfg.TOKEN_REPLAY, 1.0)}).json()

    assert body["decision"] == STEP_UP
    assert "behavioural_stepup_floor" in body["fired_floors"]


def test_the_response_carries_the_contributions_that_answer_why(client):
    body = client.post("/score/features", json={"features": _only(cfg.CERT_EXPIRY, 0.85)}).json()

    assert len(body["weighted_contributions"]) == 10
    assert sum(body["weighted_contributions"].values()) == pytest.approx(body["linear_score"], abs=1e-12)


def test_the_response_reports_what_the_core_alone_would_have_said(client):
    body = client.post("/score/features", json={"features": _only(cfg.REVOCATION_STATUS, 1.0)}).json()

    assert body["core_only_decision"] == STEP_UP
    assert body["decision"] == DENY
    assert body["floor_was_decisive"] is True


def test_a_missing_feature_is_rejected(client):
    partial = _zero()
    del partial[cfg.CERT_EXPIRY]

    response = client.post("/score/features", json={"features": partial})
    assert response.status_code == 422
    assert "cert_expiry" in json.dumps(response.json())


def test_a_feature_outside_the_unit_interval_is_rejected(client):
    vector = _zero()
    vector[cfg.DEVICE_COMPLIANCE] = 1.4

    assert client.post("/score/features", json={"features": vector}).status_code == 422


def test_an_unknown_feature_is_rejected(client):
    vector = _zero()
    vector["quantum_readiness"] = 0.5

    assert client.post("/score/features", json={"features": vector}).status_code == 422


# ==========================================================================
# /authorize
# ==========================================================================


def test_authorize_scores_raw_certificate_facts(client):
    body = client.post(
        "/authorize",
        json={
            "certificate": {
                "hours_until_expiry": 672.0,
                "revocation": "good",
                "issuer": "internal",
                "effective_security_bits": 128.0,
                "key_usage": "approved",
                "age_hours": 48.0,
                "total_lifetime_hours": 720.0,
            }
        },
    ).json()

    assert body["decision"] == ALLOW
    assert body["score"] == pytest.approx(0.0013, abs=5e-5)


def test_authorize_denies_a_revoked_certificate(client):
    body = client.post(
        "/authorize",
        json={
            "certificate": {
                "hours_until_expiry": 672.0,
                "revocation": "revoked",
                "age_hours": 48.0,
                "total_lifetime_hours": 720.0,
            }
        },
    ).json()

    assert body["decision"] == DENY


def test_authorize_steps_up_a_weak_key(client):
    body = client.post(
        "/authorize",
        json={
            "certificate": {
                "hours_until_expiry": 672.0,
                "effective_security_bits": 80.0,
                "age_hours": 48.0,
                "total_lifetime_hours": 720.0,
            }
        },
    ).json()

    assert body["decision"] == STEP_UP
    assert "key_strength_stepup_floor" in body["fired_floors"]


def test_authorize_denies_an_expired_certificate(client):
    body = client.post(
        "/authorize",
        json={"certificate": {"hours_until_expiry": 0.0, "age_hours": 720.0, "total_lifetime_hours": 720.0}},
    ).json()

    assert body["decision"] == DENY
    assert "expiry_deny_floor" in body["fired_floors"]


def test_authorize_rejects_a_negative_validity_window(client):
    response = client.post("/authorize", json={"certificate": {"hours_until_expiry": -5.0}})
    assert response.status_code == 422


def test_authorize_rejects_a_zero_lifetime(client):
    response = client.post(
        "/authorize",
        json={"certificate": {"hours_until_expiry": 10.0, "total_lifetime_hours": 0.0}},
    )
    assert response.status_code == 422


def test_authorize_rejects_an_unknown_ordinal_level(client):
    response = client.post(
        "/authorize",
        json={"certificate": {"hours_until_expiry": 10.0, "issuer": "moon-base-alpha"}},
    )
    assert response.status_code == 422


# ==========================================================================
# /authorize/nginx -- the auth_request path
# ==========================================================================


def test_a_verify_header_without_a_certificate_does_not_buy_an_allow(client):
    """The proxy's word is not evidence.

    ``ssl_verify_client optional_no_ca`` means the enforcement point may report
    SUCCESS while forwarding nothing the engine can read. The engine derives the six
    PKI signals from the certificate itself or not at all: with no certificate there
    is no issuer, no key strength and no lifecycle state, so the conservative
    readings apply and the request is not admitted.
    """
    response = client.get(
        "/authorize/nginx",
        headers={
            "X-Original-URI": "/protected",
            "X-SSL-Client-Verify": "SUCCESS",
            "X-SSL-Client-S-DN": "CN=alice",
            "X-SSL-Client-V-Remain": "30",
        },
    )

    assert response.status_code in (401, 403)
    assert response.headers["X-RiskGate-Decision"] != ALLOW
    assert response.headers["X-RiskGate-Revocation"] == "unknown"


def test_a_real_certificate_is_parsed_and_allowed(client):
    """The novel path: six PKI signals read off the presented certificate."""
    certificate, pem = _demo_certificate()
    serial = format(certificate.serial_number, "X")

    client.post(f"/revocation/{serial}/vouch")

    response = client.get(
        "/authorize/nginx",
        headers={
            "X-Original-URI": "/protected",
            "X-SSL-Client-Verify": "SUCCESS",
            "X-SSL-Client-Cert": pem,
        },
    )

    assert response.status_code == 200
    assert response.headers["X-RiskGate-Decision"] == ALLOW
    assert response.headers["X-RiskGate-Floors"] == "none"
    assert response.headers["X-RiskGate-Revocation"] == "good"


def test_revoking_a_certificate_changes_the_next_request(client):
    """Continuous verification, over the wire.

    Same certificate, same session, nothing re-authenticated -- only the lifecycle
    state changes, and the decision changes with it on the very next request.
    """
    certificate, pem = _demo_certificate()
    serial = format(certificate.serial_number, "X")
    headers = {"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-Cert": pem}

    client.post(f"/revocation/{serial}/vouch")
    assert client.get("/authorize/nginx", headers=headers).status_code == 200

    client.post(f"/revocation/{serial}/revoke")

    denied = client.get("/authorize/nginx", headers=headers)
    assert denied.status_code == 403
    assert denied.headers["X-RiskGate-Decision"] == DENY
    assert denied.headers["X-RiskGate-Revocation"] == "revoked"


def test_an_unparseable_certificate_is_not_admitted(client):
    response = client.get(
        "/authorize/nginx",
        headers={"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-Cert": "-----BEGIN CERTIFICATE-----junk"},
    )

    assert response.status_code in (401, 403)
    assert response.headers["X-RiskGate-Decision"] != ALLOW


def test_certificate_inspect_reports_the_six_pki_signals(client):
    _, pem = _demo_certificate()
    body = client.post("/certificate/inspect", json={"certificate": pem}).json()

    assert set(body["pki_features"]) == set(cfg.PKI_FEATURES)
    assert body["certificate"]["derived"]["issuer_class"] in ("internal", "public", "unknown")
    assert body["decision"] in (ALLOW, STEP_UP, DENY)


def test_certificate_inspect_rejects_rubbish(client):
    assert client.post("/certificate/inspect", json={"certificate": "nope"}).status_code == 422
    assert client.post("/certificate/inspect", json={}).status_code == 422


def test_the_nginx_path_returns_401_for_a_step_up(client):
    """Step-up is 401, not 403: it is a challenge, not a refusal.

    A real certificate is presented so the escalation comes from the replayed token
    rather than from the absence of a credential -- those are different refusals and
    must not be confused for one another.
    """
    certificate, pem = _demo_certificate()
    client.post(f"/revocation/{format(certificate.serial_number, 'X')}/vouch")

    response = client.get(
        "/authorize/nginx",
        headers={
            "X-SSL-Client-Verify": "SUCCESS",
            "X-SSL-Client-Cert": pem,
            "X-RiskGate-Token-Replayed": "true",
        },
    )

    assert response.status_code == 401
    assert response.headers["X-RiskGate-Decision"] == STEP_UP
    assert "behavioural_stepup_floor" in response.headers["X-RiskGate-Floors"]


def test_the_nginx_path_returns_403_for_a_deny(client):
    response = client.get(
        "/authorize/nginx",
        headers={"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-V-Remain": "0"},
    )

    assert response.status_code == 403
    assert response.headers["X-RiskGate-Decision"] == DENY


def test_an_unverifiable_client_certificate_is_treated_conservatively(client):
    """Where the enforcement point cannot vouch for the certificate, the engine does not either."""
    response = client.get(
        "/authorize/nginx",
        headers={"X-SSL-Client-Verify": "NONE", "X-SSL-Client-V-Remain": "30"},
    )

    assert response.status_code in (401, 403)
    assert response.headers["X-RiskGate-Decision"] != ALLOW


def test_the_nginx_path_carries_the_score_in_a_header(client):
    certificate, pem = _demo_certificate()
    client.post(f"/revocation/{format(certificate.serial_number, 'X')}/vouch")

    response = client.get(
        "/authorize/nginx",
        headers={"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-Cert": pem},
    )

    assert 0.0 <= float(response.headers["X-RiskGate-Score"]) <= 1.0


def test_with_no_certificate_the_score_header_is_not_a_number(client):
    """There is no score, because nothing was scored.

    Reporting 0.0 here would be worse than reporting nothing: it would put "no
    credential was presented" in the same place as "a perfectly clean request", and
    an audit reader would have no way to tell them apart.
    """
    response = client.get("/authorize/nginx", headers={"X-SSL-Client-Verify": "SUCCESS"})

    assert response.status_code == 403
    assert response.headers["X-RiskGate-Score"] == "n/a"
    assert response.headers["X-RiskGate-Reason"] == "no-client-certificate"


def test_the_nginx_path_accepts_post_as_well_as_get(client):
    certificate, pem = _demo_certificate()
    client.post(f"/revocation/{format(certificate.serial_number, 'X')}/vouch")

    response = client.post(
        "/authorize/nginx",
        headers={"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-Cert": pem},
    )
    assert response.status_code == 200


# ==========================================================================
# Revocation
# ==========================================================================


def test_the_revocation_posture_is_fail_visible(client):
    body = client.get("/revocation").json()

    assert body["fail_mode"] == "visible"
    assert body["encoding"]["unknown"] == pytest.approx(0.5)
    assert body["weight"] == pytest.approx(0.33)


def test_revoking_without_authority_is_refused(unauthenticated_client):
    """Revoking a certificate locks a subject out of every protected resource.

    Leaving that endpoint open -- as the first cut of this engine did -- means anyone
    who can reach the Policy Engine can deny service to anyone. It must refuse.
    """
    response = unauthenticated_client.post("/revocation/ABC123/revoke")

    assert response.status_code == 401
    assert "WWW-Authenticate" in response.headers


def test_vouching_without_authority_is_refused(unauthenticated_client):
    assert unauthenticated_client.post("/revocation/ABC123/vouch").status_code == 401


def test_forgetting_without_authority_is_refused(unauthenticated_client):
    assert unauthenticated_client.post("/revocation/ABC123/forget").status_code == 401


def test_forgetting_returns_a_serial_to_unknown(client):
    """A demonstration must be able to establish its own opening premise.

    Without this the claim "the authority has not spoken for this serial" holds only
    on the first run against a fresh volume, and is quietly false on every run after
    -- which is how a demo ends up printing arithmetic for a state it is not in.
    """
    # Assert the set-up SUCCEEDED, not merely that it was attempted. A silently
    # refused POST would otherwise make the rest of this test meaningless.
    assert client.post("/revocation/DEMO-FORGET/vouch").status_code == 200
    assert client.get("/revocation/DEMO-FORGET").json()["status"] == "good"

    forgotten = client.post("/revocation/DEMO-FORGET/forget")

    assert forgotten.status_code == 200
    assert forgotten.json()["status"] == "unknown"
    assert forgotten.json()["normalised"] == pytest.approx(0.5)
    assert forgotten.json()["contribution_to_core"] == pytest.approx(0.165)


def test_forgetting_a_revoked_serial_does_not_manufacture_a_pass(client):
    """Forgetting moves towards uncertainty, never towards `good`.

    The whole fail-visible posture rests on there being no code path that turns an
    absence of evidence into evidence of absence. An endpoint that cleared a
    revocation into `good` would be exactly that path.
    """
    assert client.post("/revocation/DEMO-FORGET-2/revoke").status_code == 200
    assert client.get("/revocation/DEMO-FORGET-2").json()["status"] == "revoked"

    assert client.post("/revocation/DEMO-FORGET-2/forget").json()["status"] == "unknown"


def test_an_unconfigured_verifier_fails_closed(unauthenticated_client):
    """No issuer configured must mean 'refuse', never 'wave through'."""
    response = unauthenticated_client.post(
        "/revocation/ABC123/revoke", headers={"Authorization": "Bearer anything"}
    )

    assert response.status_code == 401
    assert "refused" in response.json()["detail"].lower()


def test_reading_revocation_state_needs_no_authority(unauthenticated_client):
    """Reading is not mutating. The guard is on the state change, not on the query."""
    assert unauthenticated_client.get("/revocation/ABC123").status_code == 200


def test_a_known_serial_resolves(client):
    body = client.get("/revocation/0A1B2C").json()

    assert body["serial"] == "0A1B2C"
    assert body["status"] in ("good", "revoked", "unknown")
    assert 0.0 <= body["normalised"] <= 1.0


# ==========================================================================
# Audit
# ==========================================================================


def test_audit_verify_reports_an_intact_chain(client):
    client.post("/score/features", json={"features": _zero()})
    body = client.get("/audit/verify").json()

    assert body["intact"] is True
    assert len(body["head_hash"]) == 64


def test_audit_recent_returns_the_latest_records(client):
    client.post("/score/features", json={"features": _only(cfg.KEY_STRENGTH, 1.0)})
    records = client.get("/audit/recent", params={"limit": 5}).json()["records"]

    assert records
    assert records[-1]["decision"] == STEP_UP
    assert "weighted_contributions" in records[-1]
    assert len(records[-1]["hash"]) == 64


def test_every_decision_is_recorded_with_its_fired_floors(client):
    client.post("/score/features", json={"features": _only(cfg.REVOCATION_STATUS, 1.0)})
    latest = client.get("/audit/recent", params={"limit": 1}).json()["records"][-1]

    assert latest["decision"] == DENY
    assert "revocation_deny_floor" in latest["fired_floors"]


def test_explain_renders_the_most_recent_decision(client):
    client.post("/score/features", json={"features": _only(cfg.NETWORK_CLASS, 0.7)})
    text = client.get("/explain").text

    assert "weighted contributions" in text
    assert "network_stepup_floor" in text


def test_a_fresh_chain_starts_at_genesis():
    chain = AuditChain(None)
    assert chain.head_hash == GENESIS_HASH
    assert chain.verify().intact


def test_each_record_links_to_its_predecessor(tmp_path):
    chain = AuditChain(tmp_path / "audit.jsonl")
    scorer = RiskScorer()

    first = chain.append("alice", "/a", scorer.score(_zero()))
    second = chain.append("bob", "/b", scorer.score(_zero()))

    assert first.previous_hash == GENESIS_HASH
    assert second.previous_hash == first.hash
    assert chain.head_hash == second.hash


def test_an_edited_record_is_detected(tmp_path):
    path = tmp_path / "audit.jsonl"
    chain = AuditChain(path)
    scorer = RiskScorer()
    for _ in range(6):
        chain.append("subject", "/r", scorer.score(_zero()))

    lines = path.read_text(encoding="utf-8").splitlines()
    tampered = CaepEvent.from_json(lines[2])
    lines[2] = json.dumps({**tampered.to_dict(), "score": 0.99}, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    verification = verify_file(path)
    assert not verification.intact
    assert verification.first_broken_sequence == 3
    assert "edited" in verification.reason.lower()


def test_a_truncation_in_the_middle_is_detected(tmp_path):
    path = tmp_path / "audit.jsonl"
    chain = AuditChain(path)
    scorer = RiskScorer()
    for _ in range(6):
        chain.append("subject", "/r", scorer.score(_zero()))

    lines = path.read_text(encoding="utf-8").splitlines()
    del lines[2]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert not verify_file(path).intact


def test_a_reordering_is_detected(tmp_path):
    path = tmp_path / "audit.jsonl"
    chain = AuditChain(path)
    scorer = RiskScorer()
    for _ in range(6):
        chain.append("subject", "/r", scorer.score(_zero()))

    lines = path.read_text(encoding="utf-8").splitlines()
    lines[1], lines[4] = lines[4], lines[1]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert not verify_file(path).intact


def test_a_chain_persists_across_reopening(tmp_path):
    path = tmp_path / "audit.jsonl"
    scorer = RiskScorer()

    first = AuditChain(path)
    for _ in range(4):
        first.append("subject", "/r", scorer.score(_zero()))
    head = first.head_hash

    reopened = AuditChain(path)
    assert reopened.head_hash == head
    assert reopened.verify().intact

    following = reopened.append("subject", "/r", scorer.score(_zero()))
    assert following.sequence == 5
    assert following.previous_hash == head
    assert reopened.verify().intact


def test_the_canonical_payload_is_stable_across_serialisation(tmp_path):
    chain = AuditChain(tmp_path / "audit.jsonl")
    record = chain.append("subject", "/r", RiskScorer().score(_zero()))

    restored = CaepEvent.from_json(record.to_json())
    assert restored.canonical_payload() == record.canonical_payload()
    assert restored.hash_is_intact()


def test_two_different_decisions_hash_differently(tmp_path):
    chain = AuditChain(tmp_path / "audit.jsonl")
    scorer = RiskScorer()

    allow = chain.append("subject", "/r", scorer.score(_zero()))
    deny = chain.append("subject", "/r", scorer.score(_only(cfg.REVOCATION_STATUS, 1.0)))

    assert allow.hash != deny.hash


def test_verifying_a_missing_file_reports_it_rather_than_raising(tmp_path):
    verification = verify_file(tmp_path / "absent.jsonl")
    assert not verification.intact
    assert "not found" in verification.reason.lower()


def test_a_second_writer_to_the_same_log_is_refused(tmp_path):
    """An audit chain has exactly one writer.

    Two processes appending to one log carry independent sequence counters, and the
    interleaved result fails verification -- correctly, but for a reason that reads
    like tampering when nothing was tampered with. The chain names the real cause
    instead of producing a confusing chain.
    """
    path = tmp_path / "audit.jsonl"
    scorer = RiskScorer()

    first = AuditChain(path)
    second = AuditChain(path)

    first.append("alice", "/a", scorer.score(_zero()))

    with pytest.raises(AuditChainConflictError, match="one writer"):
        second.append("bob", "/b", scorer.score(_zero()))


def test_a_sole_writer_is_unaffected_by_the_guard(tmp_path):
    path = tmp_path / "audit.jsonl"
    chain = AuditChain(path)
    scorer = RiskScorer()

    for _ in range(20):
        chain.append("subject", "/r", scorer.score(_zero()))

    assert chain.verify().intact
    assert chain.count == 20


# ==========================================================================
# Rate limiting
# ==========================================================================


def test_the_rate_limiter_admits_up_to_its_limit_then_refuses():
    limiter = RateLimiter(requests_per_minute=3, burst=3)

    assert limiter.allow("client", now=0.0)
    assert limiter.allow("client", now=0.1)
    assert limiter.allow("client", now=0.2)
    assert not limiter.allow("client", now=0.3)


def test_the_rate_limiter_window_slides():
    limiter = RateLimiter(requests_per_minute=2, burst=2)

    assert limiter.allow("client", now=0.0)
    assert limiter.allow("client", now=1.0)
    assert not limiter.allow("client", now=2.0)

    # Once the first event ages out of the 60-second window, room reappears.
    assert limiter.allow("client", now=61.0)


def test_the_rate_limiter_separates_clients():
    limiter = RateLimiter(requests_per_minute=1, burst=1)

    assert limiter.allow("alice", now=0.0)
    assert not limiter.allow("alice", now=0.1)
    assert limiter.allow("bob", now=0.1)


def test_a_flood_is_refused_with_429(client):
    """The engine must shed load rather than fall over."""
    limit = int(cfg.get_config().service["rate_limit"]["requests_per_minute"])
    saw_429 = False

    for _ in range(limit + 5):
        if client.post("/score/features", json={"features": _zero()}).status_code == 429:
            saw_429 = True
            break

    assert saw_429


# ==========================================================================
# Identity
# ==========================================================================


def test_whoami_reports_only_what_was_presented(client):
    body = client.get(
        "/identity/whoami",
        headers={"X-SSL-Client-S-DN": "CN=alice", "X-SSL-Client-Verify": "SUCCESS"},
    ).json()

    assert body["certificate_subject"] == "CN=alice"
    assert body["certificate_verified"] is True
    assert body["bearer_token_presented"] is False


def test_whoami_does_not_invent_a_verified_certificate(client):
    body = client.get("/identity/whoami").json()

    assert body["certificate_subject"] is None
    assert body["certificate_verified"] is False
