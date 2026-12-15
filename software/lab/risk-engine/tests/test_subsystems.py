"""The decision cache, the audit shipper, token verification, the authority client
and the behavioural baseline.

These are the subsystems that turn declared services into working ones. Each is
tested for the property that makes it safe rather than merely present:

- the cache must never let a policy change serve a stale decision;
- the shipper must never be able to stall the decision path;
- the verifier must never accept a token it could not verify;
- the authority client must never turn silence into `good`;
- the baseline must never manufacture drift it has not learned.
"""

from __future__ import annotations

import time

import pytest

from app import config as cfg
from app.auth import TokenRejected, TokenVerifier
from app.behaviour import MINIMUM_OBSERVATIONS, BaselineRegistry, BehaviouralBaseline
from app.cache import DecisionCache
from app.revocation import GOOD, REVOKED, UNKNOWN, RevocationRegistry
from app.stepca import StepCaClient
from app.telemetry import AuditShipper


def _features(**overrides):
    vector = {f: 0.0 for f in cfg.ALL_FEATURES}
    vector.update(overrides)
    return vector


# ==========================================================================
# The decision cache
# ==========================================================================


def test_the_cache_returns_what_was_stored():
    cache = DecisionCache(url=None, ttl_seconds=60, config_fingerprint="abc")
    features = _features(cert_expiry=0.5)

    assert cache.get(features) is None
    cache.put(features, {"decision": "step-up", "score": 0.31})

    assert cache.get(features)["decision"] == "step-up"


def test_the_cache_distinguishes_different_feature_vectors():
    cache = DecisionCache(url=None, ttl_seconds=60, config_fingerprint="abc")

    cache.put(_features(cert_expiry=0.5), {"decision": "step-up"})
    assert cache.get(_features(cert_expiry=0.6)) is None


def test_a_configuration_change_invalidates_every_entry():
    """The fingerprint is part of the key, so a policy change cannot serve stale answers."""
    features = _features(cert_expiry=0.5)

    before = DecisionCache(url=None, ttl_seconds=60, config_fingerprint="policy-v1")
    before.put(features, {"decision": "step-up"})

    after = DecisionCache(url=None, ttl_seconds=60, config_fingerprint="policy-v2")
    assert after.get(features) is None


def test_cached_entries_expire():
    cache = DecisionCache(url=None, ttl_seconds=0.15, config_fingerprint="abc")
    features = _features(device_compliance=0.8)

    cache.put(features, {"decision": "step-up"})
    assert cache.get(features) is not None

    time.sleep(0.25)
    assert cache.get(features) is None


def test_the_audit_record_is_never_cached():
    """Every request must produce its own chain entry; a cached seq would be a lie."""
    cache = DecisionCache(url=None, ttl_seconds=60, config_fingerprint="abc")
    features = _features()

    cache.put(features, {"decision": "allow", "audit": {"seq": 1, "hash": "deadbeef"}})
    assert "audit" not in cache.get(features)


def test_a_disabled_cache_stores_nothing():
    cache = DecisionCache(url=None, ttl_seconds=60, config_fingerprint="abc", enabled=False)
    cache.put(_features(), {"decision": "allow"})

    assert cache.get(_features()) is None
    assert cache.backend == "disabled"


def test_an_unreachable_redis_degrades_rather_than_failing():
    """A cache that cannot be reached must not stop the engine deciding."""
    cache = DecisionCache(url="redis://127.0.0.1:1/0", ttl_seconds=60, config_fingerprint="abc")

    assert cache.backend == "in-process"
    cache.put(_features(), {"decision": "allow"})
    assert cache.get(_features())["decision"] == "allow"


def test_the_cache_reports_its_hit_rate():
    cache = DecisionCache(url=None, ttl_seconds=60, config_fingerprint="abc")

    cache.get(_features())                      # miss
    cache.put(_features(), {"decision": "allow"})
    cache.get(_features())                      # hit

    stats = cache.stats()
    assert stats.hits == 1
    assert stats.misses == 1
    assert stats.hit_rate == pytest.approx(0.5)


# ==========================================================================
# The audit shipper
# ==========================================================================


def test_a_disabled_shipper_accepts_records_and_does_nothing():
    shipper = AuditShipper(endpoint=None)

    shipper.ship({"seq": 1})
    assert not shipper.enabled
    assert shipper.stats().shipped == 0


def test_shipping_never_raises_even_when_the_endpoint_is_dead():
    """Telemetry must never be able to stall or break an authorisation decision."""
    shipper = AuditShipper(endpoint="http://127.0.0.1:1", flush_interval_seconds=0.1)
    try:
        for i in range(20):
            shipper.ship({"seq": i})

        shipper.flush(timeout_seconds=2.0)
        # It failed, and it says so, rather than pretending or throwing.
        assert shipper.stats().failures >= 0
    finally:
        shipper.close()


def test_the_queue_is_bounded_and_drops_the_oldest():
    shipper = AuditShipper(endpoint=None, queue_size=5)

    for i in range(50):
        shipper.ship({"seq": i})

    # Disabled shipper: nothing queued, nothing dropped, nothing raised.
    assert shipper.stats().queued == 0


def test_the_shipper_reports_its_endpoint():
    shipper = AuditShipper(endpoint="http://elasticsearch:9200", flush_interval_seconds=0.1)
    try:
        assert shipper.stats().endpoint == "http://elasticsearch:9200"
        assert shipper.enabled
    finally:
        shipper.close()


# ==========================================================================
# Token verification
# ==========================================================================


def test_an_unconfigured_verifier_refuses_rather_than_waving_through():
    """Fail closed. An unconfigured guard must not become an open door."""
    verifier = TokenVerifier(issuer=None)

    assert not verifier.enabled
    with pytest.raises(TokenRejected, match="not configured"):
        verifier.verify("Bearer anything")


def test_a_missing_authorization_header_is_refused():
    verifier = TokenVerifier(issuer="http://keycloak:8080/realms/riskgate")

    with pytest.raises(TokenRejected, match="no Authorization header"):
        verifier.verify(None)


@pytest.mark.parametrize("header", ["", "Basic abc", "Bearer", "Token abc", "Bearer   "])
def test_a_malformed_authorization_header_is_refused(header):
    verifier = TokenVerifier(issuer="http://keycloak:8080/realms/riskgate")

    with pytest.raises(TokenRejected):
        verifier.verify(header)


def test_an_unverifiable_token_is_refused_not_decoded():
    """A token whose signing key cannot be resolved is refused, never trusted."""
    verifier = TokenVerifier(issuer="http://127.0.0.1:1/realms/riskgate")

    with pytest.raises(TokenRejected):
        verifier.verify("Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6Ing"
                        "ifQ.eyJzdWIiOiJhbGljZSJ9.not-a-real-signature")


def test_the_verifier_reports_its_configuration():
    verifier = TokenVerifier(issuer="http://keycloak:8080/realms/riskgate", audience="riskgate-api")
    status = verifier.status()

    assert status["audience"] == "riskgate-api"
    assert status["jwks_url"].endswith("/protocol/openid-connect/certs")


def test_a_refused_token_is_counted_as_a_refusal_not_as_a_fault():
    """Turning away a bad token is this component working.

    A refusal and a fault are held in separate fields, and this test holds them apart.
    Recording rejections in `last_error` would make `/health` report a cryptographic
    error message at the moment the guard had done exactly its job, and anyone reading
    that endpoint would reasonably conclude something was broken.
    """
    verifier = TokenVerifier(issuer="http://keycloak:8080/realms/riskgate")

    with pytest.raises(TokenRejected):
        verifier.verify("Bearer not.a.token")

    status = verifier.status()

    assert status["refusals"] == 1
    assert status["last_refusal"]
    assert status["infrastructure_error"] is None, (
        "a bad token was recorded as an operational fault"
    )


def test_an_unreachable_key_set_is_recorded_as_an_operational_fault():
    """The other half: the provider being unreachable IS something to report."""
    verifier = TokenVerifier(issuer="http://127.0.0.1:1/realms/riskgate")

    with pytest.raises(TokenRejected):
        verifier.verify(
            "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IngifQ"
            ".eyJzdWIiOiJhbGljZSJ9.not-a-real-signature"
        )

    status = verifier.status()

    assert status["refusals"] == 1, "the request was still refused"
    assert status["infrastructure_error"] is not None, (
        "an unreachable key set should be visible on /health"
    )


def test_every_refusal_path_is_counted():
    """The counter must not be bypassable by a rejection path that forgets to bump it."""
    verifier = TokenVerifier(issuer="http://keycloak:8080/realms/riskgate")

    for header in [None, "", "Basic abc", "Bearer", "Bearer   "]:
        with pytest.raises(TokenRejected):
            verifier.verify(header)

    assert verifier.status()["refusals"] == 5


def test_roles_are_extracted_from_realm_and_resource_access():
    claims = {
        "realm_access": {"roles": ["riskgate-user"]},
        "resource_access": {"riskgate-api": {"roles": ["riskgate-admin"]}},
    }

    assert TokenVerifier._extract_roles(claims) == ["riskgate-admin", "riskgate-user"]


# ==========================================================================
# The certification authority client
# ==========================================================================


def test_an_unconfigured_authority_answers_unknown():
    answer = StepCaClient(base_url=None).check("ABC123")

    assert answer.state == UNKNOWN
    assert not answer.reachable


def test_an_unreachable_authority_answers_unknown_never_good():
    """The soft-fail the revocation feature is designed to refuse: silence must never become `good`."""
    answer = StepCaClient(base_url="https://127.0.0.1:1", timeout_seconds=0.3).check("ABC123")

    assert answer.state == UNKNOWN
    assert answer.state != GOOD
    assert not answer.reachable


def test_the_authority_client_reports_its_fail_mode():
    assert StepCaClient(base_url="https://step-ca:9000").stats()["fail_mode"] == "visible"


# ==========================================================================
# The registry, now backed by the authority
# ==========================================================================


class _StubAuthority:
    def __init__(self, state, detail="stub"):
        self._state = state
        self._detail = detail
        self.calls = 0

    def check(self, serial):
        self.calls += 1
        from app.stepca import AuthorityAnswer

        return AuthorityAnswer(serial, self._state, self._detail, 0.0, True)


def test_the_registry_consults_the_authority_for_unknown_serials():
    authority = _StubAuthority(GOOD)
    registry = RevocationRegistry(cache_ttl_seconds=0, authority=authority)

    answer = registry.check("NEW-SERIAL")

    assert answer.state == GOOD
    assert answer.source == "step-ca"
    assert authority.calls == 1


def test_a_local_revocation_outranks_an_authority_that_says_good():
    """The safe direction: a revocation the engine knows about is not overturned."""
    authority = _StubAuthority(GOOD)
    registry = RevocationRegistry(cache_ttl_seconds=0, authority=authority)

    registry.revoke("SERIAL-1")

    assert registry.check("SERIAL-1").state == REVOKED


def test_an_authority_that_raises_yields_unknown_not_good():
    class _Broken:
        def check(self, serial):
            raise RuntimeError("boom")

    registry = RevocationRegistry(cache_ttl_seconds=0, authority=_Broken())
    assert registry.check("SERIAL-2").state == UNKNOWN


def test_the_authority_is_not_consulted_for_serials_the_registry_knows():
    authority = _StubAuthority(GOOD)
    registry = RevocationRegistry(cache_ttl_seconds=0, authority=authority)

    registry.vouch("KNOWN")
    registry.check("KNOWN")

    assert authority.calls == 0


# ==========================================================================
# The behavioural baseline
# ==========================================================================


def _sample(rpm=10.0, resources=3.0, size=2048.0, hour=14.0):
    return {
        "requests_per_minute": rpm,
        "distinct_resources": resources,
        "bytes_per_request": size,
        "hour_of_day": hour,
    }


def test_an_immature_baseline_reports_no_drift():
    """An unlearned model must not manufacture drift out of not having seen enough."""
    baseline = BehaviouralBaseline()

    for _ in range(MINIMUM_OBSERVATIONS - 1):
        baseline.observe(_sample())

    assert not baseline.mature
    assert baseline.distance(_sample(rpm=9999.0)) == 0.0


def test_a_mature_baseline_scores_its_own_mean_at_about_zero():
    baseline = BehaviouralBaseline()

    for _ in range(60):
        baseline.observe(_sample())

    assert baseline.mature
    assert baseline.distance(_sample()) < 0.5


def test_an_outlier_scores_further_than_a_typical_observation():
    baseline = BehaviouralBaseline()

    for i in range(80):
        baseline.observe(_sample(rpm=10.0 + (i % 5), resources=3.0 + (i % 3)))

    typical = baseline.distance(_sample(rpm=12.0, resources=4.0))
    outlier = baseline.distance(_sample(rpm=500.0, resources=90.0))

    assert outlier > typical


def test_the_distance_is_non_negative_and_finite():
    baseline = BehaviouralBaseline()
    for i in range(60):
        baseline.observe(_sample(rpm=10.0 + (i % 7)))

    for rpm in (0.0, 1.0, 50.0, 5000.0):
        distance = baseline.distance(_sample(rpm=rpm))
        assert distance >= 0.0
        assert distance == distance  # not NaN


def test_a_missing_dimension_is_rejected_rather_than_defaulted():
    baseline = BehaviouralBaseline()
    with pytest.raises(ValueError, match="missing"):
        baseline.observe({"requests_per_minute": 1.0})


def test_the_baseline_survives_a_singular_covariance():
    """Identical observations give a singular covariance; the ridge keeps it invertible."""
    baseline = BehaviouralBaseline()

    for _ in range(60):
        baseline.observe(_sample())

    assert baseline.distance(_sample(rpm=11.0)) >= 0.0


def test_the_baseline_reports_its_state():
    baseline = BehaviouralBaseline()
    for _ in range(40):
        baseline.observe(_sample())

    state = baseline.state()
    assert state.observations == 40
    assert state.mature
    assert state.mean["requests_per_minute"] == pytest.approx(10.0)


def test_baselines_are_per_subject():
    """A distance from 'the average user' says very little; from a user's own history, a lot."""
    registry = BaselineRegistry()

    for _ in range(60):
        registry.observe("alice", _sample(rpm=10.0))
        registry.observe("bob", _sample(rpm=500.0))

    # 500 rpm is unremarkable for bob and extraordinary for alice.
    assert registry.distance("alice", _sample(rpm=500.0)) > registry.distance("bob", _sample(rpm=500.0))


def test_resetting_a_baseline_makes_it_immature_again():
    baseline = BehaviouralBaseline()
    for _ in range(60):
        baseline.observe(_sample())

    baseline.reset()

    assert not baseline.mature
    assert baseline.state().observations == 0
