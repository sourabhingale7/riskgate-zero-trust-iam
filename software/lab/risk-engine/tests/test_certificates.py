"""The six PKI signals derived from real X.509 certificates, and live revocation.

This is the novel claim under test. Certificates are generated here rather than
fixtured, so the assertions are about genuine ASN.1 structures and genuine key
material -- not about a hand-written dictionary that happens to have the right shape.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app import certificates
from app.certificates import CertificateParseError
from app.features import FeatureExtractor, FeatureMaps
from app.revocation import GOOD, REVOKED, UNKNOWN, RevocationRegistry
from app.scoring import ALLOW, DENY, STEP_UP, RiskScorer

NOW = datetime(2026, 8, 1, 12, 0, 0, tzinfo=timezone.utc)


def _issue(
    common_name="demo-client",
    issuer_cn="RiskGate Internal CA",
    key_size=2048,
    curve=None,
    not_before=None,
    not_after=None,
    key_usage=None,
    key_usage_critical=True,
    eku=(ExtendedKeyUsageOID.CLIENT_AUTH,),
    eku_critical=False,
    self_signed=False,
):
    """Issue a genuine X.509 certificate for the test to read."""
    key = ec.generate_private_key(curve) if curve else rsa.generate_private_key(65537, key_size)

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = subject if self_signed else x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]
    )

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or (NOW - timedelta(days=2)))
        .not_valid_after(not_after or (NOW + timedelta(days=28)))
    )

    if key_usage is not None:
        builder = builder.add_extension(key_usage, critical=key_usage_critical)

    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(list(eku)), critical=eku_critical)

    return builder.sign(key, hashes.SHA256())


def _pem(certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def _signing_usage(**overrides):
    defaults = dict(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )
    defaults.update(overrides)
    return x509.KeyUsage(**defaults)


# ==========================================================================
# Parsing
# ==========================================================================


def test_a_pem_certificate_is_parsed():
    certificate = _issue()
    assert certificates.load(_pem(certificate)).serial_number == certificate.serial_number


def test_a_der_certificate_is_parsed():
    certificate = _issue()
    der = certificate.public_bytes(serialization.Encoding.DER)
    assert certificates.load(der).serial_number == certificate.serial_number


def test_nginx_url_escaped_pem_is_parsed():
    """``$ssl_client_escaped_cert`` arrives percent-encoded. It must round-trip."""
    import urllib.parse

    certificate = _issue()
    escaped = urllib.parse.quote(_pem(certificate).decode("ascii"))

    assert certificates.load(escaped).serial_number == certificate.serial_number


def test_a_pem_flattened_onto_one_line_is_recovered():
    certificate = _issue()
    flattened = _pem(certificate).decode("ascii").replace("\n", "")

    assert certificates.load(flattened).serial_number == certificate.serial_number


@pytest.mark.parametrize("material", ["", "   ", b"", b"not a certificate", "%%%%"])
def test_unparseable_material_raises_rather_than_degrading(material):
    """A certificate the engine cannot read is never a certificate it can vouch for."""
    with pytest.raises(CertificateParseError):
        certificates.load(material)


# ==========================================================================
# S4.3 -- effective security bits, from real keys
# ==========================================================================


@pytest.mark.parametrize("size,expected", [(1024, 80.0), (2048, 112.0), (3072, 128.0)])
def test_rsa_key_sizes_map_to_effective_bits(size, expected):
    assert certificates.effective_security_bits(_issue(key_size=size)) == pytest.approx(expected)


def test_an_elliptic_curve_key_takes_half_its_field_size():
    assert certificates.effective_security_bits(_issue(curve=ec.SECP256R1())) == pytest.approx(128.0)
    assert certificates.effective_security_bits(_issue(curve=ec.SECP384R1())) == pytest.approx(192.0)


def test_an_rsa_size_between_table_entries_is_interpolated():
    bits = certificates.effective_security_bits(_issue(key_size=1536))
    assert 80.0 < bits < 112.0


def test_the_weak_key_feature_reads_one_for_rsa_1024():
    """f_key = (112 - 80) / 32 = 1.00, straight off a real 1024-bit key."""
    maps = FeatureMaps()
    bits = certificates.effective_security_bits(_issue(key_size=1024))
    assert maps.key_strength(bits) == pytest.approx(1.0, abs=1e-12)


def test_the_key_feature_reads_zero_for_rsa_2048():
    maps = FeatureMaps()
    bits = certificates.effective_security_bits(_issue(key_size=2048))
    assert maps.key_strength(bits) == pytest.approx(0.0, abs=1e-12)


# ==========================================================================
# S4.4 -- issuer classification
# ==========================================================================


def test_an_internal_ca_is_recognised_by_its_marker():
    assert certificates.classify_issuer(_issue(issuer_cn="RiskGate Internal CA")) == "internal"


def test_an_unrecognised_external_issuer_is_public():
    assert certificates.classify_issuer(_issue(issuer_cn="Globaltrust Commercial CA")) == "public"


def test_a_self_signed_unrecognised_certificate_is_unknown():
    """Nothing vouches for it but itself; the conservative reading is the correct one."""
    assert certificates.classify_issuer(_issue(common_name="rogue", self_signed=True)) == "unknown"


def test_an_unknown_issuer_reaches_the_conjunction_trigger():
    maps = FeatureMaps()
    assert maps.issuer_trust("unknown") >= 0.5
    assert maps.issuer_trust("public") < 0.5
    assert maps.issuer_trust("internal") < 0.5


# ==========================================================================
# S4.4 -- key-usage compliance
# ==========================================================================


def test_a_signing_certificate_with_client_auth_is_approved():
    certificate = _issue(key_usage=_signing_usage())
    assert certificates.classify_key_usage(certificate) == "approved"


def test_a_critical_key_usage_forbidding_signature_is_a_critical_violation():
    certificate = _issue(
        key_usage=_signing_usage(digital_signature=False, crl_sign=True),
        key_usage_critical=True,
    )
    assert certificates.classify_key_usage(certificate) == "critical_violation"


def test_the_same_constraint_non_critical_is_only_a_mismatch():
    """'The issuer said never' and 'the issuer said probably not' are different claims."""
    certificate = _issue(
        key_usage=_signing_usage(digital_signature=False, crl_sign=True),
        key_usage_critical=False,
    )
    assert certificates.classify_key_usage(certificate) == "mismatch"


def test_an_eku_without_client_auth_is_a_mismatch():
    certificate = _issue(eku=(ExtendedKeyUsageOID.SERVER_AUTH,), eku_critical=False)
    assert certificates.classify_key_usage(certificate) == "mismatch"


def test_a_critical_eku_without_client_auth_is_a_critical_violation():
    certificate = _issue(eku=(ExtendedKeyUsageOID.CODE_SIGNING,), eku_critical=True)
    assert certificates.classify_key_usage(certificate) == "critical_violation"


def test_a_critical_key_usage_violation_denies():
    """A definitive failure carries the Deny floor, never a mere challenge."""
    certificate = _issue(
        key_usage=_signing_usage(digital_signature=False, crl_sign=True), key_usage_critical=True
    )
    facts = certificates.extract_facts(certificate, revocation=GOOD, now=NOW)
    result = RiskScorer().score(FeatureExtractor().extract(facts, _nominal_context()))

    assert result.decision == DENY
    assert "key_usage_deny_floor" in [f.name for f in result.fired_floors]


# ==========================================================================
# S4.1 / S4.2 -- the temporal signals
# ==========================================================================


def test_hours_until_expiry_is_read_off_the_validity_window():
    certificate = _issue(not_after=NOW + timedelta(hours=6))
    facts = certificates.extract_facts(certificate, now=NOW)

    assert facts.hours_until_expiry == pytest.approx(6.0, abs=1e-6)


def test_a_near_expiry_certificate_scores_the_worked_value():
    """f_expiry = clip(1 - 6/40) = 0.85 -- the S22.2 worked value for S3."""
    certificate = _issue(not_after=NOW + timedelta(hours=6))
    facts = certificates.extract_facts(certificate, now=NOW)

    assert FeatureMaps().cert_expiry(facts.hours_until_expiry) == pytest.approx(0.85, abs=1e-9)


def test_twenty_four_hours_remaining_lands_exactly_on_the_policy_anchor():
    """The corner q_ref was solved from: f(24 h) = 0.40, the step-up trigger."""
    certificate = _issue(not_after=NOW + timedelta(hours=24))
    facts = certificates.extract_facts(certificate, now=NOW)

    assert FeatureMaps().cert_expiry(facts.hours_until_expiry) == pytest.approx(0.40, abs=1e-9)


def test_an_expired_certificate_reports_zero_hours_not_a_negative_number():
    certificate = _issue(not_before=NOW - timedelta(days=40), not_after=NOW - timedelta(days=1))
    facts = certificates.extract_facts(certificate, now=NOW)

    assert facts.hours_until_expiry == 0.0
    assert FeatureMaps().cert_expiry(facts.hours_until_expiry) == pytest.approx(1.0)


def test_certificate_age_is_the_ratio_to_its_own_lifetime():
    certificate = _issue(not_before=NOW - timedelta(days=2), not_after=NOW + timedelta(days=28))
    facts = certificates.extract_facts(certificate, now=NOW)

    assert FeatureMaps().cert_age(facts.age_hours, facts.total_lifetime_hours) == pytest.approx(
        2.0 / 30.0, abs=1e-6
    )


# ==========================================================================
# The whole extraction, and the decisions it produces
# ==========================================================================


def _nominal_context():
    from app.features import ContextFacts

    return ContextFacts()


def test_all_six_pki_signals_are_derived_from_the_certificate():
    certificate = _issue(key_usage=_signing_usage())
    facts = certificates.extract_facts(certificate, revocation=GOOD, now=NOW)

    assert facts.hours_until_expiry > 0
    assert facts.total_lifetime_hours > 0
    assert facts.age_hours >= 0
    assert facts.effective_security_bits == pytest.approx(112.0)
    assert facts.issuer == "internal"
    assert facts.key_usage == "approved"
    assert facts.revocation == GOOD
    assert facts.serial_number
    assert facts.subject


def test_revocation_defaults_to_unknown_never_good():
    """The one signal not carried on the certificate. Absence of evidence is not evidence."""
    assert certificates.extract_facts(_issue(), now=NOW).revocation == UNKNOWN


def test_a_healthy_vouched_certificate_is_allowed():
    certificate = _issue(key_usage=_signing_usage())
    facts = certificates.extract_facts(certificate, revocation=GOOD, now=NOW)
    result = RiskScorer().score(FeatureExtractor().extract(facts, _nominal_context()))

    assert result.decision == ALLOW


def test_the_same_certificate_unvouched_still_allows_but_scores_the_uncertainty():
    """S4.8 fail-visible: the uncertainty registers at 0.33 x 0.5 = 0.165 in the core.

    The composite is fractionally higher because this certificate is genuinely two
    days into a thirty-day lifetime, so cert_age contributes 0.02 x 2/30 as well.
    Both terms are asserted separately rather than folded into one round number --
    a total that happened to come out at 0.165 for the wrong reasons would be worse
    than no assertion.
    """
    certificate = _issue(key_usage=_signing_usage())
    facts = certificates.extract_facts(certificate, revocation=UNKNOWN, now=NOW)
    result = RiskScorer().score(FeatureExtractor().extract(facts, _nominal_context()))

    assert result.decision == ALLOW
    assert result.contributions["revocation_status"] == pytest.approx(0.165, abs=1e-9)
    assert result.contributions["cert_age"] == pytest.approx(0.02 * (2.0 / 30.0), abs=1e-9)
    assert result.composite_score == pytest.approx(0.165 + 0.02 * (2.0 / 30.0), abs=1e-9)

    # Visible, but not on its own an escalation: an infrastructure hiccup must not
    # challenge every honest user.
    assert result.composite_score < 0.30
    assert result.fired_floors == ()


def test_a_revoked_certificate_is_denied_however_healthy_it_otherwise_is():
    certificate = _issue(key_usage=_signing_usage())
    facts = certificates.extract_facts(certificate, revocation=REVOKED, now=NOW)
    result = RiskScorer().score(FeatureExtractor().extract(facts, _nominal_context()))

    assert result.decision == DENY
    assert "revocation_deny_floor" in [f.name for f in result.fired_floors]


def test_a_near_expiry_certificate_is_stepped_up_though_path_validation_would_admit_it():
    """The dissertation's central case, end to end from a real certificate."""
    certificate = _issue(key_usage=_signing_usage(), not_after=NOW + timedelta(hours=6))
    facts = certificates.extract_facts(certificate, revocation=GOOD, now=NOW)
    result = RiskScorer().score(FeatureExtractor().extract(facts, _nominal_context()))

    assert result.decision == STEP_UP
    assert "expiry_stepup_floor" in [f.name for f in result.fired_floors]

    # Standard path validation has nothing to say: it is inside its window,
    # correctly issued, and not revoked.
    assert facts.hours_until_expiry > 0
    assert facts.revocation == GOOD


def test_a_weak_key_certificate_is_stepped_up():
    certificate = _issue(key_size=1024, key_usage=_signing_usage())
    facts = certificates.extract_facts(certificate, revocation=GOOD, now=NOW)
    result = RiskScorer().score(FeatureExtractor().extract(facts, _nominal_context()))

    assert result.decision == STEP_UP
    assert "key_strength_stepup_floor" in [f.name for f in result.fired_floors]


def test_describe_reports_the_certificate_and_what_was_derived_from_it():
    certificate = _issue(key_usage=_signing_usage())
    facts = certificates.extract_facts(certificate, revocation=GOOD, now=NOW)
    described = certificates.describe(certificate, facts)

    assert described["serial"] == facts.serial_number
    assert "not_after" in described
    assert described["derived"]["issuer_class"] == "internal"
    assert described["derived"]["effective_security_bits"] == pytest.approx(112.0)


# ==========================================================================
# Live revocation -- continuous verification
# ==========================================================================


def test_an_unseen_serial_is_unknown_not_good():
    assert RevocationRegistry().check("ABC123").state == UNKNOWN


def test_a_vouched_serial_is_good():
    registry = RevocationRegistry()
    registry.vouch("ABC123")
    assert registry.check("ABC123").state == GOOD


def test_a_revoked_serial_is_revoked():
    registry = RevocationRegistry()
    registry.vouch("ABC123")
    registry.revoke("ABC123")
    assert registry.check("ABC123").state == REVOKED


def test_revocation_takes_effect_immediately_not_after_a_cache_expiry():
    """The whole point: revoke, and the NEXT request already sees it."""
    registry = RevocationRegistry(cache_ttl_seconds=3600)
    registry.vouch("ABC123")
    assert registry.check("ABC123").state == GOOD

    registry.revoke("ABC123")
    assert registry.check("ABC123").state == REVOKED


def test_serial_comparison_is_canonical():
    registry = RevocationRegistry()
    registry.revoke("00:ab:cd:ef")

    for form in ("ABCDEF", "abcdef", "00ABCDEF", "ab:cd:ef"):
        assert registry.check(form).state == REVOKED


@pytest.mark.parametrize("serial", [None, "", "   "])
def test_a_missing_serial_is_unknown(serial):
    answer = RevocationRegistry().check(serial)
    assert answer.state == UNKNOWN
    assert answer.responder_unreachable


def test_revocations_survive_a_restart(tmp_path):
    """A revocation forgotten on restart silently becomes an allow."""
    path = tmp_path / "revoked.txt"

    first = RevocationRegistry(path=path)
    first.revoke("DEADBEEF")

    reopened = RevocationRegistry(path=path)
    assert reopened.check("DEADBEEF").state == REVOKED


def test_the_registry_reports_the_fail_mode_as_visible():
    assert RevocationRegistry().check("ABC").to_dict()["fail_mode"] == "visible"


def test_the_full_continuous_verification_cycle():
    """Allow, revoke, deny -- with nothing but the certificate's lifecycle state changing."""
    certificate = _issue(key_usage=_signing_usage())
    serial = certificates.serial_hex(certificate)

    registry = RevocationRegistry()
    scorer = RiskScorer()
    extractor = FeatureExtractor()

    registry.vouch(serial)
    facts = certificates.extract_facts(certificate, registry.check(serial).state, now=NOW)
    assert scorer.score(extractor.extract(facts, _nominal_context())).decision == ALLOW

    registry.revoke(serial)
    facts = certificates.extract_facts(certificate, registry.check(serial).state, now=NOW)
    assert scorer.score(extractor.extract(facts, _nominal_context())).decision == DENY
