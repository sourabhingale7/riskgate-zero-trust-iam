"""Derive the six PKI facts from a real X.509 certificate -- the novel claim, executed.

This module is where the dissertation's central argument stops being an argument and
becomes code.

In deployed systems certificate state is a **binary handshake check**: the TLS stack
says pass or fail, and the IAM policy engine never sees anything more graded than that
verdict. Everything the certificate carries beyond "valid" -- how much of its lifetime
remains, how much has elapsed, which authority issued it, how strong its key is,
whether its declared usage matches what it is being presented for, and whether it has
since been withdrawn -- is discarded at exactly the moment an authorisation decision is
about to be made.

Here, the enforcement point forwards the presented certificate and this module reads
all six of those signals off it. They become **graded, continuous inputs** to the
Policy Engine on **every request**, not a pass/fail consulted once at handshake.

That is the thing the industry does not do, and it is the reason the rest of the model
exists: without these six signals there is nothing for the PKI half of the weight
vector to weigh.
"""

from __future__ import annotations

import binascii
import re
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional, Sequence

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

from .features import CertificateFacts

#: Markers that identify an internal enterprise CA in an issuer distinguished name.
DEFAULT_INTERNAL_ISSUER_MARKERS = ("riskgate", "step-ca", "internal")

#: RSA modulus size -> effective security bits (NIST SP 800-63B-4).
_RSA_STRENGTH = ((1024, 80), (2048, 112), (3072, 128), (4096, 152), (7680, 192), (15360, 256))


class CertificateParseError(ValueError):
    """Raised when the presented certificate cannot be parsed.

    Never swallowed into a "good" verdict: a certificate the engine cannot read is a
    certificate the engine cannot vouch for.
    """


def load(material: bytes | str) -> x509.Certificate:
    """Parse a certificate from PEM, DER, or NGINX's URL-escaped PEM.

    ``$ssl_client_escaped_cert`` arrives percent-encoded with the newlines intact, so
    the escaped form is tried first and the others as fallbacks. Anything unparseable
    raises rather than degrading to a permissive default.
    """
    if isinstance(material, str):
        text = material.strip()
        if not text:
            raise CertificateParseError("No client certificate was presented.")

        if "%" in text:
            text = urllib.parse.unquote(text)

        # Some proxies flatten the PEM onto one line; restore the block structure.
        if "-----BEGIN CERTIFICATE-----" in text and "\n" not in text.strip("\n"):
            text = _restore_pem_line_breaks(text)

        material = text.encode("utf-8")

    if not material:
        raise CertificateParseError("No client certificate was presented.")

    try:
        if b"-----BEGIN CERTIFICATE-----" in material:
            return x509.load_pem_x509_certificate(material)
        return x509.load_der_x509_certificate(material)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise CertificateParseError(f"The presented certificate could not be parsed: {exc}") from exc


def _restore_pem_line_breaks(text: str) -> str:
    body = re.sub(r"-----(BEGIN|END) CERTIFICATE-----", "", text).strip()
    body = re.sub(r"\s+", "", body)
    wrapped = "\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN CERTIFICATE-----\n{wrapped}\n-----END CERTIFICATE-----\n"


# --------------------------------------------------------------------------
# S4.3 -- effective security bits
# --------------------------------------------------------------------------


def effective_security_bits(certificate: x509.Certificate, broken_level: float = 80.0) -> float:
    """Effective security bits sigma of the subject public key.

    Key length is not linear in security, so RSA and DSA moduli are mapped through the
    standard equivalence table and interpolated between entries; elliptic-curve keys
    take half their field size. An algorithm the deployment cannot assess returns the
    broken level, because an unassessable key is not thereby a safe one -- that is the
    correct failure direction on the authorisation path.
    """
    key = certificate.public_key()

    if isinstance(key, (rsa.RSAPublicKey, dsa.DSAPublicKey)):
        return _interpolate_modulus_strength(key.key_size, broken_level)

    if isinstance(key, ec.EllipticCurvePublicKey):
        # A curve over an n-bit field provides about n/2 bits of security.
        return key.curve.key_size / 2.0

    if isinstance(key, ed25519.Ed25519PublicKey):
        return 128.0

    if isinstance(key, ed448.Ed448PublicKey):
        return 224.0

    return broken_level


def _interpolate_modulus_strength(bits: int, broken_level: float) -> float:
    if bits <= _RSA_STRENGTH[0][0]:
        # Weaker than the weakest tabulated size is weaker still, not equal to it.
        return min(float(_RSA_STRENGTH[0][1]), broken_level)

    if bits >= _RSA_STRENGTH[-1][0]:
        return float(_RSA_STRENGTH[-1][1])

    for index in range(1, len(_RSA_STRENGTH)):
        high_size, high_bits = _RSA_STRENGTH[index]
        if bits > high_size:
            continue
        low_size, low_bits = _RSA_STRENGTH[index - 1]
        span = (bits - low_size) / (high_size - low_size)
        return low_bits + span * (high_bits - low_bits)

    return float(_RSA_STRENGTH[-1][1])


# --------------------------------------------------------------------------
# S4.4 -- issuer classification
# --------------------------------------------------------------------------


def classify_issuer(
    certificate: x509.Certificate,
    internal_markers: Sequence[str] = DEFAULT_INTERNAL_ISSUER_MARKERS,
) -> str:
    """internal | public | unknown.

    A self-issued certificate that is not a recognised authority is `unknown`, not
    `public`: nothing vouches for it but itself, and the conservative reading is the
    correct one when the answer feeds an access decision.
    """
    issuer = certificate.issuer.rfc4514_string()
    subject = certificate.subject.rfc4514_string()

    if not issuer:
        return "unknown"

    lowered = issuer.lower()
    if any(marker.lower() in lowered for marker in internal_markers):
        return "internal"

    if issuer == subject:
        return "unknown"

    return "public"


# --------------------------------------------------------------------------
# S4.4 -- key-usage compliance
# --------------------------------------------------------------------------


def classify_key_usage(certificate: x509.Certificate) -> str:
    """approved | mismatch | critical_violation.

    A **critical** constraint that forbids what the certificate is being used for is a
    definitive failure and carries the Deny floor. The same constraint marked
    non-critical is a graded concern and carries only weight. That distinction is the
    difference between "the issuer said never" and "the issuer said probably not", and
    the model is built to express it.
    """
    try:
        key_usage_ext = certificate.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE)
        usage = key_usage_ext.value
        permits = usage.digital_signature or usage.key_encipherment or usage.key_agreement

        if not permits:
            return "critical_violation" if key_usage_ext.critical else "mismatch"
    except x509.ExtensionNotFound:
        pass

    try:
        eku_ext = certificate.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE)
        purposes = list(eku_ext.value)

        if purposes and ExtendedKeyUsageOID.CLIENT_AUTH not in purposes:
            return "critical_violation" if eku_ext.critical else "mismatch"
    except x509.ExtensionNotFound:
        pass

    return "approved"


# --------------------------------------------------------------------------
# The six facts, together
# --------------------------------------------------------------------------


def serial_hex(certificate: x509.Certificate) -> str:
    """Uppercase hex serial, the form step-ca and OCSP responders use."""
    return format(certificate.serial_number, "X")


def extract_facts(
    certificate: x509.Certificate,
    revocation: str = "unknown",
    now: Optional[datetime] = None,
    internal_markers: Sequence[str] = DEFAULT_INTERNAL_ISSUER_MARKERS,
) -> CertificateFacts:
    """All six PKI signals of Derivation S1, read off the certificate itself.

    ``revocation`` is supplied by the caller because it is the one signal *not* carried
    on the certificate: it is the answer a responder gave, and S4.8's fail-visible
    encoding depends on distinguishing "good" from "could not tell". The default is
    therefore ``unknown``, never ``good``.
    """
    evaluated_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    not_before = _as_utc(certificate.not_valid_before_utc)
    not_after = _as_utc(certificate.not_valid_after_utc)

    hours_remaining = max(0.0, (not_after - evaluated_at).total_seconds() / 3600.0)
    total_lifetime = max(1e-9, (not_after - not_before).total_seconds() / 3600.0)
    age_hours = max(0.0, (evaluated_at - not_before).total_seconds() / 3600.0)

    return CertificateFacts(
        hours_until_expiry=hours_remaining,
        revocation=revocation,
        issuer=classify_issuer(certificate, internal_markers),
        effective_security_bits=effective_security_bits(certificate),
        key_usage=classify_key_usage(certificate),
        age_hours=age_hours,
        total_lifetime_hours=total_lifetime,
        serial_number=serial_hex(certificate),
        subject=certificate.subject.rfc4514_string(),
    )


def _as_utc(moment: datetime) -> datetime:
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)


def describe(certificate: x509.Certificate, facts: CertificateFacts) -> dict:
    """A human-readable account of what was read off the certificate.

    Returned in the decision payload so an auditor can see the six signals *and* the
    certificate they came from, rather than having to take the score on trust.
    """
    return {
        "subject": facts.subject,
        "issuer": certificate.issuer.rfc4514_string(),
        "serial": facts.serial_number,
        "not_before": _as_utc(certificate.not_valid_before_utc).isoformat(),
        "not_after": _as_utc(certificate.not_valid_after_utc).isoformat(),
        "public_key_algorithm": type(certificate.public_key()).__name__,
        "signature_algorithm": getattr(certificate.signature_hash_algorithm, "name", "unknown"),
        "derived": {
            "hours_until_expiry": facts.hours_until_expiry,
            "age_hours": facts.age_hours,
            "total_lifetime_hours": facts.total_lifetime_hours,
            "effective_security_bits": facts.effective_security_bits,
            "issuer_class": facts.issuer,
            "key_usage": facts.key_usage,
            "revocation": facts.revocation,
        },
    }
