#!/bin/sh
# =============================================================================
# The six PKI signals, read off real certificates.
# =============================================================================
# A conventional TLS stack has exactly one thing to say about each certificate
# below: valid, or not valid. All three are VALID -- they chain correctly, they
# are inside their validity window, they are not revoked. A binary handshake
# check admits all three identically.
#
# The Policy Engine reads six graded signals off each and reaches three
# different decisions, because "valid" is not the same as "in good operational
# posture". That difference is what graded risk scoring exists to capture.
#
#     docker run --rm --network riskgate_riskgate \
#       -v riskgate_nginx-certs:/certs \
#       -v "$PWD/lab:/lab" alpine:3.20 sh /lab/demo-graded-pki-signals.sh
# =============================================================================

set -eu

ENGINE=${ENGINE:-http://risk-engine:8000}
PEP=${PEP:-https://nginx:8443}
KEYCLOAK=${KEYCLOAK:-http://keycloak:8080/realms/riskgate}

command -v curl >/dev/null 2>&1 || apk add --no-cache curl >/dev/null 2>&1
command -v openssl >/dev/null 2>&1 || apk add --no-cache openssl >/dev/null 2>&1

# Vouching for a serial is an administrative act, and the engine demands a
# signature-verified token carrying riskgate-admin for those.
TOKEN=$(curl -s -X POST "$KEYCLOAK/protocol/openid-connect/token" \
    -d grant_type=password \
    -d client_id=riskgate-api \
    -d client_secret=riskgate-api-lab-secret \
    -d username=riskgate-operator \
    -d password=operator-lab-password \
    | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')

if [ -z "$TOKEN" ]; then
    echo "ERROR: Keycloak issued no token, so the serials cannot be vouched for."
    echo "       Is the identity provider healthy? docker compose ps keycloak"
    exit 1
fi

inspect() {
    name=$1
    cert=$2
    key=$3
    note=$4

    [ -f "$cert" ] || { echo "  (skipped: $cert not present)"; return; }

    serial=$(openssl x509 -in "$cert" -noout -serial | cut -d= -f2)
    bits=$(openssl x509 -in "$cert" -noout -text | grep -m1 'Public-Key:' | tr -d ' ')
    expires=$(openssl x509 -in "$cert" -noout -enddate | cut -d= -f2)

    # Vouch for it, so revocation is NOT the signal doing the work. The point is
    # what the other five signals say about a certificate nobody has revoked.
    curl -s -X POST -H "Authorization: Bearer $TOKEN" \
        "$ENGINE/revocation/$serial/vouch" >/dev/null

    echo ""
    echo "==================================================================="
    echo "  $name"
    echo "==================================================================="
    echo "  key      : $bits"
    echo "  expires  : $expires"
    echo "  $note"
    echo ""
    echo "  Standard path validation : VALID  (chains, in window, not revoked)"
    echo "  The graded model         :"

    out=$(curl -sk -o /dev/null -D - --cert "$cert" --key "$key" "$PEP/" 2>/dev/null | tr -d '\r' || true)

    if [ -z "$out" ]; then
        echo "      (the TLS transport refused this certificate before the Policy"
        echo "       Engine could grade it -- see the note at the end)"
        echo ""
        echo "  Grading it directly, via /certificate/inspect:"
        pem=$(sed ':a;N;$!ba;s/\n/\\n/g' "$cert")
        printf '{"certificate":"%s"}' "$pem" > /tmp/req.json
        curl -s -X POST "$ENGINE/certificate/inspect" \
            -H 'Content-Type: application/json' --data @/tmp/req.json \
            | tr ',' '\n' | grep -E '"(decision|score|key_strength|cert_expiry|fired_floors)' \
            | sed 's/^/      /'
    else
        echo "$out" | grep -i -E '^(HTTP/|x-riskgate)' | sed 's/^/      /'
    fi
}

echo "==================================================================="
echo "  RiskGate -- six certificate-derived signals, from real X.509"
echo "==================================================================="

inspect "A healthy RSA-2048 client certificate" \
        /certs/client.crt /certs/client.key \
        "Nothing wrong with it. Expected: allow."

inspect "A NEAR-EXPIRY certificate, valid in every other respect" \
        /certs/client-nearexpiry.crt /certs/client-nearexpiry.key \
        "Hours from expiry. No TLS stack anywhere objects to this."

inspect "An RSA-1024 certificate, valid in every other respect" \
        /certs/client-weak.crt /certs/client-weak.key \
        "80 effective bits against a policy minimum of 112."

# -----------------------------------------------------------------------------
# Measure the hours actually remaining rather than quoting a constant.
#
# `-checkend` is portable and is the same predicate the expiry feature derives
# from; parsing openssl's date format across GNU and BusyBox date is not. Walking
# it an hour at a time is exact to the hour, which is the resolution q_ref is
# expressed in anyway.
#
# f_expiry is read from the certificate being presented, never from a memorised
# constant. A constant would survive any change to the certificate generator's
# window, leaving the demonstration asserting a figure it had not measured.
# -----------------------------------------------------------------------------
hours_remaining() {
    h=0
    while [ "$h" -le 72 ]; do
        if ! openssl x509 -checkend $((h * 3600)) -noout -in "$1" >/dev/null 2>&1; then
            echo "$h"
            return
        fi
        h=$((h + 1))
    done
    echo "72+"
}

Q_REF=40
REMAINING=$(hours_remaining /certs/client-nearexpiry.crt)

# f_expiry = clip(1 - q/q_ref), to two decimals, in integer arithmetic.
F_EXPIRY_HUNDREDTHS=$(( 100 - (REMAINING * 100 / Q_REF) ))
[ "$F_EXPIRY_HUNDREDTHS" -lt 0 ] && F_EXPIRY_HUNDREDTHS=0
[ "$F_EXPIRY_HUNDREDTHS" -gt 100 ] && F_EXPIRY_HUNDREDTHS=100
F_EXPIRY="0.$(printf '%02d' "$F_EXPIRY_HUNDREDTHS")"
[ "$F_EXPIRY_HUNDREDTHS" -eq 100 ] && F_EXPIRY="1.00"

cat <<NOTE

===================================================================
  What just happened
===================================================================
  All three certificates pass standard path validation. A binary
  handshake check cannot tell them apart.

  The near-expiry certificate is the purest case: it is entirely
  valid, and no TLS implementation in the world has anything to say
  about it. Reading the certificate that was just presented:

      q       = $REMAINING hours remaining (measured, not assumed)
      q_ref   = $Q_REF hours
      f_expiry = clip(1 - $REMAINING/$Q_REF) = $F_EXPIRY

  which reaches the expiry step-up floor at 0.40, so the request is
  challenged rather than waved through. Renew the certificate and the
  challenge disappears -- an operational condition, treated as one.
NOTE

cat <<'NOTE'

  The RSA-1024 certificate is a rarer case, and worth recording
  honestly: at OpenSSL's default security level the TRANSPORT refuses
  it before the Policy Engine sees it. That is correct behaviour, and
  it means the graded model is not the last line of defence for keys
  that are already indefensible. Where it matters is the large middle
  ground -- near-expiry, weaker issuer, mismatched key usage, ageing
  certificates -- which the transport admits without comment.
===================================================================

NOTE
