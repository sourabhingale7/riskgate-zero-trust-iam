#!/bin/sh
# =============================================================================
# The demonstration the dissertation is about, in four requests.
# =============================================================================
# Certificate lifecycle state is normally consulted ONCE, at the TLS handshake,
# and reduced to pass or fail. A certificate revoked mid-session therefore keeps
# underpinning an access decision until that session ends of its own accord.
#
# Here the six PKI signals are read off the presented certificate on EVERY
# request, and revocation is looked up live. Revoke the certificate and the very
# next request is refused -- same session, same token, nothing re-authenticated.
#
# Run from the repository root:
#     docker run --rm --network riskgate_riskgate \
#       -v riskgate_nginx-certs:/certs \
#       -v "$PWD/lab:/lab" alpine:3.20 sh /lab/demo-continuous-verification.sh
# =============================================================================

set -eu

PEP=${PEP:-https://nginx:8443}
ENGINE=${ENGINE:-http://risk-engine:8000}
KEYCLOAK=${KEYCLOAK:-http://keycloak:8080/realms/riskgate}

command -v curl >/dev/null 2>&1 || apk add --no-cache curl >/dev/null 2>&1
command -v openssl >/dev/null 2>&1 || apk add --no-cache openssl >/dev/null 2>&1

# -----------------------------------------------------------------------------
# Revoking a certificate denies a subject service across the estate, so the
# mutation endpoints demand a signature-verified token carrying riskgate-admin.
# This demonstration is an administrator acting, so it authenticates like one.
# -----------------------------------------------------------------------------
TOKEN=$(curl -s -X POST "$KEYCLOAK/protocol/openid-connect/token" \
    -d grant_type=password \
    -d client_id=riskgate-api \
    -d client_secret=riskgate-api-lab-secret \
    -d username=riskgate-operator \
    -d password=operator-lab-password \
    | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')

if [ -z "$TOKEN" ]; then
    echo "ERROR: Keycloak issued no token, so the administrative steps cannot run."
    echo "       Is the identity provider healthy? docker compose ps keycloak"
    exit 1
fi

# Every administrative call goes through here, never through a bare curl.
administer() {
    curl -s -X POST -H "Authorization: Bearer $TOKEN" "$ENGINE/revocation/$1/$2"
}

CERT=/certs/client.crt
KEY=/certs/client.key

SERIAL=$(openssl x509 -in "$CERT" -noout -serial | cut -d= -f2)
SUBJECT=$(openssl x509 -in "$CERT" -noout -subject | sed 's/^subject= *//')

banner() {
    echo ""
    echo "-------------------------------------------------------------------"
    echo "  $1"
    echo "-------------------------------------------------------------------"
}

show_decision() {
    curl -sk -o /dev/null -D - --cert "$CERT" --key "$KEY" "$PEP/" \
        | tr -d '\r' \
        | grep -i -E '^(HTTP/|x-riskgate)' \
        | sed 's/^/    /'
}

echo "==================================================================="
echo "  RiskGate -- continuous verification, demonstrated"
echo "==================================================================="
echo "  subject : $SUBJECT"
echo "  serial  : $SERIAL"

# Establish the premise rather than inherit it. If an earlier demonstration has
# already vouched for this serial, step 1 would silently show an admitted request
# and the prose below would be describing something that did not happen.
administer "$SERIAL" forget >/dev/null

banner "1. The authority has not spoken for this serial yet"
echo "  Revocation is UNKNOWN, not good. The uncertainty is visible in the"
echo "  score (0.33 x 0.5 = 0.165 into the core) rather than being an"
echo "  invisible pass -- this is the fail-visible encoding of S4.8."
show_decision

banner "2. The authority vouches for the certificate"
administer "$SERIAL" vouch >/dev/null
echo "  Revocation now reads good. Everything else about the certificate is"
echo "  healthy, so the request is admitted."
show_decision

banner "3. The certificate is REVOKED"
echo "  The session stays open. The token is untouched. Nothing is"
echo "  re-authenticated. Only the certificate's lifecycle state changes."
administer "$SERIAL" revoke | sed 's/^/    /'
echo ""

banner "4. The very next request on the same session"
echo "  A conventional deployment would keep serving this session until it"
echo "  ended. Here the decision has already changed."
show_decision

banner "What the engine actually read off the certificate"
curl -s "$ENGINE/revocation/$SERIAL" | sed 's/^/    /'
echo ""

# Leave the laboratory in a usable state for the next run.
administer "$SERIAL" vouch >/dev/null
echo ""
echo "  (certificate reinstated so the demonstration can be run again)"
echo ""
