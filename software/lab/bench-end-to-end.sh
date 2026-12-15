#!/bin/sh
# =============================================================================
# End-to-end decision latency through the Policy Enforcement Point.
# =============================================================================
# Measures the outermost boundary thesis S6.7 reports: a client request arriving
# at NGINX, the auth_request subrequest to the Policy Engine, and the response.
#
#     docker run --rm --network riskgate_riskgate \
#       -v riskgate_nginx-certs:/certs \
#       -v "$PWD/lab:/lab" alpine:3.20 sh /lab/bench-end-to-end.sh
#
# Two figures are reported, because they answer different questions:
#
#   cold  -- a fresh TLS handshake per request. What a new session costs.
#   warm  -- requests reusing one connection. What CONTINUOUS verification costs,
#            which is the figure the dissertation's argument actually rests on:
#            the claim is that re-evaluating on every request is affordable, and
#            that claim is about requests within a session, not about handshakes.
#
# Reporting only the cold figure would overstate the cost of the contribution;
# reporting only the warm one would understate what a client pays overall.
#
# Both figures are also written to /lab/latency-e2e.csv, in the same nine-column
# schema the .NET and Python benchmarks use. /lab is the host's lab directory, so
# the file lands on the host directly and needs no copying out of the container;
# move it to docs/results alongside latency.csv and latency-python.csv. This
# benchmark previously printed its results and exported nothing, which is why the
# outermost of the six boundaries S6.7 reports had no evidence artefact behind it.
# =============================================================================

set -eu

PEP=${PEP:-https://nginx:8443}
ENGINE=${ENGINE:-http://risk-engine:8000}
KEYCLOAK=${KEYCLOAK:-http://keycloak:8080/realms/riskgate}
N=${N:-200}
CSV=${CSV:-/lab/latency-e2e.csv}

command -v curl >/dev/null 2>&1 || apk add --no-cache curl >/dev/null 2>&1
command -v openssl >/dev/null 2>&1 || apk add --no-cache openssl >/dev/null 2>&1

CERT=/certs/client.crt
KEY=/certs/client.key
SERIAL=$(openssl x509 -in "$CERT" -noout -serial | cut -d= -f2)

# Vouch for the certificate so the measurement is of the ALLOW path -- the common
# case, and the one the latency budget is set against. A denied request short-
# circuits and would flatter the figure.
TOKEN=$(curl -s -X POST "$KEYCLOAK/protocol/openid-connect/token" \
    -d grant_type=password -d client_id=riskgate-api \
    -d client_secret=riskgate-api-lab-secret \
    -d username=riskgate-operator -d password=operator-lab-password \
    | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')

if [ -n "$TOKEN" ]; then
    curl -s -X POST -H "Authorization: Bearer $TOKEN" \
        "$ENGINE/revocation/$SERIAL/vouch" >/dev/null
fi

# The host string, assembled once so both rows carry it. These timings are the
# most machine-dependent in the package -- they cross TLS, a proxy and a container
# network -- so the file records what measured them.
HOSTINFO="$(hostname), $(nproc 2>/dev/null || echo '?') logical cores, $(uname -sr)"
INTERP="$(curl --version 2>/dev/null | head -n 1 | cut -d' ' -f1-2)"

printf 'path,engine,host,interpreter,iterations,median_ms,p95_ms,mean_ms,dispersion_ratio\n' > "$CSV"

# Percentiles by nearest rank over sorted milliseconds. awk, so no dependency on
# a statistics package inside a 3 MB image. The same pass emits the console line
# and the CSV row, so the two can never disagree about what was measured.
summarise() {
    sort -n "$1" | awk -v label="$2" -v csv="$CSV" -v host="$HOSTINFO" -v interp="$INTERP" '
        { v[NR] = $1; total += $1 }
        END {
            med = (NR % 2) ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2
            p95i = int(0.95 * NR + 0.5); if (p95i < 1) p95i = 1; if (p95i > NR) p95i = NR
            p95 = v[p95i]
            mean = total / NR
            printf "  %-46s %8.2f ms %9.2f ms %8.2f\n", label, med, p95, p95 / med
            printf "\"%s\",\"NGINX + Policy Engine\",\"%s\",\"%s\",%d,%.4f,%.4f,%.4f,%.2f\n", \
                label, host, interp, NR, med, p95, mean, p95 / med >> csv
        }'
}

echo ""
echo "==================================================================="
echo "  RiskGate -- end-to-end latency through the enforcement point"
echo "==================================================================="
echo "  requests : $N per measurement"
echo "  path     : client -> NGINX (TLS, mTLS cert) -> auth_request -> engine"
echo ""
printf "  %-46s %11s %12s %8s\n" "Path measured" "Median" "p95" "p95/med"
echo "  -------------------------------------------------------------------------------"

# ---- warm: one connection, N requests -------------------------------------
#
# A curl config file rather than a long argument list. `-o /dev/null` on the
# command line applies only to the FIRST URL -- every subsequent response body
# then lands on stdout and corrupts the timing output. Pairing each `url` with
# its own `output` in a config file is the form that actually discards them all,
# and it sidesteps argument-length limits at the same time.
: > /tmp/warm.txt
: > /tmp/curlrc
i=0
while [ "$i" -lt "$N" ]; do
    printf 'url = "%s/"\noutput = "/dev/null"\n' "$PEP" >> /tmp/curlrc
    i=$((i + 1))
done

curl -sk --cert "$CERT" --key "$KEY" -K /tmp/curlrc \
    -w "%{time_total}\n" \
    | awk 'NF == 1 && $1 + 0 == $1 { printf "%.6f\n", $1 * 1000 }' > /tmp/warm.txt

if [ ! -s /tmp/warm.txt ]; then
    echo "  ERROR: no timing samples were collected; is the stack up?" >&2
    exit 1
fi

summarise /tmp/warm.txt "per request, connection reused (continuous)"

# ---- cold: a fresh handshake every time ------------------------------------
: > /tmp/cold.txt
i=0
while [ "$i" -lt "$N" ]; do
    curl -sk --cert "$CERT" --key "$KEY" -o /dev/null \
        -w "%{time_total}\n" "$PEP/" \
        | awk '{ printf "%.6f\n", $1 * 1000 }' >> /tmp/cold.txt
    i=$((i + 1))
done

summarise /tmp/cold.txt "new session, full TLS handshake"

echo "  -------------------------------------------------------------------------------"
echo ""
