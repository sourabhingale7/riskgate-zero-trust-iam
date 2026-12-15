#!/bin/sh
# =============================================================================
# Generates the enforcement point's TLS material into the shared volume.
# =============================================================================
# Runs once, before NGINX starts, and exits. Idempotent: if the material is
# already present and still valid it is left alone, so restarting the stack does
# not invalidate a client certificate issued against the previous CA.
#
# These are LABORATORY certificates. They are created and destroyed with the
# Compose stack, they protect only synthetic data, and they are not intended to
# be trusted by anything outside it (Thesis S5.11).
# =============================================================================

set -eu

CERT_DIR=/certs
DAYS=365

# The demonstration certificate is deliberately issued with only ~6 hours to run,
# which makes it the one piece of material that goes stale on a laboratory left
# running. Below this many seconds remaining it is reissued rather than served.
NEAR_EXPIRY_FLOOR=3600

# -----------------------------------------------------------------------------
# The near-expiry client certificate: RSA-2048, correctly chained, inside its
# validity window, not revoked -- and with well under 24 hours left to run.
#
# This is the purest demonstration of the dissertation's argument. No TLS stack
# anywhere objects to a certificate with six hours remaining: standard path
# validation has literally nothing to say about it. The graded model reads
# f_expiry = clip(1 - 6/40) = 0.85, the expiry step-up floor fires, and the
# request is challenged rather than waved through.
#
# It is a function because it has to be callable on its own: the rest of the
# material lasts a year, so the "already present and valid" path below would
# otherwise leave a six-hour certificate in place indefinitely, and the graded
# demonstration would degrade into a TLS handshake failure six hours after the
# stack first came up. A demo with a fuse on it is not a demo.
# -----------------------------------------------------------------------------
issue_near_expiry_certificate() {
    cat > nearexpiry.ext <<'EXT'
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
EXT

    openssl req -newkey rsa:2048 -sha256 -nodes \
        -keyout client-nearexpiry.key -out client-nearexpiry.csr \
        -subj "/C=GB/O=RiskGate Laboratory/CN=demo-client-near-expiry" \
        >/dev/null 2>&1

    # Backdated so that only ~6 hours of a 30-day lifetime remain.
    #
    # `openssl x509 -req` cannot express an explicit validity window before
    # OpenSSL 3.5 -- it offers `-days` and nothing finer, which is far too coarse
    # for a six-hour remainder. `openssl ca` has supported -startdate/-enddate for
    # much longer, so this one certificate is issued through it. It needs a
    # database and a serial file, which is the whole reason `x509 -req` is used
    # everywhere else.
    #
    # Note the absence of a `-days` fallback. If the explicit window cannot be
    # honoured this must fail rather than quietly issue a certificate of some other
    # lifetime: the demonstration quotes arithmetic for a six-hour remainder, and a
    # fallback that silently changes the measurement is worse than no fallback.
    NOW=$(date -u +%s)
    NOT_BEFORE=$(date -u -d "@$((NOW - 29 * 86400 - 18 * 3600))" +%Y%m%d%H%M%SZ)
    NOT_AFTER=$(date -u -d "@$((NOW + 6 * 3600))" +%Y%m%d%H%M%SZ)

    rm -rf ca-db
    mkdir -p ca-db/newcerts
    : > ca-db/index.txt
    echo "01" > ca-db/serial

    cat > ca-db/ca.cnf <<'CNF'
[ ca ]
default_ca = riskgate_ca

[ riskgate_ca ]
dir               = ./ca-db
database          = $dir/index.txt
serial            = $dir/serial
new_certs_dir     = $dir/newcerts
certificate       = ./ca.crt
private_key       = ./ca.key
default_md        = sha256
policy            = riskgate_policy
email_in_dn       = no
rand_serial       = no
unique_subject    = no

[ riskgate_policy ]
countryName             = optional
organizationName        = optional
commonName              = supplied
CNF

    openssl ca -batch -config ca-db/ca.cnf -notext \
        -in client-nearexpiry.csr -out client-nearexpiry.crt \
        -startdate "$NOT_BEFORE" -enddate "$NOT_AFTER" \
        -extfile nearexpiry.ext >/dev/null 2>&1

    rm -rf ca-db client-nearexpiry.csr nearexpiry.ext

    # Assert the window we actually got. `-checkend` is the same predicate the
    # engine's expiry feature derives from, so this proves the demonstration's
    # premise rather than assuming it: inside 7 hours, and not already expired.
    if ! openssl x509 -checkend 25200 -noout -in client-nearexpiry.crt >/dev/null 2>&1 \
       && openssl x509 -checkend 0 -noout -in client-nearexpiry.crt >/dev/null 2>&1; then
        chmod 644 client-nearexpiry.crt
        chmod 640 client-nearexpiry.key || true
        echo "riskgate: near-expiry certificate issued with ~6 hours remaining."
    else
        echo "riskgate: FATAL -- the near-expiry certificate does not have the window" >&2
        echo "          the demonstration describes. Refusing to ship a misleading demo." >&2
        openssl x509 -noout -dates -in client-nearexpiry.crt >&2 || true
        exit 1
    fi
}

if [ -f "$CERT_DIR/server.crt" ] && [ -f "$CERT_DIR/server.key" ] && [ -f "$CERT_DIR/ca.crt" ]; then
    # Leave existing material alone unless it is within a week of expiring, so a
    # long-lived laboratory does not silently start serving an expired certificate.
    if openssl x509 -checkend 604800 -noout -in "$CERT_DIR/server.crt" >/dev/null 2>&1; then
        echo "riskgate: TLS material already present and valid; leaving it alone."

        # ...except the demonstration certificate, which is SUPPOSED to be nearly
        # expired and therefore expires for real if the laboratory is left up.
        # Refresh just that one, so restarting the stack is always enough to make
        # the graded demonstration work.
        cd "$CERT_DIR"
        if openssl x509 -checkend "$NEAR_EXPIRY_FLOOR" -noout \
               -in client-nearexpiry.crt >/dev/null 2>&1; then
            echo "riskgate: the demonstration certificate still has a usable window."
        else
            echo "riskgate: the demonstration certificate has run down; reissuing it."
            issue_near_expiry_certificate
        fi

        exit 0
    fi
    echo "riskgate: existing TLS material expires within a week; regenerating."
fi

echo "riskgate: generating laboratory CA and enforcement-point certificate..."

mkdir -p "$CERT_DIR"
cd "$CERT_DIR"

# ---- the laboratory certification authority --------------------------------
openssl req -x509 -newkey rsa:4096 -sha256 -days "$DAYS" -nodes \
    -keyout ca.key -out ca.crt \
    -subj "/C=GB/O=RiskGate Laboratory/CN=RiskGate Internal CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    >/dev/null 2>&1

# ---- the enforcement point's server certificate -----------------------------
openssl req -newkey rsa:2048 -sha256 -nodes \
    -keyout server.key -out server.csr \
    -subj "/C=GB/O=RiskGate Laboratory/CN=riskgate.local" \
    >/dev/null 2>&1

cat > server.ext <<'EXT'
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:riskgate.local, DNS:nginx, DNS:localhost, IP:127.0.0.1
EXT

openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days "$DAYS" -sha256 -extfile server.ext \
    >/dev/null 2>&1

# ---- a demonstration client certificate ------------------------------------
# Issued with clientAuth so the graded model sees an approved key usage, and with
# RSA-2048 so the key-strength feature reads exactly 0.00 (sigma = 112 = sigma_min).
openssl req -newkey rsa:2048 -sha256 -nodes \
    -keyout client.key -out client.csr \
    -subj "/C=GB/O=RiskGate Laboratory/CN=demo-client" \
    >/dev/null 2>&1

cat > client.ext <<'EXT'
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
EXT

openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out client.crt -days "$DAYS" -sha256 -extfile client.ext \
    >/dev/null 2>&1

# A weak client certificate, so the weak_key scenario can be exercised end to end
# against a real certificate rather than a synthetic feature value. RSA-1024 gives
# sigma = 80 = sigma_fail, so f_key = 32/32 = 1.00 and the key-strength floor fires.
openssl req -newkey rsa:1024 -sha256 -nodes \
    -keyout client-weak.key -out client-weak.csr \
    -subj "/C=GB/O=RiskGate Laboratory/CN=demo-client-weak-key" \
    >/dev/null 2>&1

openssl x509 -req -in client-weak.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out client-weak.crt -days "$DAYS" -sha256 -extfile client.ext \
    >/dev/null 2>&1

issue_near_expiry_certificate

rm -f server.csr client.csr client-weak.csr server.ext client.ext

# NGINX runs unprivileged; the private keys must not be world-readable.
chmod 644 ca.crt server.crt client.crt client-weak.crt client-nearexpiry.crt
chmod 640 ca.key server.key client.key client-weak.key client-nearexpiry.key || true

echo "riskgate: TLS material written to $CERT_DIR:"
ls -1 "$CERT_DIR"
