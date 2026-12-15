STEP-CA -- THE PRIVATE CERTIFICATION AUTHORITY (LAYER 2)
========================================================

step-ca issues and revokes the X.509 certificates from which the six PKI features are
derived, and answers revocation queries. No separate OCSP responder container is deployed:
the certification authority itself serves that role in the laboratory, and the risk engine
exposes the revocation lookup over OCSP semantics at /revocation and /revocation/{serial}.

Initialisation
--------------

The container self-initialises on first start from the DOCKER_STEPCA_INIT_* environment
variables in lab/docker-compose.yml. Its state lives in the step-ca-data volume, so the
authority, its keys and every certificate it issues are created and destroyed with the
stack. That is what makes the laboratory client's trustAnyCertificate posture defensible
rather than negligent (Thesis §5.11).

Getting the root certificate
----------------------------

    docker compose -f lab/docker-compose.yml exec step-ca cat /home/step/certs/root_ca.crt

Issuing a client certificate
----------------------------

    docker compose -f lab/docker-compose.yml exec step-ca `
      step ca certificate "demo-client" /home/step/demo-client.crt /home/step/demo-client.key `
      --provisioner riskgate-provisioner --not-after 720h

The certificate lifetime matters to the model rather than merely to the operator: cert_age
is the ratio of elapsed to total lifetime, so a 24-hour workload certificate and a 30-day
user certificate are judged against their own designs (§4.2), and cert_expiry reads the
remaining hours against a 40-hour reference horizon (§4.1).

Revoking a certificate
----------------------

    docker compose -f lab/docker-compose.yml exec step-ca `
      step ca revoke --cert /home/step/demo-client.crt --key /home/step/demo-client.key

Revocation is the signal the ablation identifies as dominant: removing it costs Δ macro-F1
= 4/9, exactly three times any other feature. Revoking a certificate here and re-requesting
the protected resource is the shortest demonstration of the whole architecture -- the
decision changes on the next request, not when the session ends.

What the laboratory deliberately does not do
--------------------------------------------

The enforcement point is configured ssl_verify_client optional_no_ca: it observes and
forwards the client certificate, and the Policy Engine then decides. That is the intended
architecture -- the PEP enforces, the Policy Engine decides -- but it means the transport
does not itself require a CA-verified client certificate, and this deployment must not be
described as requiring mutual TLS at the edge. A production deployment would verify at the
edge in addition to the engine. See Thesis §5.11.

Be precise about what the engine verifies: the validity window, revocation over OCSP, key
strength, key-usage compliance and issuer class -- each graded. It does not perform X.509
chain path validation. ClassifyIssuer reads the issuer's distinguished name and never
consults a chain, so a certificate chaining to an untrusted root is classified public.
Neither layer here validates the chain; that belongs at the edge. Measured on real
certificates in docs/results/REAL-CERTIFICATES.txt.
