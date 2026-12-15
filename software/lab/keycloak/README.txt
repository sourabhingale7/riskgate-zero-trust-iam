KEYCLOAK -- THE IDENTITY LAYER (LAYER 3)
========================================

Keycloak is the OpenID Connect provider: it authenticates subjects and issues tokens for
the riskgate-api audience. Client certificate authentication binds the identity assertion
to the certificate presented at the transport layer, so the subject the IdP recognises and
the subject the certificate names are the same principal.

riskgate-realm.json is imported at start-up by --import-realm.

    Do not add comment keys to the realm file. Keycloak's importer rejects unknown
    fields outright (Unrecognized field "_comment" ... not marked as ignorable) and
    the container enters a restart loop. All commentary on the realm belongs here.

What the realm contains, and why
--------------------------------

riskgate-user

The role the static RBAC comparator checks, and the only thing it checks. Every scenario in
the corpus presents this role, which is exactly why RBAC answers allow seven times out of
seven and scores 4000/28000 = 1/7 = 14.29 %. That figure is the arithmetic ceiling of a
model that cannot see risk -- it measures insensitivity, not error.

Short token lifespans

accessTokenLifespan is 300 s. A decision that cannot be re-evaluated within the token's
lifetime defeats continuous verification, which is the whole point of the architecture:
enforcement is per-request, not per-session.

The certificate_subject attribute and mapper

Carried into the token so the identity assertion and the transport certificate can be
compared. Where they disagree, the subject the identity provider recognises is not the
subject the certificate names.

Synthetic identities only

demo-client, demo-client-weak-key and riskgate-operator are synthetic. No personal data is
processed at any stage, which is what removes this study from the scope of data-protection
obligations that would otherwise attach to it.

demo-client-weak-key matches the RSA-1024 client certificate the laboratory CA issues, so
the weak_key scenario can be exercised end to end against a real certificate rather than a
synthetic feature value.

Laboratory credentials

The passwords in this file are plaintext development credentials, declared as a deliberate
affordance of a disposable environment in Thesis §5.11. A production deployment would
source them from a secrets manager.

Administration
--------------

The admin console is published on the host port in lab/.env (RISKGATE_KEYCLOAK_PORT,
default 18080):

    http://localhost:18080/admin

Bootstrap credentials are in lab/docker-compose.yml (KC_BOOTSTRAP_ADMIN_USERNAME /
KC_BOOTSTRAP_ADMIN_PASSWORD).

Re-importing after an edit
--------------------------

The realm is imported only when it does not already exist. To pick up a change:

    docker compose -f lab/docker-compose.yml down
    docker volume rm riskgate_postgres-data
    docker compose -f lab/docker-compose.yml up -d
