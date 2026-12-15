"""Bearer-token validation against Keycloak -- signature, issuer, audience, expiry.

Layer 3 of the architecture, enforced rather than assumed.

An identity provider that issues tokens nobody verifies provides no security at all:
it provides the *appearance* of federated identity while accepting anything shaped like
a JWT. This module does the work that makes the Keycloak service more than decorative.

What is actually checked, in order:

1. the token is a well-formed JWS;
2. its ``kid`` matches a key published at the realm's JWKS endpoint;
3. the **signature verifies** against that key;
4. ``iss`` matches the configured realm issuer exactly;
5. ``aud`` contains the expected audience;
6. ``exp`` and ``nbf`` are satisfied, with a small clock-skew allowance.

Every failure is a refusal with a reason. There is no path through this module that
accepts a token it could not verify, and no configuration that turns verification off
while leaving the endpoint looking protected -- if authentication is disabled, the
endpoints that depend on it say so on ``/health``.

The JWKS is cached, because fetching it per request would put the identity provider on
the critical path of every authorisation decision. It is refetched when an unknown
``kid`` appears, which is what makes key rotation work without a restart.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

import httpx

try:  # pragma: no cover - import guard
    import jwt
    from jwt import PyJWKClient
except ImportError:  # pragma: no cover
    jwt = None  # type: ignore[assignment]
    PyJWKClient = None  # type: ignore[assignment]


class TokenRejected(Exception):
    """Raised when a bearer token cannot be accepted, with the reason why."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class VerifiedToken:
    """A token that passed every check."""

    subject: str
    username: Optional[str]
    roles: Sequence[str]
    audience: Sequence[str]
    issuer: str
    expires_at: int
    certificate_subject: Optional[str] = None
    claims: Dict[str, Any] = field(default_factory=dict)

    def has_role(self, role: str) -> bool:
        return role in self.roles

    def to_dict(self) -> Dict[str, Any]:
        return {
            "subject": self.subject,
            "username": self.username,
            "roles": list(self.roles),
            "audience": list(self.audience),
            "issuer": self.issuer,
            "expires_at": self.expires_at,
            "certificate_subject": self.certificate_subject,
        }


class TokenVerifier:
    """Verifies Keycloak-issued JWTs against the realm's published keys."""

    def __init__(
        self,
        issuer: Optional[str] = None,
        audience: str = "riskgate-api",
        jwks_url: Optional[str] = None,
        leeway_seconds: int = 30,
        required_role: Optional[str] = None,
        http_timeout: float = 3.0,
    ) -> None:
        self._issuer = issuer.rstrip("/") if issuer else None
        self._audience = audience
        self._jwks_url = jwks_url or (f"{self._issuer}/protocol/openid-connect/certs" if self._issuer else None)
        self._leeway = leeway_seconds
        self._required_role = required_role
        self._timeout = http_timeout

        self._lock = threading.Lock()
        self._client: Optional[Any] = None

        # Refusing a bad token is this component WORKING, not failing, so the two are
        # counted separately. Reporting "Invalid crypto padding" as `last_error` on
        # /health after a forged token was correctly rejected invites exactly the wrong
        # conclusion from whoever reads the health endpoint next.
        self._refusals = 0
        self._last_refusal: Optional[str] = None
        self._infrastructure_error: Optional[str] = None

    @property
    def enabled(self) -> bool:
        """Whether token verification can actually be performed."""
        return bool(self._issuer and self._jwks_url and jwt is not None and PyJWKClient is not None)

    @property
    def issuer(self) -> Optional[str]:
        return self._issuer

    @property
    def audience(self) -> str:
        return self._audience

    def status(self) -> Dict[str, Any]:
        """Reported on /health, so a disabled verifier is never mistaken for a passing one."""
        return {
            "enabled": self.enabled,
            "issuer": self._issuer,
            "audience": self._audience,
            "jwks_url": self._jwks_url,
            "required_role": self._required_role,
            "reachable": self._probe(),

            # Tokens this verifier turned away. A non-zero count is evidence the guard
            # is live; it is not a fault.
            "refusals": self._refusals,
            "last_refusal": self._last_refusal,

            # Reserved for the verifier itself being unable to do its job -- an
            # unreachable or unusable key set. This is the field that means trouble.
            "infrastructure_error": self._infrastructure_error,
        }

    def _probe(self) -> bool:
        if not self._jwks_url:
            return False
        try:
            response = httpx.get(self._jwks_url, timeout=self._timeout)
            return response.status_code == 200
        except Exception:
            return False

    @staticmethod
    def _is_infrastructure_failure(exc: Exception) -> bool:
        """Whether a key-resolution failure was the provider's fault rather than the token's.

        PyJWT distinguishes these by exception type, but the type names have moved
        between releases, so this matches on the name rather than importing symbols
        that may not exist. A malformed or unsigned token produces a decode error and
        is a refusal; an unreachable key set produces a connection error and is a
        genuine operational fault worth surfacing on /health.
        """
        name = type(exc).__name__
        return "Connection" in name or "Timeout" in name or isinstance(exc, OSError)

    # -- verification --------------------------------------------------------

    def _jwk_client(self):
        with self._lock:
            if self._client is None:
                # `lifespan` caches the key set; an unknown kid forces a refetch,
                # which is what lets key rotation work without a restart.
                self._client = PyJWKClient(self._jwks_url, cache_keys=True, lifespan=300)
            return self._client

    def _refuse(self, reason: str) -> TokenRejected:
        """Record and build a refusal.

        Returned rather than raised so every call site reads ``raise self._refuse(...)``
        and the counter cannot be bypassed by adding a new rejection path that forgets
        to bump it.
        """
        self._refusals += 1
        self._last_refusal = reason[:300]
        return TokenRejected(reason)

    def verify(self, authorization_header: Optional[str]) -> VerifiedToken:
        """Verify a bearer token, or raise :class:`TokenRejected` saying why."""
        if not self.enabled:
            raise self._refuse(
                "token verification is not configured; set RISKGATE_KEYCLOAK_ISSUER "
                "to the realm issuer URL"
            )

        if not authorization_header:
            raise self._refuse("no Authorization header was presented")

        parts = authorization_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise self._refuse("the Authorization header is not a Bearer token")

        token = parts[1].strip()
        if not token:
            raise self._refuse("the Bearer token is empty")

        try:
            signing_key = self._jwk_client().get_signing_key_from_jwt(token)
        except Exception as exc:
            # Two very different situations arrive here: a token whose key cannot be
            # resolved because the TOKEN is bad, and a key set that cannot be fetched
            # because the IDENTITY PROVIDER is unreachable. Only the second is an
            # operational fault, and only the second is recorded as one.
            if self._is_infrastructure_failure(exc):
                self._infrastructure_error = f"{type(exc).__name__}: {str(exc)[:250]}"
            raise self._refuse(
                f"the token's signing key could not be resolved: {exc}"
            ) from exc

        try:
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256", "RS384", "RS512", "ES256", "ES384"],
                audience=self._audience,
                issuer=self._issuer,
                leeway=self._leeway,
                options={
                    "require": ["exp", "iat", "iss", "aud"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                    "verify_aud": True,
                    "verify_iss": True,
                },
            )
        except jwt.ExpiredSignatureError as exc:
            raise self._refuse("the token has expired") from exc
        except jwt.InvalidAudienceError as exc:
            raise self._refuse(f"the token is not for audience {self._audience!r}") from exc
        except jwt.InvalidIssuerError as exc:
            raise self._refuse("the token was issued by a different issuer") from exc
        except jwt.InvalidSignatureError as exc:
            raise self._refuse("the token's signature does not verify") from exc
        except jwt.InvalidTokenError as exc:
            raise self._refuse(f"the token is invalid: {exc}") from exc

        roles = self._extract_roles(claims)

        if self._required_role and self._required_role not in roles:
            raise self._refuse(
                f"the token does not carry the required role {self._required_role!r}"
            )

        return VerifiedToken(
            subject=str(claims.get("sub", "")),
            username=claims.get("preferred_username"),
            roles=roles,
            audience=_as_list(claims.get("aud")),
            issuer=str(claims.get("iss", "")),
            expires_at=int(claims.get("exp", 0)),
            certificate_subject=claims.get("certificate_subject"),
            claims=claims,
        )

    @staticmethod
    def _extract_roles(claims: Dict[str, Any]) -> List[str]:
        """Keycloak puts realm roles under realm_access.roles."""
        realm_access = claims.get("realm_access") or {}
        roles = list(realm_access.get("roles") or [])

        resource_access = claims.get("resource_access") or {}
        for client in resource_access.values():
            roles.extend((client or {}).get("roles") or [])

        return sorted(set(roles))


def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]
