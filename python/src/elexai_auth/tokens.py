"""Token validation against the ELEXAI identity provider (Keycloak, OIDC)."""

from __future__ import annotations

import json
import os
import threading
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import jwt

#: Resolves the verification key for a raw JWT. Injected in tests.
KeyResolver = Callable[[str], Any]


class InvalidToken(Exception):
    """The token is missing, malformed, expired or not meant for this service."""


@dataclass(frozen=True)
class AuthSettings:
    """Where tokens come from and who they must be addressed to.

    Attributes:
        issuer: The realm URL, exactly as it appears in the tokens' `iss` claim,
            for example ``https://auth.elex.is/realms/elexai``.
        audience: This service's client ID, which must appear in `aud`.
            ``None`` skips the audience check; only do that for ID tokens
            validated elsewhere or in tests.
        jwks_url: Where to fetch signing keys. Discovered from the issuer's
            ``.well-known/openid-configuration`` when not given.
        leeway: Allowed clock skew in seconds.
    """

    issuer: str
    audience: str | None = None
    jwks_url: str | None = None
    leeway: int = 30
    algorithms: tuple[str, ...] = ("RS256",)

    @classmethod
    def from_env(cls, prefix: str = "ELEXAI_AUTH_") -> AuthSettings:
        """Read ``<prefix>ISSUER``, ``AUDIENCE``, ``JWKS_URL`` and ``LEEWAY``.

        Raises:
            RuntimeError: If the issuer is not set. Services fail closed
                rather than run without authentication.
        """
        issuer = os.environ.get(f"{prefix}ISSUER")
        if not issuer:
            raise RuntimeError(
                f"{prefix}ISSUER is not set; refusing to start without authentication"
            )
        return cls(
            issuer=issuer.rstrip("/"),
            audience=os.environ.get(f"{prefix}AUDIENCE") or None,
            jwks_url=os.environ.get(f"{prefix}JWKS_URL") or None,
            leeway=int(os.environ.get(f"{prefix}LEEWAY", "30")),
        )


@dataclass(frozen=True)
class User:
    """The signed-in user, as stated by a validated token."""

    sub: str
    username: str | None = None
    email: str | None = None
    name: str | None = None
    roles: frozenset[str] = frozenset()
    groups: frozenset[str] = frozenset()
    claims: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def has_role(self, role: str) -> bool:
        return role in self.roles

    def has_any_role(self, roles: Iterable[str]) -> bool:
        return not self.roles.isdisjoint(roles)

    @classmethod
    def from_claims(cls, claims: Mapping[str, Any]) -> User:
        # Keycloak puts realm roles under realm_access.roles by default; the
        # ELEXAI realm also maps them to a flat `roles` claim. Accept both.
        roles = set(claims.get("roles") or [])
        roles.update((claims.get("realm_access") or {}).get("roles") or [])
        return cls(
            sub=claims["sub"],
            username=claims.get("preferred_username"),
            email=claims.get("email"),
            name=claims.get("name"),
            roles=frozenset(roles),
            groups=frozenset(g.lstrip("/") for g in claims.get("groups") or []),
            claims=dict(claims),
        )


class TokenValidator:
    """Validates JWTs signed by the realm, fetching and caching its keys."""

    def __init__(self, settings: AuthSettings, key_resolver: KeyResolver | None = None):
        self.settings = settings
        self._key_resolver = key_resolver
        self._jwk_client: jwt.PyJWKClient | None = None
        self._lock = threading.Lock()

    def _resolve_key(self, token: str) -> Any:
        if self._key_resolver is not None:
            return self._key_resolver(token)
        with self._lock:
            if self._jwk_client is None:
                url = self.settings.jwks_url or _discover_jwks_url(self.settings.issuer)
                self._jwk_client = jwt.PyJWKClient(url, cache_keys=True, lifespan=300)
        return self._jwk_client.get_signing_key_from_jwt(token).key

    def decode(
        self,
        token: str,
        audience: str | None | type[...] = ...,
        require: Iterable[str] = ("exp", "iat", "iss", "sub"),
    ) -> dict[str, Any]:
        """Verify signature, expiry, issuer and audience; return the claims.

        Args:
            token: The raw JWT.
            audience: Overrides the configured audience for this call.
            require: Claims that must be present.

        Raises:
            InvalidToken: For any validation failure.
        """
        aud = self.settings.audience if audience is ... else audience
        try:
            key = self._resolve_key(token)
            return jwt.decode(
                token,
                key,
                algorithms=list(self.settings.algorithms),
                audience=aud,
                issuer=self.settings.issuer,
                leeway=self.settings.leeway,
                options={
                    "require": list(require),
                    "verify_aud": aud is not None,
                },
            )
        except (jwt.PyJWTError, KeyError, ValueError, OSError) as exc:
            raise InvalidToken(str(exc)) from exc

    def validate(self, token: str, audience: str | None | type[...] = ...) -> User:
        """Like `decode`, but return the `User` the token describes."""
        return User.from_claims(self.decode(token, audience))


def _discover_jwks_url(issuer: str) -> str:
    url = f"{issuer.rstrip('/')}/.well-known/openid-configuration"
    with urllib.request.urlopen(url, timeout=10) as response:  # noqa: S310 - configured URL
        return json.load(response)["jwks_uri"]
