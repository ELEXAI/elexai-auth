"""Framework-neutral request checks shared by the ASGI and WSGI adapters.

The rules here are the ELEXAI auth contract (``docs/contract.md``); the PHP
package implements the same ones.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from elexai_auth.tokens import AuthSettings, InvalidToken, TokenValidator, User


@dataclass(frozen=True)
class Rule:
    """Requests matching `method` and `path_prefix` need one of `roles`.

    ``method="*"`` matches every method.
    """

    method: str
    path_prefix: str
    roles: frozenset[str] = field(default_factory=frozenset)

    def __init__(self, method: str, path_prefix: str, roles: Iterable[str]):
        object.__setattr__(self, "method", method.upper())
        object.__setattr__(self, "path_prefix", path_prefix)
        object.__setattr__(self, "roles", frozenset(roles))

    def matches(self, method: str, path: str) -> bool:
        return self.method in ("*", method.upper()) and path.startswith(self.path_prefix)


class AuthError(Exception):
    """A request that must be refused, with its HTTP status and OAuth error code."""

    def __init__(self, status: int, error: str, description: str):
        super().__init__(description)
        self.status = status
        self.error = error
        self.description = description

    def body(self) -> bytes:
        """JSON body: ``{"error": ..., "error_description": ...}``."""
        return json.dumps({"error": self.error, "error_description": self.description}).encode()

    def challenge(self) -> str:
        """Value of the ``WWW-Authenticate`` header (RFC 6750)."""
        return f'Bearer realm="elexai", error="{self.error}"'

    def headers(self) -> list[tuple[str, str]]:
        body = self.body()
        return [
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
            ("WWW-Authenticate", self.challenge()),
        ]


def bearer_token(authorization: str | None) -> str | None:
    """The token from an ``Authorization: Bearer <token>`` header value, if any."""
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


class Guard:
    """Decides whether a request may pass, and as whom.

    Args:
        settings: Settings or a ready validator.
        public: Paths reachable without a token. An entry ending in ``/`` is a
            prefix; any other entry must match exactly.
        rules: Role requirements; every matching rule must be satisfied.
        optional: When true, requests without an ``Authorization`` header pass
            through anonymously (for apps that also have their own login, such
            as Lexonomy's cookies). A token that is present must still be valid.
    """

    def __init__(
        self,
        settings: AuthSettings | TokenValidator,
        public: Sequence[str] = ("/health",),
        rules: Sequence[Rule] = (),
        optional: bool = False,
    ):
        self.validator = settings if isinstance(settings, TokenValidator) else TokenValidator(settings)
        self.public = tuple(public)
        self.rules = tuple(rules)
        self.optional = optional

    def skips(self, method: str, path: str) -> bool:
        """True for requests that are never checked: CORS preflights and public paths."""
        if method.upper() == "OPTIONS":
            return True
        return any(path == p or (p.endswith("/") and path.startswith(p)) for p in self.public)

    def authorize(self, method: str, path: str, authorization: str | None) -> User | None:
        """Check one request.

        Returns:
            The user, or ``None`` for a skipped request or, in optional mode,
            a request without credentials.

        Raises:
            AuthError: 401 for a missing or invalid token, 403 for a missing role.
        """
        if self.skips(method, path):
            return None
        token = bearer_token(authorization)
        if token is None:
            if self.optional and not authorization:
                return None
            raise AuthError(401, "invalid_request", "Bearer token required")
        try:
            user = self.validator.validate(token)
        except InvalidToken as exc:
            raise AuthError(401, "invalid_token", str(exc)) from exc
        for rule in self.rules:
            if rule.matches(method, path) and not user.has_any_role(rule.roles):
                needed = ", ".join(sorted(rule.roles))
                raise AuthError(403, "insufficient_scope", f"Requires role: {needed}")
        return user
