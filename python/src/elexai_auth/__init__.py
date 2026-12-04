"""Shared single sign-on support for ELEXAI services.

Services trust access tokens issued by the ELEXAI Keycloak realm. This package
validates those tokens and turns them into a `User`.

ASGI (FastAPI, Starlette; needs the ``starlette`` extra)::

    from elexai_auth import AuthSettings, Rule, protect

    protect(
        app,
        AuthSettings.from_env(),             # ELEXAI_AUTH_ISSUER, ELEXAI_AUTH_AUDIENCE
        public=["/health", "/docs", "/openapi.json"],
        rules=[Rule("POST", "/link/", roles={"lexicographer"})],
    )

WSGI (Bottle, Flask, Django)::

    from elexai_auth import AuthSettings, protect_wsgi
    app = protect_wsgi(app, AuthSettings.from_env())

Just tokens::

    from elexai_auth import AuthSettings, TokenValidator
    user = TokenValidator(AuthSettings.from_env()).validate(token)
"""

from typing import TYPE_CHECKING, Any

from elexai_auth.guard import AuthError, Guard, Rule, bearer_token
from elexai_auth.tokens import AuthSettings, InvalidToken, TokenValidator, User
from elexai_auth.wsgi import WSGIMiddleware, protect_wsgi, wsgi_user

if TYPE_CHECKING:
    from elexai_auth.asgi import AuthMiddleware, current_user, protect, require_roles

# The ASGI helpers import Starlette, which WSGI-only services do not install.
_ASGI = {"AuthMiddleware", "current_user", "protect", "require_roles"}


def __getattr__(name: str) -> Any:
    if name in _ASGI:
        try:
            from elexai_auth import asgi
        except ImportError as exc:
            raise ImportError(
                f"elexai_auth.{name} needs Starlette: install elexai-auth[starlette]"
            ) from exc
        return getattr(asgi, name)
    raise AttributeError(f"module 'elexai_auth' has no attribute {name!r}")


__all__ = [
    "AuthError",
    "AuthMiddleware",
    "AuthSettings",
    "Guard",
    "InvalidToken",
    "Rule",
    "TokenValidator",
    "User",
    "WSGIMiddleware",
    "bearer_token",
    "current_user",
    "protect",
    "protect_wsgi",
    "require_roles",
    "wsgi_user",
]
