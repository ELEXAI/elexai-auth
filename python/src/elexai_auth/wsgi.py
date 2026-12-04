"""Protect a WSGI app (Bottle, Flask, Django) without changing its routes.

Needs no extra dependencies::

    import bottle
    from elexai_auth import AuthSettings, protect_wsgi, wsgi_user

    app = protect_wsgi(bottle.default_app(), AuthSettings.from_env(), optional=True)

    @bottle.get("/whoami")
    def whoami():
        user = wsgi_user(bottle.request.environ)
        ...

Paths are matched against ``PATH_INFO``, so for an app mounted under a prefix
they are relative to that prefix.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from http import HTTPStatus
from typing import Any

from elexai_auth.guard import AuthError, Guard, Rule
from elexai_auth.tokens import AuthSettings, TokenValidator, User

#: The ``environ`` key holding the validated `User`.
ENVIRON_KEY = "elexai_auth.user"

WSGIApp = Callable[[dict[str, Any], Callable[..., Any]], Iterable[bytes]]


class WSGIMiddleware:
    """Checks each request with a `Guard` before passing it to `app`."""

    def __init__(self, app: WSGIApp, guard: Guard):
        self.app = app
        self.guard = guard

    def __call__(self, environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        try:
            user = self.guard.authorize(
                environ.get("REQUEST_METHOD", "GET"),
                environ.get("PATH_INFO") or "/",
                environ.get("HTTP_AUTHORIZATION"),
            )
        except AuthError as exc:
            start_response(f"{exc.status} {HTTPStatus(exc.status).phrase}", exc.headers())
            return [exc.body()]
        if user is not None:
            environ[ENVIRON_KEY] = user
        return self.app(environ, start_response)


def protect_wsgi(
    app: WSGIApp,
    settings: AuthSettings | TokenValidator,
    public: Sequence[str] = ("/health",),
    rules: Sequence[Rule] = (),
    optional: bool = False,
) -> WSGIMiddleware:
    """Wrap `app` so that requests need a valid bearer token.

    Same arguments and responses as `elexai_auth.protect`. Returns the wrapped
    app, which you serve instead of the original.
    """
    return WSGIMiddleware(app, Guard(settings, public=public, rules=rules, optional=optional))


def wsgi_user(environ: dict[str, Any]) -> User | None:
    """The user the middleware validated for this request, or ``None``."""
    return environ.get(ENVIRON_KEY)
