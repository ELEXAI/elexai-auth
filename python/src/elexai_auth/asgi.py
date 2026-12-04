"""Protect a Starlette or FastAPI app without changing its routes.

Needs the ``starlette`` extra (``pip install "elexai-auth[starlette]"``);
`current_user` and `require_roles` also need FastAPI.
"""

from __future__ import annotations

from collections.abc import Sequence

import anyio.to_thread
from starlette.requests import Request
from starlette.types import ASGIApp, Receive, Scope, Send

from elexai_auth.guard import AuthError, Guard, Rule
from elexai_auth.tokens import AuthSettings, TokenValidator, User


def protect(
    app: ASGIApp,
    settings: AuthSettings | TokenValidator,
    public: Sequence[str] = ("/health",),
    rules: Sequence[Rule] = (),
    optional: bool = False,
) -> None:
    """Require a valid bearer token on every request to `app`.

    Args:
        app: A FastAPI or Starlette app, before it starts serving.
        settings: Settings or a ready validator.
        public: Paths reachable without a token. An entry ending in ``/``
            is a prefix; any other entry must match exactly.
        rules: Role requirements, checked in order; every matching rule
            must be satisfied.
        optional: Let requests without an ``Authorization`` header through
            anonymously. See `Guard`.

    Unauthenticated requests get 401, requests lacking a role get 403. The
    validated `User` is available as ``request.state.user``.
    """
    guard = Guard(settings, public=public, rules=rules, optional=optional)
    app.add_middleware(AuthMiddleware, guard=guard)  # type: ignore[attr-defined]


class AuthMiddleware:
    """Raw ASGI middleware; `protect` adds it for you."""

    def __init__(self, app: ASGIApp, guard: Guard):
        self.app = app
        self.guard = guard

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or self.guard.skips(scope["method"], scope["path"]):
            await self.app(scope, receive, send)
            return
        authorization = _header(scope, b"authorization")
        try:
            # Validation may fetch signing keys over the network.
            user = await anyio.to_thread.run_sync(
                self.guard.authorize, scope["method"], scope["path"], authorization
            )
        except AuthError as exc:
            await _reject(send, exc)
            return
        if user is not None:
            scope.setdefault("state", {})["user"] = user
        await self.app(scope, receive, send)


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers", []):
        if key == name:
            return value.decode("latin-1")
    return None


async def _reject(send: Send, exc: AuthError) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": exc.status,
            "headers": [(k.lower().encode(), v.encode()) for k, v in exc.headers()],
        }
    )
    await send({"type": "http.response.body", "body": exc.body()})


def current_user(request: Request) -> User:
    """FastAPI dependency: the user set by `protect`.

    Raises:
        HTTPException: 401 if the route was reached without authentication,
            for example because it is public or the guard is optional.
    """
    user = getattr(request.state, "user", None)
    if user is None:
        from fastapi import HTTPException

        raise HTTPException(
            status_code=401,
            detail="Not authenticated",
            headers={"WWW-Authenticate": 'Bearer realm="elexai"'},
        )
    return user


def require_roles(*roles: str):
    """FastAPI dependency factory: the current user, who must hold one of `roles`."""
    from fastapi import Depends, HTTPException

    def dependency(user: User = Depends(current_user)) -> User:
        if not user.has_any_role(roles):
            raise HTTPException(status_code=403, detail=f"Requires role: {', '.join(roles)}")
        return user

    return dependency
