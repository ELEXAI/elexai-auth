"""WSGI adapter, exercised through Bottle as Lexonomy would use it."""

import io
import json

import bottle
import pytest
from conftest import make_token

from elexai_auth import Rule, protect_wsgi, wsgi_user


def call(app, method: str, path: str, token: str | None = None):
    environ = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "SERVER_NAME": "test",
        "SERVER_PORT": "80",
        "wsgi.input": io.BytesIO(),
        "wsgi.url_scheme": "http",
    }
    if token is not None:
        environ["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    captured = {}

    def start_response(status, headers, exc_info=None):
        captured["status"] = int(status.split()[0])
        captured["headers"] = dict(headers)

    body = b"".join(app(environ, start_response))
    return captured["status"], captured["headers"], json.loads(body or b"null")


def make_app(validator, **options):
    app = bottle.Bottle()

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/whoami")
    def whoami():
        user = wsgi_user(bottle.request.environ)
        return {"user": user.username if user else None}

    @app.post("/dict/upload")
    def upload():
        return {"uploaded": True}

    return protect_wsgi(app, validator, public=["/health"],
                        rules=[Rule("POST", "/dict/", roles={"lexicographer"})], **options)


@pytest.fixture
def app(validator):
    return make_app(validator)


def test_public_and_authenticated(app):
    assert call(app, "GET", "/health")[0] == 200
    assert call(app, "GET", "/whoami", make_token())[2] == {"user": "lex"}


def test_missing_and_invalid_token(app):
    status, headers, body = call(app, "GET", "/whoami")
    assert (status, body["error"]) == (401, "invalid_request")
    assert headers["WWW-Authenticate"].startswith("Bearer")
    assert call(app, "GET", "/whoami", "nonsense")[0] == 401


def test_rule(app):
    assert call(app, "POST", "/dict/upload", make_token(roles=[]))[0] == 403
    assert call(app, "POST", "/dict/upload", make_token())[2] == {"uploaded": True}


def test_optional_keeps_cookie_logins_working(validator):
    app = make_app(validator, optional=True)
    assert call(app, "GET", "/whoami")[2] == {"user": None}
    assert call(app, "GET", "/whoami", make_token())[2] == {"user": "lex"}
    assert call(app, "GET", "/whoami", "nonsense")[0] == 401
