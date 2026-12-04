import pytest
from conftest import auth, make_token
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

from elexai_auth import Rule, User, current_user, protect, require_roles


def make_app(validator, **options) -> TestClient:
    app = FastAPI()

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/linkers")
    def linkers(user: User = Depends(current_user)):
        return {"user": user.username}

    @app.get("/public-data")
    def public_data(request: Request):
        user = getattr(request.state, "user", None)
        return {"user": user.username if user else None}

    @app.post("/link/exact")
    def link():
        return {"linked": True}

    @app.get("/admin")
    def admin(user: User = Depends(require_roles("admin"))):
        return {"ok": True}

    protect(app, validator, public=["/health"],
            rules=[Rule("POST", "/link/", roles={"lexicographer"})], **options)
    return TestClient(app)


@pytest.fixture
def client(validator) -> TestClient:
    return make_app(validator)


def test_public_path_needs_no_token(client):
    assert client.get("/health").status_code == 200


def test_missing_token_is_401_with_challenge(client):
    response = client.get("/linkers")
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer")
    assert response.json()["error"] == "invalid_request"


def test_invalid_token_is_401(client):
    response = client.get("/linkers", headers=auth(make_token(aud="portal")))
    assert response.status_code == 401
    assert response.json()["error"] == "invalid_token"


def test_valid_token_reaches_route_with_user(client):
    response = client.get("/linkers", headers=auth(make_token()))
    assert response.json() == {"user": "lex"}


def test_rule_requires_role(client):
    plain = make_token(roles=[], realm_access={"roles": ["user"]})
    assert client.post("/link/exact", headers=auth(plain)).status_code == 403
    assert client.post("/link/exact", headers=auth(make_token())).status_code == 200


def test_require_roles_dependency(client):
    assert client.get("/admin", headers=auth(make_token())).status_code == 403
    assert client.get("/admin", headers=auth(make_token(roles=["admin"]))).status_code == 200


def test_optional_mode(validator):
    client = make_app(validator, optional=True)
    assert client.get("/public-data").json() == {"user": None}
    assert client.get("/public-data", headers=auth(make_token())).json() == {"user": "lex"}
    assert client.get("/public-data", headers=auth("nonsense")).status_code == 401
    assert client.get("/linkers").status_code == 401  # current_user still requires a user
