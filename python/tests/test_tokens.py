import time

import pytest
from conftest import ISSUER, OTHER_KEY, make_token

from elexai_auth import AuthError, AuthSettings, Guard, InvalidToken, Rule, User, bearer_token


def test_valid_token_gives_user_with_merged_roles(validator):
    user = validator.validate(make_token())
    assert user == User(sub="user-1", username="lex", email="lex@example.org", name="Lex Example",
                        roles=frozenset({"user", "lexicographer"}), groups=frozenset({"JSI"}))


@pytest.mark.parametrize(
    "token",
    [
        make_token(aud="portal"),
        make_token(iss="http://evil.test/realms/elexai"),
        make_token(exp=int(time.time()) - 3600),
        make_token(key=OTHER_KEY),
        "not-a-jwt",
    ],
    ids=["wrong-audience", "wrong-issuer", "expired", "wrong-key", "garbage"],
)
def test_invalid_tokens_are_rejected(validator, token):
    with pytest.raises(InvalidToken):
        validator.validate(token)


def test_audience_can_be_skipped_per_call(validator):
    assert validator.validate(make_token(aud="portal"), audience=None).sub == "user-1"


def test_from_env_fails_closed(monkeypatch):
    monkeypatch.delenv("ELEXAI_AUTH_ISSUER", raising=False)
    with pytest.raises(RuntimeError):
        AuthSettings.from_env()


def test_from_env_reads_settings(monkeypatch):
    monkeypatch.setenv("ELEXAI_AUTH_ISSUER", ISSUER + "/")
    monkeypatch.setenv("ELEXAI_AUTH_AUDIENCE", "lexonomy")
    monkeypatch.setenv("ELEXAI_AUTH_LEEWAY", "5")
    assert AuthSettings.from_env() == AuthSettings(issuer=ISSUER, audience="lexonomy", leeway=5)


@pytest.mark.parametrize(
    ("header", "token"),
    [("Bearer abc", "abc"), ("bearer  abc ", "abc"), ("Basic abc", None), ("Bearer ", None), (None, None)],
)
def test_bearer_token(header, token):
    assert bearer_token(header) == token


def test_guard_statuses(validator):
    guard = Guard(validator, public=["/health", "/static/"], rules=[Rule("POST", "/link/", {"admin"})])
    assert guard.authorize("GET", "/health", None) is None
    assert guard.authorize("GET", "/static/app.js", None) is None
    assert guard.authorize("OPTIONS", "/link/x", None) is None
    assert guard.authorize("GET", "/link/x", f"Bearer {make_token()}").username == "lex"
    for method, header, status in [
        ("GET", None, 401),
        ("GET", "Basic dXNlcjpwYXNz", 401),
        ("GET", f"Bearer {make_token(key=OTHER_KEY)}", 401),
        ("POST", f"Bearer {make_token()}", 403),
    ]:
        with pytest.raises(AuthError) as info:
            guard.authorize(method, "/link/x", header)
        assert info.value.status == status


def test_optional_guard_lets_anonymous_through_but_not_bad_tokens(validator):
    guard = Guard(validator, optional=True)
    assert guard.authorize("GET", "/entries", None) is None
    with pytest.raises(AuthError):
        guard.authorize("GET", "/entries", "Bearer nonsense")
    with pytest.raises(AuthError):
        guard.authorize("GET", "/entries", "Basic dXNlcjpwYXNz")
