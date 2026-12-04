import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from elexai_auth import AuthSettings, TokenValidator

ISSUER = "http://auth.test/realms/elexai"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_token(key=KEY, **overrides) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": "user-1",
        "aud": ["linkingtk", "account"],
        "iat": now,
        "exp": now + 300,
        "preferred_username": "lex",
        "email": "lex@example.org",
        "name": "Lex Example",
        "realm_access": {"roles": ["user"]},
        "roles": ["lexicographer"],
        "groups": ["/JSI"],
    }
    claims.update(overrides)
    return jwt.encode(claims, key, algorithm="RS256")


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def validator() -> TokenValidator:
    settings = AuthSettings(issuer=ISSUER, audience="linkingtk")
    return TokenValidator(settings, key_resolver=lambda _token: KEY.public_key())
