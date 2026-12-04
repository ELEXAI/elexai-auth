# elexai-auth (Python)

Validates access tokens from the ELEXAI single sign-on (Keycloak) in Python
services. The rules it applies are in the [token contract](../docs/contract.md).

```bash
pip install "elexai-auth[starlette] @ git+https://github.com/elexis-eu/elexai-auth@v0.2.0#subdirectory=python"
```

| Extra | Needed for |
| --- | --- |
| *(none)* | `TokenValidator`, `Guard`, `protect_wsgi` (Bottle, Flask, Django) |
| `starlette` | `protect` for FastAPI and Starlette apps |
| `fastapi` | `current_user` and `require_roles` dependencies |

## FastAPI and Starlette

```python
from elexai_auth import AuthSettings, Rule, protect

app = create_app(...)                      # an existing app, unchanged
protect(
    app,
    AuthSettings.from_env(),               # reads ELEXAI_AUTH_* (below)
    public=["/health", "/docs", "/openapi.json"],
    rules=[Rule("POST", "/link/", roles={"linkingtk:link"})],
)
```

Inside a route, `Depends(current_user)` gives the `User`, and
`Depends(require_roles("linkingtk:link"))` checks a permission (any role name works too). The user is also in
`request.state.user`.

## Bottle, Flask, Django (WSGI)

```python
import bottle
from elexai_auth import AuthSettings, protect_wsgi, wsgi_user

app = protect_wsgi(bottle.default_app(), AuthSettings.from_env(), optional=True)

@bottle.get("/whoami")
def whoami():
    user = wsgi_user(bottle.request.environ)   # None for anonymous requests
    ...
```

Serve the returned `app`, not the original. Paths are matched against
`PATH_INFO`.

## Behaviour

- A request without a valid bearer token gets **401**. A request that fails a
  rule gets **403**. Both have a JSON body and a `WWW-Authenticate: Bearer`
  header.
- `public` paths and `OPTIONS` requests skip the check. A `public` entry that
  ends in `/` is a prefix; any other entry must match exactly.
- `optional=True` lets requests *without* an `Authorization` header through
  anonymously. Use it for apps that keep their own login as well, such as
  Lexonomy's cookies. A token that is present must still be valid.
- Roles come from Keycloak's `realm_access.roles` and the flat `roles` claim.

## Just the token

```python
from elexai_auth import AuthSettings, TokenValidator

validator = TokenValidator(AuthSettings.from_env())
user = validator.validate(token)          # raises InvalidToken
claims = validator.decode(id_token, audience="portal")
```

## Settings

| Variable | Meaning |
| --- | --- |
| `ELEXAI_AUTH_ISSUER` | Realm URL as it appears in tokens, for example `https://auth.elex.is/realms/elexai`. **Required**: without it `from_env()` raises, so the service refuses to start. |
| `ELEXAI_AUTH_AUDIENCE` | This service's client ID, which must be in `aud` (for example `linkingtk`) |
| `ELEXAI_AUTH_JWKS_URL` | Optional; discovered from the issuer by default |
| `ELEXAI_AUTH_LEEWAY` | Allowed clock skew in seconds (default 30) |

## Development

```bash
uv run pytest
```
