# Integrating a component

How each ELEXAI component signs users in through the ELEXAI realm. The overall
design, including when to use the oauth2-proxy gateway instead, is in
[section 4.5 of the portal README](https://github.com/elexis-eu/elexai-portal#45-integrating-the-components).

- [Keycloak: register the service](#keycloak-register-the-service)
- [LinkingTK](#linkingtk)
- [Elexifier](#elexifier)
- [Lexonomy](#lexonomy)
- [Wikibase (MediaWiki)](#wikibase-mediawiki)
- [A new Python service](#a-new-python-service)

## Keycloak: register the service

Each component gets its own client in the `elexai` realm, and its client ID is
the audience its tokens must carry.

1. **Create the client** (Keycloak admin console → Clients → Create):
   - An API that only accepts tokens: client authentication on, no flows
     enabled. Its client ID is the audience, for example `elexifier`.
   - A server-rendered app that also signs users in (Lexonomy, MediaWiki):
     client authentication on, standard flow on, and its redirect URI.
   - A single-page front end: public client, standard flow with PKCE.
2. **Put the service in the token's audience.** A token carries the audience
   of the client that *asked* for it. Every client that calls the service
   (the portal, the service's own front end, another service) needs an
   *Audience* mapper with *Included Client Audience* set to the service. The
   portal already has one for `linkingtk` in
   [realm-elexai.json](https://github.com/elexis-eu/elexai-portal/blob/main/keycloak/realm-elexai.json).
3. **Roles**: the realm's role mappers already add `roles` and
   `realm_access.roles`. Nothing to do per client.
4. Set `ELEXAI_AUTH_ISSUER` and `ELEXAI_AUTH_AUDIENCE` (the client ID) on the
   service.

## LinkingTK

Already integrated, without changes to the LinkingTK repository. The
[integration repository](https://github.com/elexis-eu/elexai-integration/blob/main/services/linkingtk/elexai_app.py)
wraps the unchanged app:

```python
from elexai_auth import AuthSettings, Rule, protect

protect(
    app,
    AuthSettings.from_env(),
    public=["/health", "/docs", "/docs/oauth2-redirect", "/openapi.json"],
    rules=[
        Rule("*", "/", roles={"linkingtk:use"}),
        Rule("POST", "/link/", roles={"linkingtk:link"}),
    ],
)
```

## Elexifier

Phase 1 puts Elexifier behind oauth2-proxy (forward auth), so its code does not
change. Phase 2 moves the API to native token checks:

- **FastAPI or Starlette:** `protect(app, AuthSettings.from_env(), ...)` as for
  LinkingTK. Use `Depends(current_user)` where a route needs to know who is
  calling, for example to store conversions per `user.sub`.
- **Flask or Django:** `app.wsgi_app = protect_wsgi(app.wsgi_app, ...)` (Flask),
  or wrap the WSGI `application` in `wsgi.py` (Django). Read the user with
  `wsgi_user(request.environ)`.

Suggested rules: everything needs `user`; uploads and conversions need
`lexicographer`; the paid LLM models need `llm-premium`.

The UI then signs in as a public OIDC client with PKCE and sends the access
token with each API call.

## Lexonomy

Lexonomy is a Python Bottle app with its own accounts. Sessions are the `email`
and `sessionkey` cookies, and API calls use an email and API key. ELEXAI login
should be added *next to* those so existing users and scripts keep working.

**API calls with ELEXAI tokens.** Wrap the Bottle app in optional mode.
Requests without a token reach Lexonomy unchanged. Requests with a token are
checked, and the user is available to Lexonomy's `@auth` decorators:

```python
# lexonomy.py, where the app is served
import bottle
from elexai_auth import AuthSettings, protect_wsgi, wsgi_user

app = protect_wsgi(bottle.default_app(), AuthSettings.from_env(), public=[], optional=True)
bottle.run(app=app, ...)

# in the verifyLogin path: an ELEXAI user takes precedence over cookies
user = wsgi_user(bottle.request.environ)
if user is not None:
    lexonomy_user = find_or_create_by_email(user.email)  # a helper to add to ops.py
```

`ELEXAI_AUTH_AUDIENCE=lexonomy`. Paths are matched against `PATH_INFO`, which
includes Lexonomy's `rootPath`.

**Browser login.** Lexonomy already has a single sign-on entry point for
Sketch Engine (`skelogin.json/<token>`), which validates a JWT and sets the two
cookies. An ELEXAI login works the same way, but through the standard OIDC
authorization code flow:

1. `GET /elexai-login` redirects to the realm's authorization endpoint
   (client `lexonomy`, PKCE, `state`).
2. `GET /elexai-callback` exchanges the code for tokens and validates the ID token:

   ```python
   claims = TokenValidator(AuthSettings.from_env()).decode(id_token, audience="lexonomy")
   ```

3. It finds or creates the Lexonomy user by `claims["email"]`, then sets
   `email` and `sessionkey` exactly as `login.json` does.

The portal's backend ([oidc.py](https://github.com/elexis-eu/elexai-portal/blob/main/backend/src/elexai_portal/oidc.py))
is a worked example of steps 1 and 2. This change goes into the Lexonomy
repository and needs agreement from its maintainers.

## Wikibase (MediaWiki)

There are two separate parts:

| Who | How | Extension |
| --- | --- | --- |
| People in a browser | Log in to the wiki through the ELEXAI realm. Realm roles map to wiki groups (`graph-editor` → editors). | [OpenID Connect](https://www.mediawiki.org/wiki/Extension:OpenID_Connect) + [PluggableAuth](https://www.mediawiki.org/wiki/Extension:PluggableAuth) |
| Scripts and services (LinkingTK writing approved links, notebooks) | `Authorization: Bearer <ELEXAI token>` on `api.php` and `rest.php` | **ElexaiAuth** from this repository |

ElexaiAuth acts as the wiki account that OpenID Connect linked to the same
person. It never creates accounts, so a person signs in to the wiki in a
browser once before their tokens work there. Setup is in
[mediawiki/README.md](../mediawiki/README.md).

The wiki at `kg.elex.is` is run by partners. Installing either extension there
needs their agreement (portal question Q6).

## A new Python service

```python
from elexai_auth import AuthSettings, Rule, current_user, protect

app = FastAPI()
protect(app, AuthSettings.from_env(), public=["/health"],
        rules=[Rule("POST", "/", roles={"myservice:write"})])

@app.get("/me")
def me(user=Depends(current_user)):
    return {"sub": user.sub, "roles": sorted(user.roles)}
```

Then register a client ([above](#keycloak-register-the-service)), add the
service to the portal's `services.yaml`, and give the service a Dockerfile in
the integration repository.

### Calling another service as the user

Forward the incoming token only if the target service is in its audience.
Otherwise use OAuth 2 token exchange (RFC 8693) to get a token for the target,
or client credentials for background jobs with no user.
