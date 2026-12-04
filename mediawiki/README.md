# ElexaiAuth (MediaWiki extension)

Lets scripts and services call a MediaWiki or Wikibase API with an ELEXAI
single sign-on access token:

```bash
curl -H "Authorization: Bearer $TOKEN" \
    "https://kg.elex.is/w/api.php?action=query&meta=userinfo&format=json"
```

The request then acts as the wiki account of the person the token belongs to,
with that account's wiki rights. Works on the Action API (`api.php`) and the
REST API (`rest.php`). Requires MediaWiki 1.43 or later.

This extension does not handle browser login. For that, use the
[OpenID Connect](https://www.mediawiki.org/wiki/Extension:OpenID_Connect) and
[PluggableAuth](https://www.mediawiki.org/wiki/Extension:PluggableAuth)
extensions with the same realm. See
[docs/integrating.md](../docs/integrating.md#wikibase-mediawiki).

## Behaviour

| Request | Result |
| --- | --- |
| No `Authorization: Bearer` header | Unchanged: cookies, bot passwords and OAuth work as before |
| Valid token for a linked account | Signed in as that account |
| Invalid token (signature, expiry, issuer, audience) | **401**, API error `elexaiauth-invalid-token` |
| Token without `$wgElexaiAuthRequiredRole` | **403** |
| No wiki account for the person | **403**. Accounts are never created here; the person signs in to the wiki in a browser once. |

A refused token never falls back to an anonymous request, even on a wiki that
allows anonymous edits. Bearer requests need no CSRF protection, but write
actions still take the usual `token` parameter from `meta=tokens`, fetched
with the same bearer token.

## Install

1. Copy this directory to `extensions/ElexaiAuth`.
2. Add the PHP library to MediaWiki's `composer.local.json`, then run
   `composer update --no-dev`:

   ```json
   {
       "repositories": [{ "type": "vcs", "url": "https://github.com/elexis-eu/elexai-auth" }],
       "require": { "elexai/auth": "^0.2" }
   }
   ```

   Alternatively, run `composer install --no-dev` inside
   `extensions/ElexaiAuth`. The extension loads its own `vendor/` when present.
3. In `LocalSettings.php`:

   ```php
   wfLoadExtension( 'ElexaiAuth' );
   $wgElexaiAuthIssuer = 'https://auth.elex.is/realms/elexai';
   $wgElexaiAuthAudience = 'wikibase';
   ```

4. In Keycloak, add an *Audience* mapper for `wikibase` to every client that
   will call the wiki, such as `linkingtk` or the portal. See
   [Keycloak: register the service](../docs/integrating.md#keycloak-register-the-service).

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `$wgElexaiAuthIssuer` | `null` | Realm URL as in tokens. **Required**; without it every bearer request is refused. |
| `$wgElexaiAuthAudience` | `'wikibase'` | This wiki's client ID, which must be in `aud` |
| `$wgElexaiAuthJwksUrl` | `null` | Signing keys; discovered from the issuer when `null` |
| `$wgElexaiAuthLeeway` | `30` | Allowed clock skew in seconds |
| `$wgElexaiAuthUserMapping` | `'openidconnect'` | `'openidconnect'`: the account the OpenID Connect extension linked to the token's issuer and subject. `'username'`: the account named by `preferred_username`; only for wikis without OpenID Connect. |
| `$wgElexaiAuthRequiredRole` | `'user'` | ELEXAI realm role every token needs; `null` accepts any signed-in person |

Wiki rights come from the account's wiki groups, not from token roles. With
PluggableAuth group sync, `graph-editor` in the realm becomes the editors'
wiki group at the person's next browser login.

## Test

From the repository root:

```bash
composer install
docker run --rm -v "$PWD:/elexai-auth:ro" --entrypoint bash mediawiki:1.43 \
    /elexai-auth/mediawiki/tests/smoke.sh
```

This installs a throwaway wiki, publishes test signing keys, and checks
sign-in, every refusal, an edit attributed to the right account, the REST API,
and both user mappings.
