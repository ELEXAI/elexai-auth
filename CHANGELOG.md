# Changelog

One version covers every package in this repository.

## 0.2.0 (2026-12-04)

- Moved out of the [portal repository](https://github.com/elexis-eu/elexai-portal)
  (`packages/elexai-auth`, commit `1fa81ca`) into its own repository.
- Python: the core needs only PyJWT. Starlette and FastAPI are optional extras
  (`[starlette]`, `[fastapi]`). Existing imports work unchanged.
- Python: `protect_wsgi` and `wsgi_user` for WSGI apps (Bottle, Flask, Django).
- Python: `Guard`, the framework-neutral check behind both adapters.
- Python: an `optional` mode lets requests without credentials through, for
  apps that keep their own login, such as Lexonomy.
- PHP: new package `elexai/auth` with `TokenValidator`, `Guard` and `User`, and
  shared caching of signing keys.
- MediaWiki: new extension `ElexaiAuth` that accepts bearer tokens on the
  Action and REST APIs.
- [Token contract](docs/contract.md) and [integration guide](docs/integrating.md).

## 0.1.0

- First version, in the portal repository: Python token validation and
  `protect()` for FastAPI and Starlette.
