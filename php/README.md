# elexai/auth (PHP)

Validates access tokens from the ELEXAI single sign-on (Keycloak) in PHP
applications. Same rules as the Python package; see the
[token contract](../docs/contract.md).

Requires PHP 8.1+ and `firebase/php-jwt` 6.10 or 7. The Composer package is
defined in the [repository root](../composer.json), because Composer cannot
install from a subdirectory.

```jsonc
{
    "repositories": [{ "type": "vcs", "url": "https://github.com/elexis-eu/elexai-auth" }],
    "require": { "elexai/auth": "^0.2" }
}
```

## Protect a front controller

```php
use Elexai\Auth\AuthError;
use Elexai\Auth\AuthSettings;
use Elexai\Auth\Guard;
use Elexai\Auth\Rule;

$guard = new Guard(
    AuthSettings::fromEnv(),                 // ELEXAI_AUTH_ISSUER, ELEXAI_AUTH_AUDIENCE, ...
    public: ['/health'],
    rules: [new Rule('POST', '/entries/', ['lexicographer'])],
);

try {
    $user = $guard->authorizeGlobals();      // reads $_SERVER
} catch (AuthError $e) {
    $e->send();                              // 401/403 with JSON body and WWW-Authenticate
    exit;
}

echo "Hello {$user->username}";             // $user->sub, ->email, ->roles, ->hasRole('admin')
```

In a framework, call `$guard->authorize($method, $path, $authorizationHeader)`
and turn an `AuthError` into the framework's response using `->status`,
`->headers()` and `->body()`. `optional: true` lets requests without an
`Authorization` header through, with a `null` user.

Apache with PHP-FPM drops the `Authorization` header unless it is passed on,
for example with `CGIPassAuth On`. `Guard::authorizationFromGlobals()` checks
the usual places.

## Just the token

```php
use Elexai\Auth\{AuthSettings, InvalidToken, TokenValidator};

$validator = new TokenValidator(AuthSettings::fromEnv());
try {
    $user = $validator->validate($token);
    $claims = $validator->decode($idToken, audience: 'wikibase');
} catch (InvalidToken $e) {
    // ...
}
```

Signing keys are fetched from the realm and cached for 5 minutes. They go in
APCu when it is enabled, so all PHP-FPM workers share them. Otherwise they go
in a file in the system temp directory. Pass `cacheDir:` to use another
directory.

## Tests

```bash
composer install && vendor/bin/phpunit     # from the repository root
```
