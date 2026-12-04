<?php

declare(strict_types=1);

namespace Elexai\Auth;

use RuntimeException;

/**
 * Where tokens come from and who they must be addressed to.
 */
final class AuthSettings
{
    /**
     * @param string $issuer The realm URL exactly as in the tokens' `iss` claim,
     *     for example https://auth.elex.is/realms/elexai.
     * @param string|null $audience This service's client ID, which must be in `aud`.
     *     Null skips the audience check; only do that in tests.
     * @param string|null $jwksUrl Where to fetch signing keys; discovered from the
     *     issuer when null.
     * @param int $leeway Allowed clock skew in seconds.
     * @param list<string> $algorithms Accepted signature algorithms.
     */
    public function __construct(
        public readonly string $issuer,
        public readonly ?string $audience = null,
        public readonly ?string $jwksUrl = null,
        public readonly int $leeway = 30,
        public readonly array $algorithms = ['RS256'],
    ) {
    }

    /**
     * Read <prefix>ISSUER, AUDIENCE, JWKS_URL and LEEWAY from the environment.
     *
     * @throws RuntimeException If the issuer is not set: services fail closed
     *     rather than run without authentication.
     */
    public static function fromEnv(string $prefix = 'ELEXAI_AUTH_'): self
    {
        $issuer = self::env($prefix . 'ISSUER');
        if ($issuer === null) {
            throw new RuntimeException(
                "{$prefix}ISSUER is not set; refusing to start without authentication"
            );
        }
        $leeway = self::env($prefix . 'LEEWAY');

        return new self(
            issuer: rtrim($issuer, '/'),
            audience: self::env($prefix . 'AUDIENCE'),
            jwksUrl: self::env($prefix . 'JWKS_URL'),
            leeway: $leeway === null ? 30 : (int) $leeway,
        );
    }

    private static function env(string $name): ?string
    {
        $value = $_ENV[$name] ?? $_SERVER[$name] ?? getenv($name);

        return is_string($value) && $value !== '' ? $value : null;
    }
}
