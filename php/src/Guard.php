<?php

declare(strict_types=1);

namespace Elexai\Auth;

/**
 * Decides whether a request may pass, and as whom. Same rules as the Python
 * package's Guard; see docs/contract.md.
 */
final class Guard
{
    public readonly TokenValidator $validator;

    /**
     * @param AuthSettings|TokenValidator $settings
     * @param list<string> $public Paths reachable without a token. An entry
     *     ending in "/" is a prefix; any other entry must match exactly.
     * @param list<Rule> $rules Role requirements; every matching rule must hold.
     * @param bool $optional Let requests without an Authorization header through
     *     anonymously (for apps with their own login too). A token that is
     *     present must still be valid.
     */
    public function __construct(
        AuthSettings|TokenValidator $settings,
        public readonly array $public = ['/health'],
        public readonly array $rules = [],
        public readonly bool $optional = false,
    ) {
        $this->validator = $settings instanceof TokenValidator ? $settings : new TokenValidator($settings);
    }

    /** True for requests that are never checked: CORS preflights and public paths. */
    public function skips(string $method, string $path): bool
    {
        if (strtoupper($method) === 'OPTIONS') {
            return true;
        }
        foreach ($this->public as $p) {
            if ($path === $p || (str_ends_with($p, '/') && str_starts_with($path, $p))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check one request.
     *
     * @return User|null The user, or null for a skipped request or, in optional
     *     mode, a request without credentials.
     * @throws AuthError 401 for a missing or invalid token, 403 for a missing role.
     */
    public function authorize(string $method, string $path, ?string $authorization): ?User
    {
        if ($this->skips($method, $path)) {
            return null;
        }
        $token = self::bearerToken($authorization);
        if ($token === null) {
            if ($this->optional && ($authorization === null || $authorization === '')) {
                return null;
            }
            throw new AuthError(401, 'invalid_request', 'Bearer token required');
        }
        try {
            $user = $this->validator->validate($token);
        } catch (InvalidToken $e) {
            throw new AuthError(401, 'invalid_token', $e->getMessage(), $e);
        }
        foreach ($this->rules as $rule) {
            if ($rule->matches($method, $path) && !$user->hasAnyRole($rule->roles)) {
                $needed = $rule->roles;
                sort($needed);
                throw new AuthError(403, 'insufficient_scope', 'Requires role: ' . implode(', ', $needed));
            }
        }

        return $user;
    }

    /**
     * Check the current request from PHP's globals.
     *
     * Typical front controller:
     *
     *     try { $user = $guard->authorizeGlobals(); }
     *     catch (AuthError $e) { $e->send(); exit; }
     *
     * @throws AuthError
     */
    public function authorizeGlobals(): ?User
    {
        $method = (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET');
        $path = (string) (parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/');

        return $this->authorize($method, $path, self::authorizationFromGlobals());
    }

    /** The token from an "Authorization: Bearer <token>" header value, if any. */
    public static function bearerToken(?string $authorization): ?string
    {
        if ($authorization === null) {
            return null;
        }
        $parts = explode(' ', $authorization, 2);
        if (count($parts) !== 2 || strtolower($parts[0]) !== 'bearer') {
            return null;
        }
        $token = trim($parts[1]);

        return $token === '' ? null : $token;
    }

    /**
     * The Authorization header of the current request. Apache with CGI or FPM
     * hides it unless forwarded, so several places are tried.
     */
    public static function authorizationFromGlobals(): ?string
    {
        foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'] as $key) {
            if (!empty($_SERVER[$key])) {
                return (string) $_SERVER[$key];
            }
        }
        if (function_exists('getallheaders')) {
            foreach (getallheaders() as $name => $value) {
                if (strcasecmp((string) $name, 'Authorization') === 0) {
                    return (string) $value;
                }
            }
        }

        return null;
    }
}
