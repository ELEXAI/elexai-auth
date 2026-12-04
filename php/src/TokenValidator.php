<?php

declare(strict_types=1);

namespace Elexai\Auth;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Throwable;

/**
 * Validates JWTs signed by the realm, fetching and caching its keys.
 *
 * PHP usually runs one request per process, so signing keys are cached in
 * APCu when available and otherwise in a file in the system temp directory,
 * for 5 minutes. An unknown key ID (Keycloak rotated its keys) refreshes them.
 */
final class TokenValidator
{
    private const CACHE_TTL = 300;
    private const MIN_REFRESH_INTERVAL = 30;

    /** @var callable(string): string */
    private $fetch;

    /** @var (callable(string): (Key|array<string, Key>))|null */
    private $keyResolver;

    /** @var array<string, Key>|null */
    private ?array $keys = null;

    /**
     * @param (callable(string): (Key|array<string, Key>))|null $keyResolver Returns
     *     the verification key(s) for a raw JWT. Injected in tests; by default keys
     *     come from the realm's JWKS.
     * @param (callable(string): string)|null $fetch HTTP GET returning the body.
     * @param string|null $cacheDir Where to cache keys without APCu; null uses the
     *     system temp directory.
     */
    public function __construct(
        public readonly AuthSettings $settings,
        ?callable $keyResolver = null,
        ?callable $fetch = null,
        private readonly ?string $cacheDir = null,
    ) {
        $this->keyResolver = $keyResolver;
        $this->fetch = $fetch ?? self::httpGet(...);
    }

    /**
     * Verify signature, expiry, issuer and audience; return the claims.
     *
     * @param string|null|false $audience Overrides the configured audience for
     *     this call; null skips the check, false (default) uses the settings.
     * @param list<string> $require Claims that must be present.
     * @return array<string, mixed>
     * @throws InvalidToken
     */
    public function decode(
        string $token,
        string|null|false $audience = false,
        array $require = ['exp', 'iat', 'iss', 'sub'],
    ): array {
        $aud = $audience === false ? $this->settings->audience : $audience;
        try {
            $claims = $this->decodeSignature($token);
        } catch (InvalidToken $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new InvalidToken($e->getMessage(), 0, $e);
        }

        foreach ($require as $claim) {
            if (!isset($claims[$claim])) {
                throw new InvalidToken("Token is missing the \"$claim\" claim");
            }
        }
        if (($claims['iss'] ?? null) !== $this->settings->issuer) {
            throw new InvalidToken('Invalid issuer');
        }
        if ($aud !== null) {
            $tokenAud = (array) ($claims['aud'] ?? []);
            if (!in_array($aud, $tokenAud, true)) {
                throw new InvalidToken('Invalid audience');
            }
        }

        return $claims;
    }

    /**
     * Like decode(), but return the User the token describes.
     *
     * @param string|null|false $audience See decode().
     * @throws InvalidToken
     */
    public function validate(string $token, string|null|false $audience = false): User
    {
        return User::fromClaims($this->decode($token, $audience));
    }

    /**
     * @return array<string, mixed>
     */
    private function decodeSignature(string $token): array
    {
        $previousLeeway = JWT::$leeway;
        JWT::$leeway = $this->settings->leeway;
        try {
            $this->checkAlgorithm($token);
            if ($this->keyResolver !== null) {
                $payload = JWT::decode($token, ($this->keyResolver)($token));
            } else {
                try {
                    $payload = JWT::decode($token, $this->keySet(false));
                } catch (\UnexpectedValueException $e) {
                    if (!str_contains($e->getMessage(), '"kid"')) {
                        throw $e;
                    }
                    // Unknown key ID: the realm may have rotated its keys.
                    $payload = JWT::decode($token, $this->keySet(true));
                }
            }
        } finally {
            JWT::$leeway = $previousLeeway;
        }

        return json_decode(json_encode($payload, JSON_THROW_ON_ERROR), true, 512, JSON_THROW_ON_ERROR);
    }

    private function checkAlgorithm(string $token): void
    {
        $header = json_decode(JWT::urlsafeB64Decode(explode('.', $token)[0]), true);
        if (!is_array($header) || !in_array($header['alg'] ?? null, $this->settings->algorithms, true)) {
            throw new InvalidToken('Algorithm not allowed');
        }
    }

    /**
     * @return array<string, Key>
     */
    private function keySet(bool $refresh): array
    {
        if ($this->keys !== null && !$refresh) {
            return $this->keys;
        }
        $cacheKey = 'elexai-auth-jwks-' . md5($this->settings->jwksUrl ?? $this->settings->issuer);
        $cached = $this->cacheGet($cacheKey);
        $fresh = $cached !== null && time() - $cached['at'] < self::MIN_REFRESH_INTERVAL;
        if ($cached === null || ($refresh && !$fresh) || time() - $cached['at'] >= self::CACHE_TTL) {
            $cached = ['at' => time(), 'jwks' => $this->fetchJwks()];
            $this->cacheSet($cacheKey, $cached);
        }
        // Encryption keys ("use": "enc") cannot verify signatures.
        $jwks = $cached['jwks'];
        $jwks['keys'] = array_values(array_filter(
            $jwks['keys'] ?? [],
            static fn (array $k): bool => ($k['use'] ?? 'sig') === 'sig',
        ));

        return $this->keys = JWK::parseKeySet($jwks, $this->settings->algorithms[0]);
    }

    /**
     * @return array<string, mixed>
     */
    private function fetchJwks(): array
    {
        $url = $this->settings->jwksUrl;
        if ($url === null) {
            $config = $this->getJson(rtrim($this->settings->issuer, '/') . '/.well-known/openid-configuration');
            $url = (string) ($config['jwks_uri'] ?? throw new InvalidToken('Issuer publishes no jwks_uri'));
        }

        return $this->getJson($url);
    }

    /**
     * @return array<string, mixed>
     */
    private function getJson(string $url): array
    {
        $data = json_decode(($this->fetch)($url), true);
        if (!is_array($data)) {
            throw new InvalidToken("Invalid JSON from $url");
        }

        return $data;
    }

    /**
     * @return array{at: int, jwks: array<string, mixed>}|null
     */
    private function cacheGet(string $key): ?array
    {
        if (self::apcu()) {
            $value = apcu_fetch($key, $ok);

            return $ok && is_array($value) ? $value : null;
        }
        $file = $this->cacheFile($key);
        $value = is_file($file) ? json_decode((string) @file_get_contents($file), true) : null;

        return is_array($value) && isset($value['at'], $value['jwks']) ? $value : null;
    }

    /**
     * @param array{at: int, jwks: array<string, mixed>} $value
     */
    private function cacheSet(string $key, array $value): void
    {
        if (self::apcu()) {
            apcu_store($key, $value, self::CACHE_TTL);

            return;
        }
        $file = $this->cacheFile($key);
        $tmp = $file . '.' . bin2hex(random_bytes(4));
        if (@file_put_contents($tmp, json_encode($value)) !== false) {
            @rename($tmp, $file);
        }
    }

    private function cacheFile(string $key): string
    {
        return rtrim($this->cacheDir ?? sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . $key . '.json';
    }

    private static function apcu(): bool
    {
        return function_exists('apcu_enabled') && apcu_enabled();
    }

    private static function httpGet(string $url): string
    {
        $context = stream_context_create(['http' => ['timeout' => 10, 'header' => "Accept: application/json\r\n"]]);
        $body = @file_get_contents($url, false, $context);
        if ($body === false) {
            throw new InvalidToken("Could not fetch $url");
        }

        return $body;
    }
}
