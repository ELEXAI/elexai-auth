<?php

declare(strict_types=1);

namespace Elexai\Auth\Tests;

use Elexai\Auth\AuthError;
use Elexai\Auth\AuthSettings;
use Elexai\Auth\Guard;
use Elexai\Auth\InvalidToken;
use Elexai\Auth\Rule;
use Elexai\Auth\TokenValidator;
use Elexai\Auth\User;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class TokenValidatorTest extends TestCase
{
    private const ISSUER = 'http://auth.test/realms/elexai';

    /** @var array<string, \OpenSSLAsymmetricKey> */
    private static array $keys = [];

    private static function key(string $name = 'main'): \OpenSSLAsymmetricKey
    {
        return self::$keys[$name] ??= openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    }

    private static function publicPem(string $name = 'main'): string
    {
        return openssl_pkey_get_details(self::key($name))['key'];
    }

    /**
     * @param array<string, mixed> $overrides
     */
    public static function token(array $overrides = [], string $key = 'main', ?string $kid = null): string
    {
        $now = time();
        $claims = array_merge([
            'iss' => self::ISSUER,
            'sub' => 'user-1',
            'aud' => ['linkingtk', 'account'],
            'iat' => $now,
            'exp' => $now + 300,
            'preferred_username' => 'lex',
            'email' => 'lex@example.org',
            'name' => 'Lex Example',
            'realm_access' => ['roles' => ['user']],
            'roles' => ['lexicographer'],
            'groups' => ['/JSI'],
        ], $overrides);
        openssl_pkey_export(self::key($key), $pem);

        return JWT::encode($claims, $pem, 'RS256', $kid);
    }

    private function validator(?string $audience = 'linkingtk'): TokenValidator
    {
        return new TokenValidator(
            new AuthSettings(self::ISSUER, $audience),
            keyResolver: fn (string $t) => new Key(self::publicPem(), 'RS256'),
        );
    }

    public function testValidTokenGivesUserWithMergedRoles(): void
    {
        $user = $this->validator()->validate(self::token());
        self::assertSame('user-1', $user->sub);
        self::assertSame('lex', $user->username);
        self::assertSame('lex@example.org', $user->email);
        self::assertEqualsCanonicalizing(['user', 'lexicographer'], $user->roles);
        self::assertSame(['JSI'], $user->groups);
        self::assertTrue($user->hasAnyRole(['admin', 'lexicographer']));
        self::assertFalse($user->hasRole('admin'));
    }

    /** @return iterable<string, array{string}> */
    public static function invalidTokens(): iterable
    {
        yield 'wrong-audience' => [self::token(['aud' => 'portal'])];
        yield 'wrong-issuer' => [self::token(['iss' => 'http://evil.test/realms/elexai'])];
        yield 'expired' => [self::token(['exp' => time() - 3600])];
        yield 'wrong-key' => [self::token([], 'other')];
        yield 'garbage' => ['not-a-jwt'];
        yield 'missing-sub' => [self::token(['sub' => null])];
        yield 'hs256' => [JWT::encode(['iss' => self::ISSUER, 'sub' => 'x', 'aud' => 'linkingtk', 'iat' => time(), 'exp' => time() + 60], str_repeat('k', 64), 'HS256')];
    }

    #[DataProvider('invalidTokens')]
    public function testInvalidTokensAreRejected(string $token): void
    {
        $this->expectException(InvalidToken::class);
        $this->validator()->validate($token);
    }

    public function testAudienceCanBeSkippedPerCall(): void
    {
        self::assertSame('user-1', $this->validator()->validate(self::token(['aud' => 'portal']), null)->sub);
    }

    public function testFromEnvFailsClosed(): void
    {
        putenv('ELEXAI_AUTH_ISSUER');
        unset($_ENV['ELEXAI_AUTH_ISSUER'], $_SERVER['ELEXAI_AUTH_ISSUER']);
        $this->expectException(\RuntimeException::class);
        AuthSettings::fromEnv();
    }

    public function testFromEnvReadsSettings(): void
    {
        putenv('ELEXAI_AUTH_ISSUER=' . self::ISSUER . '/');
        putenv('ELEXAI_AUTH_AUDIENCE=wikibase');
        putenv('ELEXAI_AUTH_LEEWAY=5');
        try {
            $s = AuthSettings::fromEnv();
            self::assertSame([self::ISSUER, 'wikibase', null, 5], [$s->issuer, $s->audience, $s->jwksUrl, $s->leeway]);
        } finally {
            putenv('ELEXAI_AUTH_ISSUER');
            putenv('ELEXAI_AUTH_AUDIENCE');
            putenv('ELEXAI_AUTH_LEEWAY');
        }
    }

    public function testKeysAreDiscoveredCachedAndRefreshedOnRotation(): void
    {
        $jwks = ['keys' => [self::jwk('main', 'k1'), ['kty' => 'RSA', 'use' => 'enc', 'alg' => 'RSA-OAEP', 'kid' => 'e1'] + self::jwk('other', 'e1')]];
        $fetched = [];
        $fetch = function (string $url) use (&$fetched, &$jwks): string {
            $fetched[] = $url;

            return json_encode(str_ends_with($url, 'openid-configuration')
                ? ['jwks_uri' => self::ISSUER . '/protocol/openid-connect/certs']
                : $jwks);
        };
        $cacheDir = sys_get_temp_dir() . '/elexai-auth-test-' . bin2hex(random_bytes(4));
        mkdir($cacheDir);
        $make = fn () => new TokenValidator(new AuthSettings(self::ISSUER, 'linkingtk'), fetch: $fetch, cacheDir: $cacheDir);

        self::assertSame('lex', $make()->validate(self::token([], 'main', 'k1'))->username);
        self::assertCount(2, $fetched, 'discovery + JWKS');

        // A second process reuses the cached keys.
        self::assertSame('lex', $make()->validate(self::token([], 'main', 'k1'))->username);
        self::assertCount(2, $fetched);

        // Keys rotated, but the cache is fresh: no refetch storm, token rejected.
        $jwks = ['keys' => [self::jwk('other', 'k2')]];
        try {
            $make()->validate(self::token([], 'other', 'k2'));
            self::fail('expected InvalidToken');
        } catch (InvalidToken) {
            self::assertCount(2, $fetched);
        }

        // Once the cache is older than the refresh interval, the unknown kid refetches.
        $file = glob($cacheDir . '/*.json')[0];
        $cached = json_decode(file_get_contents($file), true);
        $cached['at'] -= 60;
        file_put_contents($file, json_encode($cached));
        self::assertSame('lex', $make()->validate(self::token([], 'other', 'k2'))->username);
        self::assertCount(4, $fetched);

        array_map('unlink', glob($cacheDir . '/*'));
        rmdir($cacheDir);
    }

    /** @return array<string, string> */
    private static function jwk(string $key, string $kid): array
    {
        $rsa = openssl_pkey_get_details(self::key($key))['rsa'];
        $b64 = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');

        return ['kty' => 'RSA', 'use' => 'sig', 'alg' => 'RS256', 'kid' => $kid, 'n' => $b64($rsa['n']), 'e' => $b64($rsa['e'])];
    }

    public function testGuard(): void
    {
        $guard = new Guard($this->validator(), ['/health', '/static/'], [new Rule('POST', '/link/', ['admin'])]);
        self::assertNull($guard->authorize('GET', '/health', null));
        self::assertNull($guard->authorize('GET', '/static/app.js', null));
        self::assertNull($guard->authorize('OPTIONS', '/link/x', null));
        self::assertInstanceOf(User::class, $guard->authorize('GET', '/link/x', 'Bearer ' . self::token()));

        $cases = [
            ['GET', null, 401, 'invalid_request'],
            ['GET', 'Basic dXNlcjpwYXNz', 401, 'invalid_request'],
            ['GET', 'Bearer ' . self::token([], 'other'), 401, 'invalid_token'],
            ['POST', 'Bearer ' . self::token(), 403, 'insufficient_scope'],
        ];
        foreach ($cases as [$method, $header, $status, $error]) {
            try {
                $guard->authorize($method, '/link/x', $header);
                self::fail("expected $status");
            } catch (AuthError $e) {
                self::assertSame([$status, $error], [$e->status, $e->error]);
                self::assertStringStartsWith('Bearer realm="elexai"', $e->challenge());
                self::assertSame($error, json_decode($e->body(), true)['error']);
            }
        }
    }

    public function testOptionalGuard(): void
    {
        $guard = new Guard($this->validator(), optional: true);
        self::assertNull($guard->authorize('GET', '/entries', null));
        self::assertSame('lex', $guard->authorize('GET', '/entries', 'Bearer ' . self::token())?->username);
        $this->expectException(AuthError::class);
        $guard->authorize('GET', '/entries', 'Bearer nonsense');
    }

    public function testBearerToken(): void
    {
        self::assertSame('abc', Guard::bearerToken('Bearer abc'));
        self::assertSame('abc', Guard::bearerToken('bearer  abc '));
        self::assertNull(Guard::bearerToken('Basic abc'));
        self::assertNull(Guard::bearerToken('Bearer '));
        self::assertNull(Guard::bearerToken(null));
    }
}
