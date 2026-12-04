<?php
// Test helper: creates a signing key, publishes it as /tmp/jwks.json and prints
// one token per scenario as JSON. Run inside the MediaWiki test container.

declare(strict_types=1);

require '/elexai-auth/vendor/autoload.php';

use Firebase\JWT\JWT;

$key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$other = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$rsa = openssl_pkey_get_details($key)['rsa'];
$b64 = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
file_put_contents('/tmp/jwks.json', json_encode(['keys' => [
    ['kty' => 'RSA', 'use' => 'sig', 'alg' => 'RS256', 'kid' => 'k1', 'n' => $b64($rsa['n']), 'e' => $b64($rsa['e'])],
]]));

$sign = static function (array $overrides, $with = null) use ($key): string {
    $now = time();
    $claims = array_merge([
        'iss' => 'http://auth.test/realms/elexai',
        'sub' => 'sub-lex',
        'aud' => ['wikibase', 'account'],
        'iat' => $now,
        'exp' => $now + 300,
        'preferred_username' => 'lex',
        'realm_access' => ['roles' => ['user', 'graph-editor']],
    ], $overrides);
    openssl_pkey_export($with ?? $key, $pem);

    return JWT::encode($claims, $pem, 'RS256', 'k1');
};

echo json_encode([
    'valid' => $sign([]),
    'wrong_audience' => $sign(['aud' => 'linkingtk']),
    'wrong_key' => $sign([], $other),
    'no_role' => $sign(['realm_access' => ['roles' => []]]),
    'unknown_user' => $sign(['sub' => 'sub-nobody', 'preferred_username' => 'nobody']),
    // Linked by subject only: the user name in the token does not matter.
    'oidc_linked' => $sign(['preferred_username' => 'someone-else']),
]);
