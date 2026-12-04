#!/usr/bin/env bash
# End-to-end test of the ElexaiAuth extension in a real MediaWiki.
#
#   composer install          # at the repository root, for vendor/
#   docker run --rm -v "$PWD:/elexai-auth:ro" --entrypoint bash mediawiki:1.43 /elexai-auth/mediawiki/tests/smoke.sh
set -euo pipefail
cd /var/www/html

php maintenance/run.php install --dbtype=sqlite --dbpath=/var/www/data --server=http://localhost \
    --scriptpath= --lang=en --pass=AdminPass12345 TestWiki Admin >/dev/null
cat >> LocalSettings.php <<'PHP'
require_once '/elexai-auth/vendor/autoload.php';
wfLoadExtension( 'ElexaiAuth', '/elexai-auth/mediawiki/extension.json' );
$wgElexaiAuthIssuer = 'http://auth.test/realms/elexai';
$wgElexaiAuthJwksUrl = 'file:///tmp/jwks.json';
$wgElexaiAuthUserMapping = trim( (string)@file_get_contents( '/tmp/mapping' ) ) ?: 'username';
// Anonymous editing is on, so a refused token must not fall back to it.
$wgGroupPermissions['*']['edit'] = true;
PHP
php maintenance/run.php createAndPromote Lex LexPassword12345 >/dev/null
chown -R www-data /var/www/data
TOKENS=$(php /elexai-auth/mediawiki/tests/mint.php)
chmod a+r /tmp/jwks.json
apache2-foreground >/dev/null 2>&1 &
for _ in $(seq 30); do curl -fs http://localhost/api.php >/dev/null && break; sleep 1; done

token() { php -r 'echo json_decode($argv[1], true)[$argv[2]];' "$TOKENS" "$1"; }
fails=0
check() {  # check <name> <expected substring> <actual>
    if [[ "$3" == *"$2"* ]]; then echo "ok   $1"; else echo "FAIL $1: expected '$2' in: $3"; fails=$((fails + 1)); fi
}
api() {  # api <token name or -> <query string> [curl args...]
    local name=$1 query=$2; shift 2
    local auth=()
    [[ $name != - ]] && auth=(-H "Authorization: Bearer $(token "$name")")
    curl -s -w ' HTTP%{http_code}' "${auth[@]}" "http://localhost/api.php?format=json&$query" "$@"
}

check "no token: anonymous"        '"id":0'                  "$(api - 'action=query&meta=userinfo')"
check "valid token: signed in"     '"name":"Lex"'            "$(api valid 'action=query&meta=userinfo')"
check "wrong audience: 401"        'HTTP401'                 "$(api wrong_audience 'action=query&meta=userinfo')"
check "wrong key: refused"         'rejected'                "$(api wrong_key 'action=query&meta=userinfo')"
check "missing role: 403"          'HTTP403'                 "$(api no_role 'action=query&meta=userinfo')"
check "no wiki account: 403"       'No wiki account'         "$(api unknown_user 'action=query&meta=userinfo')"

csrf=$(api valid 'action=query&meta=tokens' | php -r 'echo json_decode(explode(" HTTP", stream_get_contents(STDIN))[0], true)["query"]["tokens"]["csrftoken"];')
check "edit with token"            '"result":"Success"' \
    "$(api valid 'action=edit' --data-urlencode title=Sandbox --data-urlencode text=hello --data-urlencode "token=$csrf")"
check "edit attributed to Lex"     '"user":"Lex"'            "$(api - 'action=query&prop=revisions&titles=Sandbox&rvprop=user')"
check "bad token cannot edit"      'HTTP401' \
    "$(api wrong_audience 'action=edit' --data-urlencode title=Sandbox2 --data-urlencode text=x --data-urlencode 'token=+\')"
check "...and no page was made"    '"missing"'               "$(api - 'action=query&titles=Sandbox2')"

rest() { curl -s -o /dev/null -w 'HTTP%{http_code}' -H "Authorization: Bearer $(token "$1")" http://localhost/rest.php/v1/page/Sandbox; }
check "REST valid token"           'HTTP200'                 "$(rest valid)"
check "REST bad token"             'HTTP401'                 "$(rest wrong_audience)"

# Accounts linked by the OpenID Connect extension, matched on issuer + subject.
echo openidconnect > /tmp/mapping
php maintenance/run.php sql --query "CREATE TABLE openid_connect (oidc_user INTEGER NOT NULL PRIMARY KEY, oidc_subject BLOB NOT NULL, oidc_issuer BLOB NOT NULL)" >/dev/null
php maintenance/run.php sql --query "INSERT INTO openid_connect VALUES ((SELECT user_id FROM user WHERE user_name = 'Lex'), 'sub-lex', 'http://auth.test/realms/elexai/')" >/dev/null
chown -R www-data /var/www/data
check "openidconnect: linked"      '"name":"Lex"'            "$(api oidc_linked 'action=query&meta=userinfo')"
check "openidconnect: unlinked"    'HTTP403'                 "$(api unknown_user 'action=query&meta=userinfo')"

echo "$fails failed"
exit $((fails > 0))
