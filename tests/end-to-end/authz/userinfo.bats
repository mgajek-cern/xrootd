#!/usr/bin/env bash

# Username from the OIDC userinfo endpoint (userinfo_endpoint) when the token
# lacks the username claim. The test tokens have sub "test", the scope
# storage.read:/protected and no preferred_username; a mock endpoint answers the
# JSON the test writes. Without a username the module rejects the token.

load ../setup/server.bash

setup_file() {
    require_plugin libXrdAccSciTokens
    require_commands curl python3

    start_issuer

    python3 "$BATS_TEST_DIRNAME/userinfo-server.py" "$CREDENTIALS/host.pem" "$CREDENTIALS/host.key" \
        "$BATS_FILE_TMPDIR/userinfo.json" "$BATS_FILE_TMPDIR/userinfo.port" "$BATS_FILE_TMPDIR/userinfo.pid"
    for _ in {1..100}; do
        [[ -s "$BATS_FILE_TMPDIR/userinfo.pid" ]] && break
        sleep 0.05
    done

    cat > "$BATS_FILE_TMPDIR/userinfo.conf" <<CONF
[Global]
audience = https://xrootd.test

[Issuer test]
issuer = $ISSUER
base_path = /
username_claim = preferred_username
userinfo_endpoint = https://localhost:$(<"$BATS_FILE_TMPDIR/userinfo.port")/userinfo
CONF

    # Only the token may grant /protected: a rejected token passes to this database, which denies it
    printf 'u nobody /elsewhere lr\n' > "$BATS_FILE_TMPDIR/userinfo.authdb"

    start_server http.cfg tls.cfg userinfo.cfg

    mkdir -p "$SERVER_DATA/protected"
    echo 'protected content' > "$SERVER_DATA/protected/hello"
}

teardown_file() {
    stop_servers
    [[ -s "$BATS_FILE_TMPDIR/userinfo.pid" ]] && kill "$(<"$BATS_FILE_TMPDIR/userinfo.pid")" 2>/dev/null
    true
}

# userinfo <json>: the answer of the endpoint; without an argument, it fails
userinfo() {
    if [[ $# -eq 0 ]]; then
        rm -f "$BATS_FILE_TMPDIR/userinfo.json"
    else
        printf '%s\n' "$1" > "$BATS_FILE_TMPDIR/userinfo.json"
    fi
}

# Print the HTTP status of a read of /protected/hello with a new token: the
# module caches the authorization of a token, so each test uses its own lifetime
status() {
    local token
    token=$(make_token storage.read:/protected $((600 + BATS_TEST_NUMBER)))
    curl --silent --cacert "$CREDENTIALS/ca.pem" -o /dev/null -w '%{http_code}' \
        -H "Authorization: Bearer $token" "$SERVER_HTTPS/protected/hello"
}

@test "the username from userinfo maps the token" {
    userinfo '{"sub": "test", "preferred_username": "alice"}'
    [[ $(status) == 200 ]]
    server_log server | grep -q 'Request username alice'
}

@test "a userinfo sub other than the token sub is denied" {
    userinfo '{"sub": "someone-else", "preferred_username": "alice"}'
    [[ $(status) == 403 ]]
    server_log server | grep -q 'userinfo sub does not match token sub'
}

@test "an unsafe username from userinfo is denied" {
    userinfo '{"sub": "test", "preferred_username": "alice;id"}'
    [[ $(status) == 403 ]]
}

@test "a failing userinfo endpoint denies access" {
    userinfo
    [[ $(status) == 403 ]]
}
