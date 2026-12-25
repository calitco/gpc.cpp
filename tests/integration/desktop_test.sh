#!/bin/bash
# The sign-in window (gpc-login) against fake_gateway.py and its identity
# provider, under Xvfb. Run as root in a disposable container: it adds a user
# and a trusted CA. See tests/integration/README.md.
#
# usage: desktop_test.sh <build-dir> [screenshot-dir]
set -u
build=$(readlink -f "${1:?usage: desktop_test.sh <build-dir> [screenshot-dir]}")
shots=${2:-}
here=$(dirname "$(readlink -f "$0")")
if [ ! -f /run/.containerenv ] && [ ! -f /.dockerenv ]; then
    echo "refusing to run outside a container" >&2
    exit 2
fi
work=$(mktemp -d)
chmod 755 "$work"
cd "$work" || exit 2
address=127.0.0.1
server=$address:8443

id tester > /dev/null 2>&1 || useradd -m tester
cp "$build/gpclient" "$build/gpc-login" "$work/"

ca() { # name
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$1 CA" -keyout "$1-ca.key" \
        -out "$1-ca.pem" -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$address" -keyout "$1.key" -out "$1.csr" \
        2>/dev/null
    printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n%s\n' \
        "$address" 'authorityKeyIdentifier=keyid,issuer' > ext.cnf
    openssl x509 -req -in "$1.csr" -CA "$1-ca.pem" -CAkey "$1-ca.key" -CAcreateserial -days 2 \
        -extfile ext.cnf -out "$1.pem" 2>/dev/null
}
ca gateway # known only through --ca-bundle
ca provider # trusted by the system, like a public identity provider's
ca other
cp provider-ca.pem /etc/pki/ca-trust/source/anchors/gpc-test-provider.pem
update-ca-trust
chmod 644 ./*.pem

Xvfb :99 -ac -screen 0 1280x900x24 > xvfb.log 2>&1 &
xvfb=$!
sleep 1

passed=0 failed=0
check() {
    if "${@:2}"; then
        echo "PASS $1"
        passed=$((passed + 1))
    else
        echo "FAIL $1"
        failed=$((failed + 1))
    fi
}
wait_for() { # file, pattern, seconds
    for _ in $(seq 1 $((${3:-30} * 10))); do
        grep -q -- "$2" "$1" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}
start_gateway() { # saml mode, result
    [ -n "${gateway:-}" ] && kill "$gateway" 2>/dev/null && wait "$gateway" 2>/dev/null
    python3 "$here/fake_gateway.py" --listen "$address" --cert gateway.pem --key gateway.key \
        --saml "$1" --saml-result "$2" --idp-cert provider.pem --idp-key provider.key \
        > gateway.log 2>&1 &
    gateway=$!
    wait_for gateway.log LISTENING 10
}
as_tester() {
    su tester -c "cd /tmp && DISPLAY=:99 GDK_BACKEND=x11 LIBGL_ALWAYS_SOFTWARE=1 \
        WEBKIT_DISABLE_COMPOSITING_MODE=1 WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1 \
        dbus-run-session -- $*"
}
start_client() { # extra arguments
    rm -f client.log
    as_tester "$work/gpclient --gateway $server --ca-bundle $work/gateway-ca.pem \
        --embedded-login --no-tunnel --verbose $*" > client.log 2>&1 &
    client=$!
}
window() { DISPLAY=:99 xdotool search --name '^Sign in$' 2>/dev/null | head -1; }
focus_window() {
    for _ in $(seq 1 100); do
        id=$(window)
        [ -n "$id" ] && DISPLAY=:99 xdotool windowfocus --sync "$id" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}
type_in() { focus_window && DISPLAY=:99 xdotool type --delay 20 "$1" && DISPLAY=:99 xdotool key "${2:-Return}"; }
shot() { [ -n "$shots" ] && DISPLAY=:99 import -window root "$shots/$1.png"; true; }
finish_client() { # expected exit status
    for _ in $(seq 1 200); do
        kill -0 "$client" 2>/dev/null || break
        sleep 0.1
    done
    kill -0 "$client" 2>/dev/null && { pkill -u tester gpclient; return 1; }
    wait "$client"
    [ $? -eq "$1" ]
}
disconnect() { pkill -INT -u tester -x gpclient; finish_client 0; }
no_window() { [ -z "$(window)" ]; }

sign_in() { # name, saml mode, result
    start_gateway "$2" "$3"
    start_client
    check "$1: the provider's page opens in the window" \
        wait_for gateway.log "IDP \(GET\|POST\) /sso" 30
    sleep 2
    shot "$1-1-password"
    type_in carol Tab
    type_in secret123
    check "$1: the password reaches the provider" wait_for gateway.log "IDP POST /login" 10
    sleep 1.5
    shot "$1-2-second-factor"
    type_in 246810
    check "$1: signed in" wait_for client.log "session active" 30
    check "$1: as the user the gateway's answer names" \
        grep -q "POST /ssl-vpn/login.esp" gateway.log
    check "$1: the window is gone" no_window
    check "$1: disconnects cleanly" disconnect
    check "$1: and logged out" grep -q "POST /ssl-vpn/logout.esp" gateway.log
}

sign_in "redirect binding, result in headers" redirect headers
sign_in "post binding, result in a comment" post comment
sign_in "redirect binding, result as a link" redirect link

check "nothing is kept by default" \
    bash -c "! find /home/tester -path '*gpc/webkit*' -type f 2>/dev/null | grep -q ."

start_gateway redirect headers
start_client
wait_for gateway.log "IDP GET /sso" 30
sleep 2
focus_window && DISPLAY=:99 xdotool key ctrl+w
check "closing the window cancels the sign-in" finish_client 1
check "and says so" grep -q "sign-in window was closed" client.log

start_gateway redirect headers
start_client --remember-login
wait_for gateway.log "IDP GET /sso" 30
sleep 2
type_in carol Tab
type_in secret123
sleep 1.5
type_in 246810
check "remembered sign-in works" wait_for client.log "session active" 30
disconnect
check "and keeps the provider's cookies, for the user only" \
    bash -c "test -f /home/tester/.local/share/gpc/webkit/cookies.db && \
             test \"\$(stat -c %a /home/tester/.local/share/gpc/webkit)\" = 700"

# The window's own certificate check, on the gateway's pages.
start_gateway redirect headers
for bad in "--ca-bundle $work/other-ca.pem" "--ca-bundle $work/gateway-ca.pem --pin-cert $(printf '0%.0s' $(seq 64))"; do
    echo "https://$server/SAML20/SP/ACS" |
        as_tester "$work/gpc-login --server https://$server $bad" > login.log 2>&1
    status=$?
    check "a server certificate the policy refuses ends the sign-in (${bad##* })" \
        bash -c "test $status -eq 1 && grep -q 'certificate was refused' login.log"
done

kill "$gateway" "$xvfb" 2>/dev/null
echo "$passed passed, $failed failed"
if [ "$failed" -ne 0 ]; then
    for f in client.log gateway.log login.log; do
        echo "---- $f"
        tail -30 "$f"
    done
    exit 1
fi
