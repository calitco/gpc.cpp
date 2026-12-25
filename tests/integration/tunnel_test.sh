#!/bin/bash
# End-to-end tunnel tests against fake_gateway.py. Run as root in a disposable
# container: they bring up VPN interfaces, change DNS settings and run their own
# NetworkManager. See tests/integration/README.md.
#
# usage: tunnel_test.sh <build-dir>
set -u
build=$(readlink -f "${1:?usage: tunnel_test.sh <build-dir>}")
here=$(dirname "$(readlink -f "$0")")
if [ ! -f /run/.containerenv ] && [ ! -f /.dockerenv ]; then
    echo "refusing to run outside a container" >&2
    exit 2
fi
work=$(mktemp -d)
cd "$work" || exit 2
# An address that is not loopback, so that routes to the gateway are real.
address=$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)
server=$address:8443

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Test CA" -keyout ca.key -out ca.pem \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=$address" -keyout server.key -out server.csr 2>/dev/null
printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n%s\n' \
    "$address" 'authorityKeyIdentifier=keyid,issuer' > ext.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf \
    -out server.pem 2>/dev/null

passed=0 failed=0
check() { # description, command...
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
wait_exit() { # pid, seconds
    for _ in $(seq 1 $(($2 * 10))); do
        kill -0 "$1" 2>/dev/null || return 0
        sleep 0.1
    done
    return 1
}
start_gateway() {
    [ -n "${gateway:-}" ] && kill "$gateway" 2>/dev/null && wait "$gateway" 2>/dev/null
    python3 "$here/fake_gateway.py" --listen "$address" --cert server.pem --key server.key \
        > gateway.log 2>&1 &
    gateway=$!
    wait_for gateway.log LISTENING 10
}
start_client() { # backend, log, extra arguments...
    printf 'secret123\n' | "$build/gpclient" --gateway "$server" --ca-bundle ca.pem --user alice \
        --password-on-stdin --cookie-dir "$work/jar" --tunnel "$1" --verbose "${@:3}" \
        > "$2" 2>&1 &
    client=$!
}
vpn_device() { ip -4 -o addr show | awk '/ 10\.9\.8\.7\//{print $2}'; }
has_vpn() { [ -n "$(vpn_device)" ]; }
no_vpn() { ! has_vpn; }
routed() { ip route get 10.9.8.1 2>/dev/null | grep -q "dev $(vpn_device) "; }
pings() { ping -c 3 -i 0.3 -W 2 10.9.8.1 > ping.log 2>&1; }
# A name only the VPN's DNS server, reached through the tunnel, knows.
resolves() { getent ahostsv4 intranet.corp.example 2>/dev/null | grep -q '^10\.9\.8\.1 '; }
no_resolve() { ! resolves; }
logged_out() { grep -q 'POST /ssl-vpn/logout.esp' gateway.log; }
exit_code() { # pid, expected
    wait_exit "$1" 60 || { kill -9 "$1"; return 1; }
    wait "$1"
    [ $? -eq "$2" ]
}

session_tests() { # backend, name printed by gpclient
    echo "== $1"
    start_gateway
    start_client "$1" client.log --check-interval-s 1
    check "$1: the VPN comes up" wait_for client.log "session active" 60
    check "$1: reports the backend" grep -q "up via $2" client.log
    check "$1: the assigned address is on an interface" has_vpn
    check "$1: the VPN network is routed through it" routed
    check "$1: pings cross the tunnel" pings
    check "$1: internal names resolve through the VPN" resolves
    check "$1: the session is checked" wait_for gateway.log hipreportcheck 10
    kill -INT "$client"
    check "$1: Ctrl-C disconnects and exits 0" exit_code "$client" 0
    check "$1: the interface is gone" no_vpn
    check "$1: and no longer do afterwards" no_resolve
    check "$1: the tunnel was closed" wait_for gateway.log "TUNNEL closed" 10
    check "$1: logged out" logged_out
    cp client.log "$work/$1-session.log"

    start_gateway
    start_client "$1" client.log --check-interval-s 300
    check "$1: connects again" wait_for client.log "session active" 60
    kill -USR1 "$gateway"
    check "$1: a session the gateway ends exits 1" exit_code "$client" 1
    check "$1: and says the tunnel went down" grep -q "tunnel went down" client.log
    check "$1: leaving no interface" no_vpn
    cp client.log "$work/$1-dropped.log"

    start_gateway
    kill -USR2 "$gateway"  # never answer the tunnel request
    start_client "$1" client.log
    check "$1: waits for a gateway that does not answer" wait_for gateway.log "TUNNEL stalled" 30
    kill -INT "$client"
    check "$1: Ctrl-C gives up and exits 130" exit_code "$client" 130
    check "$1: and logs out" wait_for gateway.log "POST /ssl-vpn/logout.esp" 10
    check "$1: leaving no interface behind" no_vpn
}

# ---- libopenconnect, as root ------------------------------------------------
session_tests openconnect openconnect
start_gateway
"$build/transport_check" openconnect "$server" ca.pem | tee transport.log
check "openconnect: certificate policy on the tunnel" test "${PIPESTATUS[0]}" -eq 0

# ---- NetworkManager ---------------------------------------------------------
# As on Fedora, with systemd-resolved for split DNS.
mkdir -p /run/dbus
dbus-daemon --system --fork
/usr/lib/systemd/systemd-resolved > resolved.log 2>&1 &
printf '[main]\nplugins=keyfile\ndns=systemd-resolved\n[device]\nkeep-configuration=true\n' \
    > /etc/NetworkManager/conf.d/gpc-test.conf
NetworkManager --no-daemon > nm.log 2>&1 &
nm=$!
for _ in $(seq 1 100); do
    nmcli -t -f STATE general 2>/dev/null | grep -q '^connected' && break
    sleep 0.1
done
# NetworkManager runs a VPN over a connection it manages itself; the container's
# own interface is external to it.
nmcli connection add type dummy ifname gpcbase0 con-name base ipv4.method manual \
    ipv4.addresses 192.0.2.2/24 ipv4.gateway 192.0.2.1 ipv6.method disabled > /dev/null
nmcli connection up base > /dev/null
session_tests networkmanager networkmanager

start_gateway
start_client networkmanager client.log
check "networkmanager: connects" wait_for client.log "session active" 60
check "networkmanager: shows the connection as a VPN" \
    bash -c "nmcli -t -f NAME,TYPE connection show --active | grep -q '^GPC $address:vpn'"
cookie_files() { grep -rls 0123456789abcdef /etc/NetworkManager /run/NetworkManager /var/lib/NetworkManager; }
# While up, NetworkManager holds the cookie in memory-backed /run, for root only.
check "networkmanager: the cookie is nowhere on disk" \
    bash -c "! grep -rqs 0123456789abcdef /etc/NetworkManager /var/lib/NetworkManager"
check "networkmanager: what /run holds is readable by root only" \
    bash -c "! find /run/NetworkManager -type f -perm /077 | xargs -r grep -ls 0123456789abcdef | grep -q ."
nmcli connection down "GPC $address" > /dev/null
check "networkmanager: switched off outside the client, it exits 1" exit_code "$client" 1
check "networkmanager: and says the tunnel went down" grep -q "tunnel went down" client.log
check "networkmanager: and logs out" logged_out
check "networkmanager: nothing holds the cookie once the VPN is down" \
    test -z "$(cookie_files)"

start_gateway
start_client networkmanager client.log
check "networkmanager: connects again" wait_for client.log "session active" 60
check "networkmanager: and the VPN is up" has_vpn
kill -9 "$client"
wait "$client" 2>/dev/null
check "networkmanager: a killed client takes the VPN with it" \
    bash -c 'for i in $(seq 1 100); do ip -4 -o addr show | grep -q " 10\.9\.8\.7/" || exit 0; sleep 0.1; done; exit 1'

start_gateway
"$build/transport_check" networkmanager "$server" ca.pem | tee transport.log
check "networkmanager: certificate policy on the tunnel" test "${PIPESTATUS[0]}" -eq 0

kill "$nm" "$gateway" 2>/dev/null
echo "$passed passed, $failed failed"
if [ "$failed" -ne 0 ]; then
    for f in client.log gateway.log nm.log; do
        echo "---- $f"
        tail -40 "$f"
    done
    exit 1
fi
