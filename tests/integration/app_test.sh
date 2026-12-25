#!/bin/bash
# The GNOME app (gpc) driven under Xvfb, as an ordinary user, against
# fake_gateway.py and NetworkManager. Run as root in a disposable container. It
# clicks by position, so it relies on the container's fonts and theme.
#
# usage: app_test.sh <build-dir> [screenshot-dir]
set -u
build=$(readlink -f "${1:?usage: app_test.sh <build-dir> [screenshot-dir]}")
shots=${2:-}
here=$(dirname "$(readlink -f "$0")")
if [ ! -f /run/.containerenv ] && [ ! -f /.dockerenv ]; then
    echo "refusing to run outside a container" >&2
    exit 2
fi
work=$(mktemp -d)
chmod 755 "$work"
cd "$work" || exit 2
cp "$build/gpc" "$here/fake_gateway.py" "$here/notifications.py" "$work/"
address=$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)
server=$address:8443

ca() { # name; system trust: the app has no CA option of its own
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$1 CA" -keyout "$1-ca.key" \
        -out "$1-ca.pem" -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$address" -keyout "$1.key" -out "$1.csr" \
        2>/dev/null
    printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n%s\n' \
        "$address" 'authorityKeyIdentifier=keyid,issuer' > ext.cnf
    openssl x509 -req -in "$1.csr" -CA "$1-ca.pem" -CAkey "$1-ca.key" -CAcreateserial -days 2 \
        -extfile ext.cnf -out "$1.pem" 2>/dev/null
    cp "$1-ca.pem" "/etc/pki/ca-trust/source/anchors/gpc-test-$1.pem"
}
ca gateway
ca provider
update-ca-trust
chmod 644 ./*.pem

# Services: NetworkManager as on Fedora, without polkit (no login session here).
id tester > /dev/null 2>&1 || useradd -m tester
mkdir -p /run/dbus "$work/runtime"
chown tester "$work/runtime"
chmod 700 "$work/runtime"
dbus-daemon --system --fork
/usr/lib/systemd/systemd-resolved > resolved.log 2>&1 &
printf '[main]\nplugins=keyfile\ndns=systemd-resolved\nauth-polkit=false\n[device]\nkeep-configuration=true\n' \
    > /etc/NetworkManager/conf.d/gpc-test.conf
NetworkManager --no-daemon > nm.log 2>&1 &
for _ in $(seq 100); do nmcli -t -f STATE general 2>/dev/null | grep -q '^connected' && break; sleep 0.1; done
nmcli connection add type dummy ifname gpcbase0 con-name base ipv4.method manual \
    ipv4.addresses 192.0.2.2/24 ipv4.gateway 192.0.2.1 ipv6.method disabled > /dev/null
nmcli connection up base > /dev/null
Xvfb :99 -ac -screen 0 1100x800x24 > xvfb.log 2>&1 &
sleep 1
export DISPLAY=:99
bus=$(su tester -c "dbus-daemon --session --fork --print-address")
env_="DISPLAY=:99 GDK_BACKEND=x11 XDG_RUNTIME_DIR=$work/runtime DBUS_SESSION_BUS_ADDRESS=$bus"
env_="$env_ LIBGL_ALWAYS_SOFTWARE=1 GSK_RENDERER=cairo WEBKIT_DISABLE_COMPOSITING_MODE=1"
env_="$env_ WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1 GPC_VERBOSE=1"
as_tester() { su tester -c "cd /tmp && env $env_ $*"; }
su tester -c "cd /tmp && DBUS_SESSION_BUS_ADDRESS=$bus python3 $work/notifications.py" > notify.log 2>&1 &
# The browser for the "sign in with the web browser" case only records its URL.
su tester -c "mkdir -p ~/.local/share/applications ~/.config && \
    printf '[Desktop Entry]\nType=Application\nName=Recorder\nExec=sh -c \"echo %%u > $work/runtime/url\" sh %%u\nMimeType=x-scheme-handler/http;\n' \
        > ~/.local/share/applications/recorder.desktop && \
    printf '[Default Applications]\nx-scheme-handler/http=recorder.desktop\n' > ~/.config/mimeapps.list"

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
until_() { # seconds, command...
    for _ in $(seq 1 $(($1 * 10))); do
        "${@:2}" && return 0
        sleep 0.1
    done
    return 1
}
logged() { grep -q -- "$1" gateway.log; }
count() { grep -c -- "$1" gateway.log; }
notified() { grep -q -- "$1" notify.log; }
vpn_up() { ip -4 -o addr show | grep -q ' 10\.9\.8\.7/'; }
vpn_down() { ! vpn_up; }
pings() { ping -c 2 -W 2 10.9.8.1 > ping.log 2>&1; }
running() { pgrep -u tester -x gpc > /dev/null; }
stopped() { ! running; }
window() { xdotool search --onlyvisible --name "^${1:-GPC}\$" 2>/dev/null | head -1; }
shown() { [ -n "$(window "${1:-GPC}")" ]; }
hidden() { ! shown "${1:-GPC}"; }
focus() { xdotool windowfocus "$(window "${1:-GPC}")" 2>/dev/null; true; }
text() { xdotool type --delay 20 "$1"; }
key() { xdotool key "$1"; }
click() { xdotool mousemove "$1" "$2" click 1; }
shot() { [ -n "$shots" ] && import -window root "$shots/$1.png"; true; }
start_gateway() {
    pkill -f "$work/fake_gateway.py"
    sleep 0.3
    python3 "$work/fake_gateway.py" --listen "$address" --cert gateway.pem --key gateway.key \
        --idp-cert provider.pem --idp-key provider.key "$@" > gateway.log 2>&1 &
    until_ 10 logged LISTENING
}
settings() { # extra settings lines
    su tester -c "mkdir -p ~/.config/gpc && \
        printf '[connection]\nserver=$server\n$1' > ~/.config/gpc/settings.ini"
}
start_app() {
    pkill -u tester -x gpc
    until_ 5 stopped
    as_tester "$work/gpc" > app.log 2>&1 &
    until_ 20 shown
    sleep 1
    focus
}
password() { # after the prelogin: fill in the dialog (user name already known)
    until_ 20 logged /prelogin.esp
    sleep 1.5
    text secret123
    key Return
}

echo "== password and second factor"
start_gateway --challenge
settings 'portal=false\n'
start_app
key Return # connect to the saved server
until_ 20 logged /prelogin.esp
sleep 1.5
shot password-dialog
text alice
key Tab
text secret123
key Return
until_ 20 logged /login.esp
sleep 1.5
shot second-factor
text 246810
key Return
check "connects after a second factor" until_ 30 vpn_up
check "pings cross the tunnel" pings
sleep 1
shot connected

echo "== closing the window keeps the VPN"
key ctrl+w
check "the window is hidden" until_ 10 hidden
check "the app keeps running, with the VPN up" bash -c "pgrep -u tester -x gpc > /dev/null"
check "and says so in a notification" until_ 10 notified "VPN stays connected"
as_tester "$work/gpc" > /dev/null 2>&1
check "opening the app again shows the window" until_ 10 shown
sleep 1
focus
click 258 472 # Disconnect
check "Disconnect ends the VPN" until_ 20 vpn_down
check "and logs out" until_ 10 logged /logout.esp

echo "== portal: choosing a gateway, then a drop"
start_gateway
settings 'portal=true\nusername=alice\n'
start_app
key Return
password
until_ 20 logged /global-protect/getconfig.esp
sleep 1.5
shot gateway-chooser
key Return # the portal's best
check "connects to the chosen gateway" until_ 30 vpn_up
pkill -USR1 -f "$work/fake_gateway.py"
check "a dropped tunnel is noticed" until_ 20 vpn_down
check "and announced" until_ 10 notified "VPN disconnected"
sleep 1
shot dropped

echo "== SAML in the app's own window"
start_gateway --saml redirect
settings 'portal=false\n'
start_app
key Return
check "the sign-in window opens" until_ 30 logged "IDP GET /sso"
sleep 2
shot sign-in
focus "Sign in"
text carol
key Tab
text secret123
key Return
until_ 10 logged "IDP POST /login"
sleep 1.5
text 246810
key Return
check "SAML sign-in connects" until_ 30 vpn_up
check "and the sign-in window closes" until_ 10 hidden "Sign in"
focus
key ctrl+q
check "Quit disconnects first" until_ 20 vpn_down
check "then exits" until_ 10 stopped
check "having logged out" logged /logout.esp

echo "== cancelling"
start_gateway --saml redirect
settings 'portal=false\n'
start_app
key Return
until_ 30 logged "IDP GET /sso"
sleep 1.5
focus "Sign in"
key ctrl+w
check "closing the sign-in window cancels" until_ 10 hidden "Sign in"
sleep 1
check "without signing in" test "$(count /login.esp)" -eq 0
check "and the app stays open" shown

start_gateway
settings 'portal=false\n'
start_app
key Return
until_ 20 logged /prelogin.esp
sleep 1.5
key Escape # the password dialog
sleep 2
check "cancelling the password dialog sends nothing" test "$(count /login.esp)" -eq 0

start_gateway
pkill -USR2 -f "$work/fake_gateway.py" # never answer the tunnel request
settings 'portal=false\nusername=alice\n'
start_app
key Return
password
check "waits on a tunnel that does not answer" until_ 30 logged "TUNNEL stalled"
sleep 1
shot connecting
click 258 429 # Cancel
check "Cancel gives up and logs out" until_ 20 logged /logout.esp
check "leaving no VPN connection behind" \
    bash -c "sleep 1; ! nmcli -t -f NAME connection show --active | grep -q GPC"

echo "== sign-in in the web browser"
start_gateway --saml redirect --saml-result link
settings 'portal=false\nuse-browser=true\n'
rm -f "$work/runtime/url"
start_app
key Return
check "the browser is opened on the sign-in page" until_ 20 test -s "$work/runtime/url"
sleep 1
shot browser-wait
link=$(python3 - "$(cat "$work/runtime/url")" <<'EOF'
# What the browser would do: follow to the provider, sign in, reach the link.
import re, ssl, sys, urllib.error, urllib.parse, urllib.request
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None
try:
    urllib.request.build_opener(Stay).open(sys.argv[1])
except urllib.error.HTTPError as redirect:
    provider = redirect.headers["Location"]
def post(url, **fields):
    return urllib.request.urlopen(url, urllib.parse.urlencode(fields).encode()).read().decode()
base = provider.split("/sso")[0]
urllib.request.urlopen(provider).read()
post(base + "/login", username="carol", password="secret123")
page = post(base + "/mfa", user="carol", code="246810")
final = post(re.search(r'action="([^"]+)"', page).group(1), SAMLResponse="carol")
print(re.search(r'href="(globalprotectcallback:[^"]+)"', final).group(1))
EOF
)
as_tester "$work/gpc '$link'" > /dev/null 2>&1 # as the URI handler would
check "the link handed to the app signs in" until_ 30 vpn_up
pkill -TERM -u tester -x gpc
check "ending the session disconnects" until_ 20 vpn_down
check "and exits after logging out" until_ 10 stopped

check "no GLib or GTK critical warnings" \
    bash -c "! grep -E 'CRITICAL|ERROR \*\*' app.log"
echo "$passed passed, $failed failed"
if [ "$failed" -ne 0 ]; then
    for f in app.log gateway.log notify.log nm.log; do
        echo "---- $f"
        tail -30 "$f"
    done
    exit 1
fi
