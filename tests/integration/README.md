# Integration tests

## Tunnel

`tunnel_test.sh` brings up a real VPN through both tunnel backends against
`fake_gateway.py`, and checks the interface, routes, DNS and pings through the
tunnel, then disconnecting, a dropped session, cancelling a stalled connect, a
VPN switched off in NetworkManager, a killed client and the certificate policy.

It changes DNS settings and runs its own NetworkManager, so it only runs inside
a disposable container. With rootless Podman, from the repository root:

```sh
podman build -t gpc-integration -f tests/integration/Containerfile tests/integration
podman run --rm --device /dev/net/tun --security-opt label=disable \
    --cap-add=NET_ADMIN,NET_RAW,NET_BIND_SERVICE,SETPCAP \
    -v "$PWD":/src:ro gpc-integration \
    sh -c 'cmake -S /src -B /tmp/build -G Ninja && ninja -C /tmp/build &&
           /src/tests/integration/tunnel_test.sh /tmp/build'
```

The capabilities apply inside the container's own user and network namespaces;
the host's network is not touched. `label=disable` lets SELinux pass the TUN
device through.

The fake gateway only speaks the SSL tunnel: it sends no ESP keys, so ESP is not
covered.

## Sign-in window

`desktop_test.sh` runs `gpc-login` under Xvfb against the fake gateway and its
identity provider: a password and second factor typed into the window, both
SAML bindings, the three ways a result can come back, spoofed result headers
from the provider, closing the window, a refused certificate, and whether web
data is kept. It adds a user and a trusted CA, so it too needs a container:

```sh
mkdir -p /tmp/shots
podman run --rm --security-opt label=disable -v "$PWD":/src:ro -v /tmp/shots:/shots gpc-integration \
    sh -c 'cmake -S /src -B /tmp/build -G Ninja && ninja -C /tmp/build &&
           /src/tests/integration/desktop_test.sh /tmp/build /shots'
```

(`shots` is optional and receives screenshots.) WebKit's own sandbox cannot
start inside a container, so the test turns it off; a real installation keeps it.

## GNOME app

`app_test.sh` drives `gpc` under Xvfb as an ordinary user, with NetworkManager:
password and second factor, a portal's gateway list, SAML in the app's window
and in a (recorded) browser, background operation, dropped tunnels, cancelling,
quitting and ending the session. It clicks by position.

```sh
mkdir -p /tmp/shots
podman run --rm --device /dev/net/tun --security-opt label=disable \
    --cap-add=NET_ADMIN,NET_RAW,NET_BIND_SERVICE,SETPCAP \
    -v "$PWD":/src:ro -v /tmp/shots:/shots gpc-integration \
    sh -c 'cmake -S /src -B /tmp/build -G Ninja && ninja -C /tmp/build &&
           /src/tests/integration/app_test.sh /tmp/build /shots'
```
