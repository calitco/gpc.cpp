# Tunnel integration tests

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
