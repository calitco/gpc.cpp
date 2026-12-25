# gpc-cpp

A GlobalProtect client in C++ for Linux: a GNOME app (`gpc`) and a command-line
client (`gpclient`). Portal and gateway sign-in (password, second factor, or
SAML), then the VPN itself, through NetworkManager or libopenconnect. It has **not been tested against a real
GlobalProtect deployment** (see "Notes & limitations").

```sh
# Portal, password; a second factor is asked for if the server wants one.
# Runs as you: NetworkManager brings up the VPN.
gpclient --portal vpn.example.com --user alice --password-on-stdin
# SAML sign-in in a window of its own, or in your browser.
gpclient --portal vpn.example.com --embedded-login
gpclient --portal vpn.example.com --browser-auth
# As root, libopenconnect brings it up instead.
sudo gpclient --portal vpn.example.com --user alice --password-on-stdin
```

## Opt-in switches (all lenient behavior is OFF by default)

| Switch | Effect | Default |
|---|---|---|
| `--ignore-tls-errors` | Accept gateway certs that fail validation (tunnel + HTTP client). Every such acceptance is logged with the failure reason. | off |
| `--pin-cert <sha256-hex>` | Require the gateway leaf cert to match this fingerprint *in addition to* chain validation. | unset |
| `--ca-bundle <path>` | Verify against this PEM bundle instead of system paths (fail closed if unreadable). | unset |
| `--allow-remote-callback` | Permit the auth page server to bind a non-loopback address. | off |
| `--allow-redirect-host <host>` | Add host to the redirect allowlist (repeatable); the SAML sign-in URL must be on it. | empty (any http/https host) |
| `--max-callback-payload <bytes>` | Callback payload cap (default 1 MiB). | 1048576 |
| `--callback-timeout-ms <ms>` | Overall callback deadline (default 300000). | 300000 |
| `--http-connect-timeout-s` / `--http-total-timeout-s` | HTTP timeouts (defaults 10/60 s). | 10 / 60 |
| `--max-http-response <bytes>` | HTTP response cap (default 16 MiB). | 16777216 |
| `--allow-insecure-key-file` | Accept a service key file with group/other permission bits. | off |
| `--check-crl` | **Strictening** (not leniency): require a valid, unexpired CRL for every non-root certificate in the chain; chains without one fail closed. | off |
| `--crl-bundle <path>` | Load CRLs from this PEM file for `--check-crl` (otherwise only CRLs already in the trust store are used). | unset |

Numeric values must be positive: 0 and negative values are refused, so a
limit cannot be switched off. `gpclient` also refuses arguments it does not
know, so a mistyped switch cannot silently drop a protection.

The last two rows *strengthen* validation; they are listed here because they
are likewise opt-in and off by default. There is deliberately **no** switch to
disable the callback/auth-server token,
the payload caps, the timeouts, or log redaction: those are not "lenient
behavior", they are the baseline.

`SecurityOptions::describe_policy()` returns a human-readable list of every
non-default setting; call it at startup and log the result so any weakening
is visible in the audit trail (the demo does this).

## Build & test

```sh
# Fedora. The last two lines are optional: the tunnel backends, then the
# app and sign-in window (gpc, gpc-login).
sudo dnf install gcc-c++ cmake ninja-build openssl-devel libcurl-devel \
    openconnect-devel NetworkManager-libnm-devel vpnc-script \
    gtk4-devel libadwaita-devel webkitgtk6.0-devel
cmake -B build -G Ninja            # prints which backends it found
ninja -C build
ctest --test-dir build --output-on-failure
./build/gp_auth_demo               # end-to-end browser-auth flow simulation
./build/gpclient --help            # the end-to-end client (Wave H)
```

`-DGPC_OPENCONNECT=ON`, `-DGPC_NETWORKMANAGER=ON` and `-DGPC_DESKTOP=ON` fail
the configuration when a library is missing instead of leaving that part out.
The tunnel and sign-in window tests, which need a disposable container, are in
`tests/integration/`.

## Formatting

Style is defined in `.clang-format` (Google-based, 4-space indent, 100-column
limit). Apply it across the tree with:

```sh
clang-format -i apps/*.cpp examples/*.cpp include/gp/*.h src/*.{cpp,h} tests/*.{cpp,h}
```

Check without writing: `clang-format -n` on the same glob. Tested with
clang-format 23 (the config uses the `UseTab` key, which older releases call
`UseTabForIndent`).

## Layout

```
include/gp/  public headers (options, cert policy, auth server, callback
             listener, secrets, service key, http client, cookie store,
             html utils, ws, aead, json/xml parsers, service daemon,
             GlobalProtect wire formats, gateway client, tunnel client,
             tunnel backends, client flow)
src/         implementation + internal POSIX socket helpers (net_common.*)
tests/       one binary per area + tiny assertion framework (test_framework.h)
examples/    gp_auth_demo — wires the whole flow together
apps/        gpclient — end-to-end client binary (Wave H)
             gpc, gpc-login — the GNOME app and sign-in window (src/desktop/)
```

## Notes & limitations

- The cert policy is exercised against in-memory generated certificates
  (RSA-2048; this machine's OpenSSL build has a broken EC keygen path, which
  is why the test factory avoids it). CRL checking **is** implemented
  (`--check-crl` enables `X509_V_FLAG_CRL_CHECK`; see the tunnel layer
  section); because the same OpenSSL build also has a broken
  `X509_CRL_sign`, the CRL test helper builds its test CRLs with a manual
  DER construction. OCSP checking remains out of scope.
- The GlobalProtect protocol is not published. The formats here follow what
  OpenConnect and GlobalProtect-openconnect send and accept, and the client has
  been run against OpenConnect's fake GlobalProtect server. It has not been run
  against a real portal or gateway.
- Not implemented: client certificates and HIP report submission (the client
  says so when the gateway asks for one; a gateway that enforces it may
  restrict access).
- The sign-in window is WebKitGTK; security keys (WebAuthn) may not work in it.
  Use `--browser-auth` for those, if the server allows the default browser.
- The tunnel is OpenConnect's (libopenconnect, or NetworkManager's OpenConnect
  plugin). A build with neither backend can only sign in (`--no-tunnel`).
- `gp::http::HttpClient` uses libcurl easy handles per call; a pooled/multi
  interface can be added without changing the security properties (timeouts,
  caps, and TLS verification are configured per handle).

## Local service daemon (`gp::service::ServiceDaemon`)

The loopback WS/AEAD service that `gpservice` exposed in the Rust client is
implemented as part of this core:

- Binds **127.0.0.1 only** — there is no configuration path to any other
  address; port 0 = ephemeral, actual port reported via `port()`.
- `GET /health` → `200 {"status":"ok"}` (plain HTTP liveness check).
- `GET /ws` → RFC 6455 upgrade: validates `Sec-WebSocket-Key`, replies with
  the correct `Sec-WebSocket-Accept`; missing/invalid headers → 400.
- Every WS message is AEAD-sealed: `12-byte nonce || ciphertext || 16-byte
  tag` (ChaCha20-Poly1305, key from `ServiceKey`). Replies are sealed the
  same way with a fresh random nonce. A message that fails authentication
  ends the session with no reply (fail closed).
- Caps: concurrent connections, an absolute per-connection lifetime, max
  message size (enforced while frames are reassembled; oversized → Close 1009
  + disconnect), 16 MiB frame cap.
- `<dir>/gpservice.lock` holds `pid:port`, written 0600 with post-write mode
  verification (L-2) and removed on clean shutdown.

**Scope boundaries.** The daemon acknowledges commands (`health`,
`install_gui`) and echoes only JSON-escaped, safe data — client-supplied
strings are escaped before being embedded in replies. It performs **no real
GUI install side effects** (proprietary payload handling stays out of scope)
and has **no tunnel data plane**. The gateway API client it pairs with is
implemented below (`gp::gateway::GatewayClient`).

## Portal and gateway client (`gp::gateway::GatewayClient`)

One object talks to one server, which is a portal or a gateway, over the
existing `HttpClient` (timeouts, size caps and TLS policy apply). The wire
formats are pure functions in `gp::protocol`.

| Step | Request (POST) | Result |
|---|---|---|
| `prelogin` | `{global-protect,ssl-vpn}/prelogin.esp` | password or SAML sign-in |
| `portal_config` | `global-protect/getconfig.esp` | gateway list, portal cookies |
| `login` | `ssl-vpn/login.esp` | the authentication cookie |
| `connect` | `ssl-vpn/getconfig.esp` | assigned address, tunnel URL |
| `check_session` | `ssl-vpn/hipreportcheck.esp` | whether the cookie still works |
| `logout` | `ssl-vpn/logout.esp` | the cookie is invalidated |

- **Second factor:** `portal_config` and `login` can answer with a challenge,
  which servers send as XML, as JavaScript, or as JavaScript inside HTML. All
  three are read.
- **Lenient where servers are:** replies are parsed with the XML parser's
  recovery mode (bare `&`, misnamed closing tags). DOCTYPE is still rejected,
  and the size and depth limits still apply.
- **Refusals:** HTTP 512 is a wrong password or a dead cookie. A refused cookie
  marks the session as expired; other failures are reported and retried.

Security properties:

- https is required; plain http is accepted for loopback test servers only.
- Requests that carry a password or cookie never follow a redirect. `prelogin`
  follows redirects on the same origin only.
- Secrets appear only in request bodies: not in URLs, traces or error strings.
  Server messages are stripped of control characters, capped, and have the
  secrets masked before they are quoted.
- Gateway addresses listed by a portal must be a plain `host[:port]`.
- HTTP cookies last one run: each sign-in starts a new HTTP session, and logout
  empties the jar.
- Set-Cookie values are parsed per RFC 6265 (Domain/Path/Expires/Max-Age/
  Secure/HttpOnly, host-only default) and control characters in names/values
  are rejected, so re-emitted `Cookie:` headers cannot inject other headers.
- A cookie's `Domain` must cover the host that set it. Expired cookies delete
  the stored one. The jar defaults to `$XDG_RUNTIME_DIR/gpclient/cookies`
  (per user, cleared at logout), and a directory owned by another user is
  refused.

## Tunnel layer (`gp::tunnel`)

`TunnelClient` applies the security policy around a `TunnelTransport`. There are
two, chosen with `--tunnel` (`gp/tunnel_backends.h`):

| Backend | Used by default | How |
|---|---|---|
| `openconnect` | when run as root | libopenconnect in the client; `vpnc-script` sets up routes and DNS |
| `networkmanager` | otherwise | NetworkManager's OpenConnect plugin, which runs openconnect as its own user |

With NetworkManager nothing in this program runs with privileges, and the VPN
appears in the desktop's network menu; switching it off there ends the client's
session too. The connection is volatile and tied to the client, so it goes away
when the client does. While it is up, NetworkManager holds the cookie in a
root-only file under `/run` (memory).

The policy around either backend:

- **Endpoint validation** (`validate_tunnel_config`): https required (http only
  for `127.0.0.1` test servers), no embedded credentials, no control
  characters, proto must be `ipsec` or `dtls`. All failures are closed.
- **The session cookie** handed to `TunnelTransport::connect` is the
  `authcookie=…&portal=…&user=…` string libopenconnect accepts.
- **`CertPolicyCallback`** — the tunnel-level fix for finding C-1: the full
  `SecurityOptions` policy (strict by default, pinning, audited opt-in), with
  every decision recorded (`TunnelClient::cert_decisions()`). libopenconnect is
  told to trust no certificate on its own, so each one goes through it;
  NetworkManager's openconnect is pinned to the key of a certificate that passed
  it.
- **`SessionMetadata`** — a safe C++ port of the reference project's patch 0005
  (user / user-expires extraction). The audit flagged an apparent
  uninitialized-read there (verified non-issue); the port keeps that property
  explicit: the expires field is only read when at least one of the two
  attribute lookups succeeded, and parsing goes through the strict XML parser
  (DOCTYPE rejected ⇒ no XXE, size/depth capped). A malformed metadata document
  surfaces via `metadata_error()` without failing the connect.
- **CRL checking**: with `--check-crl`, the verifier sets
  `X509_V_FLAG_CRL_CHECK` so every non-root certificate in the chain needs a
  valid, unexpired CRL (loaded from `--crl-bundle` when given); chains without
  one fail closed. This applies to tunnel TLS via the same verifier the
  callback uses.

Unit tests use fake transports: `test_tunnel_client` covers endpoint validation,
metadata parsing, the certificate callback and the client's state, and
`test_client_flow` what happens when a tunnel fails or drops.
`tests/integration/` drives the real backends end to end.

## GNOME app (`gpc`)

A GTK 4 / libadwaita app over `ClientFlow`, through `SessionController` (which
runs a session on its own thread and has no toolkit code).

- Enter a portal or gateway; the app asks the server how to sign in, then asks
  you for what it needs: password and second factor in dialogs, a portal's
  gateway from a list, SAML in its own sign-in window (or your browser, whose
  `globalprotectcallback:` link it can receive or you can paste).
- Shows the gateway, user, VPN address and when the session expires, and sends a
  notification when the tunnel drops or the session expires.
- Closing the window while connected keeps the VPN up in the background; open
  the app again to see or end it. No system tray is needed.
- Runs as you, never as root: NetworkManager brings up the VPN. It trusts the
  system's certificate authorities only (use `gpclient` for `--ca-bundle` or
  `--pin-cert`).
- Settings are kept in `~/.config/gpc/settings.ini`; never a password or cookie.
  `GPC_VERBOSE=1` traces to stderr.

GNOME shows the app's notifications, and can hand it `globalprotectcallback:`
links, once its desktop entry is installed (`cmake --install`, or the package).

## End-to-end client flow (`gp::client`) and `gpclient`

The complete gpclient flow as a library (`ClientFlow`) plus the
`apps/gpclient` binary. It composes every layer above: posture → sign-in →
tunnel policy → session.

```
gpclient (--portal <host> | --gateway <host>)
  |
  v
posture check            optional external program; non-zero exit stops the
  |                      flow BEFORE any credential or session traffic
  v
prelogin                 how does this server want you to sign in?
  |
  +-- password:          --password-on-stdin or --credentials-file; a second
  |                      factor is asked for on stdin
  +-- SAML:              --embedded-login or --browser-auth (see below)
  |
  v
[--portal only]          portal getconfig -> gateway list; the best-ranked one
  |                      is used, or --portal-gateway <name|address>
  v
gateway login            authentication cookie (portal cookies are handed on,
  |                      so the gateway need not ask again)
  v
tunnel configuration     assigned address and tunnel URL
  |
  v
tunnel                   TunnelClient: cert policy, then libopenconnect or
  |                      NetworkManager (if neither can be used, refused before
  |                      any credential is sent, unless --no-tunnel)
  v
session                  checked every --check-interval-s until Ctrl-C or the
                         tunnel drops, then disconnected and logged out
```

A session that was opened is also logged out when a later step fails.

### SAML sign-in

```
prelogin                 the server gives a URL (REDIRECT) or a form (POST)
  |
  +-> start CallbackListener   127.0.0.1, one-shot token path (H-1)
  +-> start AuthServer         one-shot local page that redirects to the URL, or
  |                            submits the form (rebuilt and escaped, H-2)
  v
--embedded-login         gpc-login shows that page and returns the result
--browser-auth           you open it in your browser and paste the link it ends
                         with (not echoed), or POST it to the callback URL
                         (wrong path -> 404, no payload -> 405, neither
                         consuming the one-shot)
```

**The sign-in window** (`gpc-login`, also usable through `--login-window
<path>`) shows the provider's host in its title bar and takes the result only
from the server being signed into (same https host and port): from its
`saml-*`/`prelogin-cookie` response headers, the same tags in its page, or a
`globalprotectcallback:` redirect. The provider's pages get the system's TLS
checks; the server's certificate is also held to `--ca-bundle`, `--pin-cert` and
`--check-crl`. Nothing is stored unless `--remember-login` is given (then the
provider's cookies, under `~/.local/share/gpc`). Closing the window cancels the
sign-in. It does not run as root; NetworkManager lets the client run as you.
`--gui-program` is the older hook that only receives the page's URL.

**Your own browser** (`--browser-auth`) only works when the server allows
sign-in through the default browser (`gpclient` says when it does not advertise
it), and no handler for the `globalprotectcallback:` scheme is installed yet, so
the link has to be pasted.

Security properties:

- Credentials come from stdin or a 0600 file, **never argv** (H-3). Terminal
  echo is off while a password, code or link is typed or pasted.
- The browser-auth branch reuses the hardened one-shot callback listener and
  auth page server; `--allow-redirect-host` limits where it may send you.
- The first Ctrl-C or SIGTERM cancels cleanly, including the browser wait; a
  second one kills the process.
- Posture failure is fail-closed before any gateway traffic.
- No static state: `ClientFlow` owns everything, so concurrent flows are safe.
- `--verbose` (or `-v`) traces the whole process to stderr — stage transitions,
  every request (path, status, byte count), cookie names, certificate
  decisions, session checks. Trace lines are **metadata only** (M-3): never
  credentials, cookie values, query strings or sign-in links.

**Scope boundaries.** The tunnel protocol itself is OpenConnect's. The unit
tests run against a fake portal and gateway on loopback
(`tests/gp_test_server.h`).
