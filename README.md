# gpc-cpp

A GlobalProtect client core in C++: portal and gateway sign-in (password,
second factor, or SAML through your browser), the tunnel configuration and the
session around it. It has no tunnel data plane yet, and it has **not been
tested against a real GlobalProtect deployment** (see "Notes & limitations").

```sh
# Portal, password; a second factor is asked for if the server wants one.
gpclient --portal vpn.example.com --user alice --password-on-stdin --no-tunnel
# SAML sign-in in your browser.
gpclient --portal vpn.example.com --browser-auth --no-tunnel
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
cmake -B build -G Ninja            # requires: g++ >= 11, OpenSSL dev, libcurl dev
ninja -C build
ctest --test-dir build --output-on-failure
./build/gp_auth_demo               # end-to-end browser-auth flow simulation
./build/gpclient --help            # the end-to-end client (Wave H)
```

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
             client flow)
src/         implementation + internal POSIX socket helpers (net_common.*)
tests/       one binary per area + tiny assertion framework (test_framework.h)
examples/    gp_auth_demo — wires the whole flow together
apps/        gpclient — end-to-end client binary (Wave H)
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
- Not implemented: client certificates, HIP report submission (the client says
  so when the gateway asks for one), and SAML for servers that do not allow
  sign-in through the default browser (that needs an embedded web view).
- No tunnel data-plane backend is compiled in this build. Upstream
  libopenconnect already speaks GlobalProtect; the reference project
  (`yuezk/GlobalProtect-openconnect`, public) layers seven small patches on
  top (app/OS version knobs, HIP-script arguments, session-metadata getters —
  see `implementation.plan.md` §5.2). Building and wrapping that patched
  library is deferred work, not a missing dependency. Until then `gpclient`
  refuses to start, before sending any credential, unless `--no-tunnel` is
  given; with it, the client signs in, fetches the tunnel configuration and
  watches the session. A
  production build injects a `TunnelTransport` implementation (see the tunnel
  layer section) — the security policy around it is fully implemented and
  tested either way.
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

The security-relevant surface of the GlobalProtect tunnel data plane, decoupled
from the actual backend. Upstream libopenconnect already speaks GlobalProtect;
the reference project runs it with seven small public patches (see
`implementation.plan.md` §5.2). This module therefore implements and
unit-tests everything that is security-relevant **independent** of the
backend:

- **Endpoint validation** (`validate_tunnel_config`): https required (http only
  for `127.0.0.1` test servers), no embedded credentials, no control
  characters, proto must be `ipsec` or `dtls`. All failures are closed.
- **The session cookie** handed to `TunnelTransport::connect` is the
  `authcookie=…&portal=…&user=…` string libopenconnect accepts, so a backend
  can pass it straight to `openconnect_set_cookie`.
- **`CertPolicyCallback`** — the tunnel-level fix for finding C-1. A backend
  MUST route every presented certificate through it (the exact function a fixed
  OpenConnect `validate_peer_cert()` would call). The old shim returned "accept"
  unconditionally; here the full `SecurityOptions` policy applies — strict by
  default, optional pinning, audited opt-in — and every decision is recorded in
  an audit trail (`TunnelClient::cert_decisions()`). A backend that cannot
  enforce this is simply not built in, never silently weakened.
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

**Scope boundaries.** The production backend wraps (patched) libopenconnect and
implements `TunnelTransport`; it is an integration seam, compiled in only when
the library is available. Tests inject fakes, so the whole policy layer is
exercised without any tunnel dependency: `test_tunnel_client` covers endpoint
validation, metadata parsing (both expires attribute variants, DOCTYPE/size
rejection, missing-attribute safety), cert-callback strict/pin/opt-in behavior,
and client connect/reject/double-connect/RAII/concurrency.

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
  +-- SAML:              --browser-auth (see below)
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
tunnel                   TunnelClient: cert policy on every presented cert
  |                      (no backend in this build: refused before any
  |                      credential is sent, unless --no-tunnel)
  v
session                  checked every --check-interval-s until Ctrl-C, then
                         logged out
```

A session that was opened is also logged out when a later step fails.

SAML sign-in (`--browser-auth`):

```
prelogin                 the server gives a URL (REDIRECT) or a form (POST)
  |
  +-> start CallbackListener   127.0.0.1, one-shot token path (H-1)
  +-> start AuthServer         one-shot local page that redirects to the URL, or
  |                            submits the form (rebuilt and escaped, H-2)
  +-> [optional] --gui-program GUI host; its URL is delivered on stdin (H-3)
  |
  v
you sign in              the browser ends at a globalprotectcallback: link
  |
  v
the link reaches gpclient: paste it into the terminal (not echoed), or POST it
to the callback URL (wrong path -> 404, no payload -> 405, neither consuming
the one-shot)
```

No handler for the `globalprotectcallback:` scheme is installed, so the browser
cannot pass the link on by itself. Sign-in through the default browser also has
to be allowed by the server's configuration; `gpclient` says when the server
does not advertise it.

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

**Scope boundaries.** `gpclient` signs in, fetches the tunnel configuration and
watches the session; it does not implement the IPsec/DTLS data plane (see the
tunnel layer section for the seam). The tests run against a fake portal and
gateway on loopback (`tests/gp_test_server.h`).
