// Client for one GlobalProtect server, which is a portal ("global-protect") or
// a gateway ("ssl-vpn"):
//
//   prelogin      {global-protect,ssl-vpn}/prelogin.esp   how to sign in
//   portal_config global-protect/getconfig.esp            the gateway list
//   login         ssl-vpn/login.esp                       authentication cookie
//   connect       ssl-vpn/getconfig.esp                   tunnel configuration
//   check_session ssl-vpn/hipreportcheck.esp              is it still valid?
//   logout        ssl-vpn/logout.esp                      invalidate the cookie
//
// The wire formats are in gp::protocol.
//
// Security properties:
//  - Every request goes through gp::http::HttpClient, so mandatory timeouts,
//    response size caps and the TLS policy apply.
//  - https is required; plain http is allowed for loopback test servers only.
//  - Requests that carry a secret never follow a redirect. prelogin, which
//    carries none, follows redirects on the same origin only.
//  - Secrets appear only in request bodies: never in URLs, traces or error
//    strings. Server messages are sanitized before they are quoted.
//
// Scope: this authenticates and fetches the tunnel configuration. It has no
// tunnel data plane and does not submit HIP reports.
#pragma once

#include <memory>
#include <string>

#include "gp/cookie_store.h"
#include "gp/gp_protocol.h"
#include "gp/http_client.h"
#include "gp/security_options.h"

namespace gp::gateway {

struct GatewayConfig {
    // The server's host name, as the user gave it.
    std::string gateway_host;
    // Origin used for requests: "https://vpn.example.com" (no trailing slash).
    std::string base_url;
    int max_redirects = 5;  // prelogin only
    // Machine name reported to the server; empty means this host's name.
    std::string computer;
};

// What a login request presents.
struct Credential {
    std::string username;
    // "passwd" for a password or one-time code. After a SAML sign-in:
    // "prelogin-cookie", "portal-userauthcookie" or "token".
    std::string secret_field = "passwd";
    std::string secret;
    // Handed out by the portal so that the gateway need not ask again.
    std::string portal_userauthcookie;
    std::string portal_prelogonuserauthcookie;
    // From the challenge being answered.
    std::string input_str;
};

// A request for a second factor.
struct Challenge {
    std::string prompt;  // sanitized server text
    std::string input_str;
};

enum class LoginStatus { Accepted, Challenge, Rejected, Failed };

// How the caller would carry out a SAML sign-in, which prelogin advertises.
enum class SignInStyle {
    Password,  // none: password logins only
    Browser,   // the user's browser, ending in a callback link
    Window,    // a web view of the caller's own
};

class GatewayClient {
   public:
    // Opens (or creates) the cookie store at `cookie_dir`. Fails if the store
    // cannot be opened with enforced permissions.
    static std::unique_ptr<GatewayClient> create(const SecurityOptions& opts,
                                                 const GatewayConfig& cfg,
                                                 const std::string& cookie_dir,
                                                 std::string* err = nullptr);

    // How the server wants a sign-in, given how the caller can carry one out.
    bool prelogin(protocol::Interface which, SignInStyle style, protocol::Prelogin* out,
                  std::string* err = nullptr);

    // Portal login. On Challenge, *challenge says what to ask; answer by
    // calling again with its input_str and the answer as the secret.
    LoginStatus portal_config(const Credential& cred, protocol::PortalConfig* out,
                              Challenge* challenge, std::string* err = nullptr);

    // Gateway login, with the same challenge convention.
    LoginStatus login(const Credential& cred, Challenge* challenge, std::string* err = nullptr);

    // Requires login(). `app_version` is what the portal reported, if anything.
    bool connect(const std::string& app_version = "", std::string* err = nullptr);

    // Requires connect(). The request GlobalProtect clients make periodically.
    // Fails with session_expired() set once the cookie is no longer accepted.
    bool check_session(std::string* err = nullptr);

    // Invalidates the cookie, and ends the HTTP session. A no-op unless logged in.
    bool logout(std::string* err = nullptr);

    // Drop the server's HTTP cookies. A new sign-in should not carry on an
    // earlier run's HTTP session, which may be in the middle of something (a
    // half-answered challenge, say).
    void forget_cookies() { store_.clear(); }

    bool logged_in() const { return !cookie_.authcookie.empty(); }
    bool session_expired() const { return session_expired_; }
    // Set by check_session(): the gateway wants a HIP report.
    bool hip_report_needed() const { return hip_report_needed_; }
    const protocol::AuthCookie& auth_cookie() const { return cookie_; }
    const protocol::TunnelSettings& tunnel_settings() const { return tunnel_; }
    // Set by connect(): the gateway's SSL tunnel URL.
    const std::string& tunnel_endpoint() const { return tunnel_endpoint_; }
    const GatewayConfig& config() const { return cfg_; }
    const cookies::Store& store() const { return store_; }

   private:
    GatewayClient(SecurityOptions opts, GatewayConfig cfg, cookies::Store store);

    // POST to an absolute URL on this origin, without following redirects.
    // Ingests cookies. On transport failure the response has ok == false.
    http::HttpResponse post(http::HttpClient& http, const std::string& url,
                            const protocol::Fields& fields);
    LoginStatus sign_in(const char* what, const std::string& path, const Credential& cred,
                        protocol::Reply* reply, Challenge* challenge, std::string* err);
    // A request that only a valid cookie gets an answer to.
    bool authenticated_request(const char* what, const std::string& path,
                               const protocol::Fields& fields, protocol::Reply* reply,
                               std::string* err);

    // Resolve a Location header value to an absolute URL on our origin.
    bool resolve_location(const std::string& location, std::string* out, std::string* err) const;

    SecurityOptions opts_;
    GatewayConfig cfg_;
    http::HttpClient http_;
    cookies::Store store_;
    protocol::AuthCookie cookie_;
    protocol::TunnelSettings tunnel_;
    std::string tunnel_endpoint_;
    bool session_expired_ = false;
    bool hip_report_needed_ = false;
};

}  // namespace gp::gateway
