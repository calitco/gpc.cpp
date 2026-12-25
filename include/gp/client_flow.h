// End-to-end client orchestration (Wave H) — the gpclient flow as a library:
//
//   posture check -> prelogin -> sign in (password, or SAML through the
//   browser) -> [portal: gateway list, then gateway login] -> tunnel
//   configuration -> tunnel (gp::tunnel::TunnelClient with an injected
//   transport) -> periodic session check -> logout.
//
// Security properties:
//  - Secrets come from stdin, a 0600 file or the sign-in link, NEVER argv (H-3);
//    they are never copied into error strings.
//  - The browser branch uses the one-shot token callback listener (H-1) and the
//    local auth page server (H-2); the GUI host receives its URL on stdin,
//    never argv (gui.h).
//  - Posture failure is fail-closed: the flow stops BEFORE any credential or
//    session traffic.
//  - A delivered or pasted sign-in result must be a "globalprotectcallback:"
//    link.
//  - The tunnel step goes through gp::tunnel (Wave G): strict endpoint
//    validation + certificate policy on every presented certificate. If no
//    transport backend is available in this build, the client reports that
//    before authenticating instead of weakening anything.
//  - A session that was opened is logged out again, also when a later step
//    fails.
//  - No static state: ClientFlow owns everything; concurrent flows are safe.
#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <istream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "gp/auth_server.h"
#include "gp/callback_listener.h"
#include "gp/gateway_client.h"
#include "gp/posture.h"
#include "gp/security_options.h"
#include "gp/tunnel_client.h"

namespace gp::client {

struct Credentials {
    std::string username;
    std::string password;
};

// Read "username\npassword\n" (trailing newline optional) from `in` — stdin
// or an already-opened 0600 file. Both lines are required and must not be
// empty. Never reads secrets from argv (H-3).
bool read_credentials(std::istream& in, Credentials* out, std::string* err = nullptr);

struct ClientConfig {
    SecurityOptions security;
    // The server named by --portal or --gateway.
    gateway::GatewayConfig gateway;
    // The server is a portal: sign in there, then to one of its gateways.
    bool use_portal = false;  // --portal
    // Which of the portal's gateways, by name or address. Empty = the one the
    // portal ranks best.
    std::string portal_gateway;  // --portal-gateway
    tunnel::TunnelConfig tunnel_cfg;
    // Which backend the CLI builds; library callers pass their own factory.
    tunnel::Backend tunnel_backend = tunnel::Backend::Automatic;  // --tunnel
    tunnel::BackendOptions backend_options;                       // --vpnc-script
    std::string cookie_dir;  // empty = gp::cookies::Store::default_dir()

    // Direct-credentials inputs (browser_auth mode ignores them).
    std::string username;            // --user
    bool password_on_stdin = false;  // --password-on-stdin
    std::string credentials_file;    // --credentials-file (must be 0600)

    // Browser sign-in (SAML).
    bool browser_auth = false;  // --browser-auth
    std::string gui_program;    // --gui-program (optional GUI host)
    // A program that carries out the sign-in in a window of its own, such as
    // gpc-login: it reads the sign-in page's URL on stdin and prints the
    // globalprotectcallback: link. Empty = the user's browser.
    std::string login_window;     // --embedded-login, --login-window <path>
    bool remember_login = false;  // --remember-login

    posture::CheckConfig posture_check;  // empty program == disabled

    int check_interval_s = 300;  // --check-interval-s (min 1)
    bool want_tunnel = true;     // false: no tunnel; keep the session only (--no-tunnel)

    // Polled while a run is waiting or between steps; returning true cancels
    // the run (used for Ctrl-C). Optional.
    std::function<bool()> interrupted;
    // Answers a second-factor prompt; nullopt gives up. Optional.
    std::function<std::optional<std::string>(const std::string& prompt)> ask;
    // run(): asks for the user name and password for `server`, when it wants
    // them; nullopt cancels.
    std::function<std::optional<Credentials>(const std::string& server)> ask_password;
    // Picks one of the portal's gateways, given as an index; `suggested` is the
    // portal's best. nullopt cancels. Not asked when portal_gateway names one,
    // or there is only one. Optional.
    std::function<std::optional<size_t>(const std::vector<protocol::GatewayEntry>& gateways,
                                        size_t suggested)>
        choose_gateway;
    // The caller shows SAML sign-ins in a web view of its own.
    bool embedded_view = false;
    // A sign-in link the user has pasted, once there is one. Polled during the
    // browser sign-in. Optional.
    std::function<std::optional<std::string>()> poll_sign_in_link;
};

// Resolve direct-credentials inputs from ClientConfig:
//  - --password-on-stdin : username from --user, password = one line on stdin;
//  - --credentials-file  : the 0600 file holds "username\npassword\n".
// Never reads secrets from argv (H-3).
bool read_direct_credentials(const ClientConfig& cfg, Credentials* out, std::string* err = nullptr);

class ClientFlow {
   public:
    using TransportFactory = std::function<std::unique_ptr<tunnel::TunnelTransport>()>;

    struct SignInPage {
        std::string auth_page_url;  // to open in the browser
        std::string callback_url;   // the sign-in link can be POSTed here
        std::string server_url;     // the server being signed into
        bool window = false;        // the login window is showing it
        // False: the server does not offer sign-in through the default browser,
        // so this may not end in a link.
        bool default_browser = true;
    };
    // Called when a browser sign-in starts, BEFORE blocking on its result. A
    // portal and then its gateway may each ask for one.
    using SignInHook = std::function<void(const SignInPage&)>;

    // Fails if cookie_dir cannot be opened with enforced permissions.
    static std::unique_ptr<ClientFlow> create(const ClientConfig& cfg, std::string* err = nullptr);
    ~ClientFlow();  // as stop()

    // Both run_*() refuse to start while a session is active, and send nothing
    // when a tunnel is wanted but the factory yields no backend. After stop()
    // (or expiry) the same object can run again.
    //
    // Direct credentials: posture -> prelogin -> sign in -> tunnel.
    bool run_direct(const Credentials& creds, TransportFactory transport,
                    std::string* err = nullptr);

    // SAML: posture -> prelogin -> start CallbackListener + AuthServer (and the
    // optional GUI host) -> on_sign_in() -> wait for the sign-in link -> sign
    // in -> tunnel.
    bool run_browser_auth(TransportFactory transport, const SignInHook& on_sign_in = nullptr,
                          std::string* err = nullptr);

    // Whichever the server asks for: a password from cfg.ask_password, or a
    // SAML sign-in as above.
    bool run(TransportFactory transport, const SignInHook& on_sign_in = nullptr,
             std::string* err = nullptr);

    // Stop checking the session, disconnect and log out. Idempotent. Not to be
    // called while a run_*() is executing: use ClientConfig::interrupted.
    void stop();

    // Valid after a successful run, also after stop().
    const tunnel::SessionMetadata* metadata() const;
    const std::string& tunnel_endpoint() const;
    const std::string& gateway_name() const;  // the gateway that was used
    const std::string& user() const;          // as the gateway knows the user
    // When the gateway says the session ends, if it does.
    std::optional<std::chrono::system_clock::time_point> session_expires() const;
    const protocol::TunnelSettings& tunnel_settings() const;

    int session_checks() const;  // successful checks so far
    int check_failures() const;  // failed checks so far
    std::string last_check_error() const;
    // The gateway no longer accepts the session; checking has stopped.
    bool session_expired() const;
    // The gateway asked for a HIP report, which this client does not send.
    bool hip_report_needed() const;
    // The tunnel went down by itself (or was switched off outside the client);
    // checking has stopped. Call stop() to log out.
    bool tunnel_lost() const;

   private:
    struct Impl;
    explicit ClientFlow(std::unique_ptr<Impl> impl);
    ClientFlow(const ClientFlow&) = delete;
    ClientFlow& operator=(const ClientFlow&) = delete;

    bool run_posture(std::string* err);
    bool prepare(const TransportFactory& factory,
                 std::unique_ptr<tunnel::TunnelTransport>* transport, std::string* err);
    bool interrupted(std::string* err) const;

    // What a run can sign in with.
    struct Methods {
        // Empty when there is no password to offer.
        std::function<std::optional<Credentials>()> password;
        const SignInHook* saml = nullptr;  // null when SAML is not possible
        gateway::SignInStyle style = gateway::SignInStyle::Password;
    };
    bool run_with(TransportFactory transport, const Methods& methods, std::string* err);
    bool sign_in(const Methods& methods, std::string* err);
    // Ask `which` server how to sign in, and get the credential that way.
    bool credential_for(protocol::Interface which, const Methods& methods,
                        gateway::Credential* cred, std::string* region, bool* used_saml,
                        std::string* err);
    gateway::SignInStyle saml_style() const;
    // Show one SAML sign-in to the user and wait for its result.
    bool browser_round(const protocol::Prelogin& prelogin, const SignInHook& on_sign_in,
                       protocol::SamlResult* out, std::string* err);
    // One login request, answering the second-factor challenges it raises.
    using LoginRequest = std::function<gateway::LoginStatus(const gateway::Credential&,
                                                            gateway::Challenge*, std::string*)>;
    gateway::LoginStatus answer_challenges(gateway::Credential cred, const LoginRequest& request,
                                           bool* challenged, std::string* err);
    bool use_gateway(const protocol::PortalConfig& portal, const std::string& region,
                     std::string* err);
    bool finish(std::unique_ptr<tunnel::TunnelTransport> transport, std::string* err);
    void check_loop();

    std::unique_ptr<Impl> impl_;
};

// CLI parsing for apps/gpclient. Also consumes the shared SecurityOptions
// switches (--ignore-tls-errors, --pin-cert, ...). Returns false on malformed
// or contradictory values, and on unknown arguments.
bool parse_gpclient_args(int argc, char** argv, ClientConfig& out, std::string* err = nullptr);

}  // namespace gp::client