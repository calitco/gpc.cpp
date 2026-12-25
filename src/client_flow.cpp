// End-to-end client orchestration — see include/gp/client_flow.h for the flow
// and security properties.
#include "gp/client_flow.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <iostream>
#include <sstream>

#include "gp/gui.h"
#include "gp/html_escape.h"
#include "gp/html_form.h"
#include "gp/secret_transport.h"
#include "gp/trace.h"

namespace gp::client {

namespace {

// A password line as typed: only the line ending is removed.
std::string password_line(std::string s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n'))
        s.pop_back();
    return s;
}

std::string trim(const std::string& s) {
    size_t b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos)
        return "";
    size_t e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

// How many second-factor prompts one login may raise.
constexpr int kMaxChallenges = 5;

}  // namespace

bool read_credentials(std::istream& in, Credentials* out, std::string* err) {
    auto fail = [&](const std::string& msg) {
        if (err)
            *err = msg;
        return false;
    };
    std::string user_line, pass_line;
    if (!std::getline(in, user_line))
        return fail("credentials: missing username line");
    if (!std::getline(in, pass_line))
        return fail("credentials: missing password line");
    out->username = trim(user_line);
    out->password = password_line(pass_line);
    if (out->username.empty())
        return fail("credentials: empty username");
    if (out->password.empty())
        return fail("credentials: empty password");
    for (unsigned char c : out->username)
        if (c < 0x20 || c == 0x7f)
            return fail("credentials: username contains control characters");
    for (unsigned char c : out->password)
        if (c < 0x09 || (c > 0x0d && c < 0x20) || c == 0x7f)
            return fail("credentials: password contains invalid control characters");
    return true;
}

// Read a credentials file that must be owner-only (0600) unless the operator
// explicitly relaxed key-file permission checks.
bool read_credentials_file(const std::string& path, bool allow_insecure_permissions,
                           Credentials* out, std::string* err) {
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        if (err)
            *err = "credentials file: cannot open " + path;
        return false;
    }
    struct stat st;
    bool ok = true;
    if (::fstat(fd, &st) != 0) {
        ok = false;
    } else if ((st.st_mode & 077) != 0) {  // owner-only, like the service key
        if (!allow_insecure_permissions) {
            ok = false;
            if (err)
                *err = "credentials file: group/other permissions set on " + path +
                       " (fix with chmod 600, or use --allow-insecure-key-file)";
        }
    }
    std::string content;
    if (ok) {
        char tmp[4096];
        for (;;) {
            ssize_t n = ::read(fd, tmp, sizeof tmp);
            if (n < 0) {
                ok = false;
                break;
            }
            if (n == 0)
                break;
            content.append(tmp, static_cast<size_t>(n));
        }
    }
    ::close(fd);
    if (!ok) {
        if (err && err->empty())
            *err = "credentials file: read error on " + path;
        return false;
    }
    std::istringstream iss(content);
    return read_credentials(iss, out, err);
}

bool read_direct_credentials(const ClientConfig& cfg, Credentials* out, std::string* err) {
    if (cfg.password_on_stdin) {
        // Protocol: exactly one line on stdin = the password. The username comes
        // from --user. Stdin is never echoed and never appears in argv (H-3).
        out->username = cfg.username;
        std::string pass_line;
        if (!std::getline(std::cin, pass_line)) {
            if (err)
                *err = "password: missing line on stdin";
            return false;
        }
        out->password = password_line(pass_line);
        if (out->username.empty()) {
            if (err)
                *err = "password: --user is required with --password-on-stdin";
            return false;
        }
        if (out->password.empty()) {
            if (err)
                *err = "password: empty password on stdin";
            return false;
        }
        for (unsigned char c : out->password)
            if (c < 0x09 || (c > 0x0d && c < 0x20) || c == 0x7f) {
                if (err)
                    *err = "password: invalid control characters on stdin";
                return false;
            }
        return true;
    }
    return read_credentials_file(cfg.credentials_file,
                                 cfg.security.allow_insecure_key_file_permissions, out, err);
}

struct ClientFlow::Impl {
    ClientConfig cfg;
    std::unique_ptr<gateway::GatewayClient> gw;  // the server currently talked to
    std::unique_ptr<tunnel::TunnelClient> tunnel;
    std::unique_ptr<auth::AuthServer> auth_server;
    std::unique_ptr<auth::CallbackListener> callback;

    // What the last run obtained; outlives the logout.
    std::string gateway_name;
    std::string user;
    std::optional<std::chrono::system_clock::time_point> expires;
    std::string app_version;  // as reported by the portal
    std::string endpoint;
    protocol::TunnelSettings settings;

    // Session check loop.
    std::thread check_thread;
    std::atomic<bool> check_stop{false};
    std::mutex check_mu;
    std::condition_variable check_cv;
    std::atomic<int> checks{0};
    std::atomic<int> failures{0};
    std::atomic<bool> expired{false};
    std::atomic<bool> hip_needed{false};
    std::atomic<bool> lost{false};
    std::mutex error_mu;
    std::string check_error;
};

ClientFlow::ClientFlow(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

std::unique_ptr<ClientFlow> ClientFlow::create(const ClientConfig& cfg, std::string* err) {
    auto impl = std::make_unique<Impl>();
    impl->cfg = cfg;
    if (impl->cfg.cookie_dir.empty())
        impl->cfg.cookie_dir = cookies::Store::default_dir();
    impl->gw = gateway::GatewayClient::create(cfg.security, cfg.gateway, impl->cfg.cookie_dir, err);
    if (!impl->gw)
        return nullptr;
    return std::unique_ptr<ClientFlow>(new ClientFlow(std::move(impl)));
}

ClientFlow::~ClientFlow() {
    stop();
}

bool ClientFlow::run_posture(std::string* err) {
    const auto& pc = impl_->cfg.posture_check;
    if (pc.program.empty())
        return true;  // disabled
    GP_TRACE("posture: running '", pc.program, "' (timeout ", pc.timeout_ms, " ms)");
    posture::CheckResult r = posture::run_check(pc);
    if (r.spawn_failed) {
        if (err)
            *err = "posture check: failed to spawn '" + pc.program + "'";
        return false;
    }
    if (r.timed_out) {
        if (err)
            *err = "posture check timed out (fail closed)";
        return false;
    }
    if (!r.ok || r.exit_code != 0) {
        // Fail closed: no login, no session traffic. The child's stderr is NOT
        // spliced into the error string (it may contain sensitive host data).
        if (err)
            *err = "posture check failed with exit code " + std::to_string(r.exit_code);
        return false;
    }
    GP_TRACE("posture: ok (exit 0)");
    return true;
}

// Everything that must hold before any credential or session traffic.
bool ClientFlow::prepare(const TransportFactory& factory,
                         std::unique_ptr<tunnel::TunnelTransport>* transport, std::string* err) {
    auto& im = *impl_;
    if (im.check_thread.joinable() && !im.expired.load() && !im.lost.load()) {
        if (err)
            *err = "a session is already active; call stop() first";
        return false;
    }
    stop();  // tidy up after an earlier or expired session
    im.tunnel.reset();
    // Without a backend the tunnel cannot come up, so do not authenticate.
    if (im.cfg.want_tunnel) {
        *transport = factory ? factory() : nullptr;
        if (!*transport) {
            if (err)
                *err =
                    "tunnel: no tunnel backend is available; use --no-tunnel to sign in without "
                    "one";
            return false;
        }
    }
    if (!run_posture(err))
        return false;
    // Each run starts over with the configured server.
    im.gw = gateway::GatewayClient::create(im.cfg.security, im.cfg.gateway, im.cfg.cookie_dir, err);
    if (!im.gw)
        return false;
    im.gw->forget_cookies();  // HTTP cookies last one run, as in the official client
    im.gateway_name = im.cfg.gateway.gateway_host;
    im.user.clear();
    im.expires.reset();
    im.app_version.clear();
    im.endpoint.clear();
    im.settings = {};
    im.checks.store(0);
    im.failures.store(0);
    im.expired.store(false);
    im.hip_needed.store(false);
    im.lost.store(false);
    return true;
}

bool ClientFlow::interrupted(std::string* err) const {
    if (!impl_->cfg.interrupted || !impl_->cfg.interrupted())
        return false;
    if (err)
        *err = "interrupted";
    return true;
}

bool ClientFlow::run_direct(const Credentials& creds, TransportFactory transport,
                            std::string* err) {
    Methods methods;
    methods.password = [&creds] { return std::optional<Credentials>(creds); };
    GP_TRACE("flow: direct auth for user '", creds.username, "'");
    return run_with(std::move(transport), methods, err);
}

bool ClientFlow::run_browser_auth(TransportFactory transport, const SignInHook& on_sign_in,
                                  std::string* err) {
    Methods methods;
    methods.saml = &on_sign_in;
    methods.style = saml_style();
    GP_TRACE("flow: browser auth");
    return run_with(std::move(transport), methods, err);
}

bool ClientFlow::run(TransportFactory transport, const SignInHook& on_sign_in, std::string* err) {
    Methods methods;
    std::optional<Credentials> entered;  // asked once, for the portal and gateway
    if (impl_->cfg.ask_password) {
        methods.password = [this, &entered] {
            if (!entered)
                entered = impl_->cfg.ask_password(impl_->gw->config().gateway_host);
            return entered;
        };
    }
    methods.saml = &on_sign_in;
    methods.style = saml_style();
    return run_with(std::move(transport), methods, err);
}

gateway::SignInStyle ClientFlow::saml_style() const {
    return impl_->cfg.embedded_view || !impl_->cfg.login_window.empty()
               ? gateway::SignInStyle::Window
               : gateway::SignInStyle::Browser;
}

bool ClientFlow::run_with(TransportFactory transport, const Methods& methods, std::string* err) {
    std::unique_ptr<tunnel::TunnelTransport> backend;
    if (!prepare(transport, &backend, err) || interrupted(err))
        return false;
    if (!sign_in(methods, err))
        return false;
    return finish(std::move(backend), err);
}

gateway::LoginStatus ClientFlow::answer_challenges(gateway::Credential cred,
                                                   const LoginRequest& request, bool* challenged,
                                                   std::string* err) {
    using gateway::LoginStatus;
    auto give_up = [err](const std::string& msg) {
        if (err)
            *err = msg;
        return LoginStatus::Failed;
    };
    for (int asked = 0;; ++asked) {
        if (interrupted(err))
            return LoginStatus::Failed;
        gateway::Challenge challenge;
        std::string step_err;
        const LoginStatus status = request(cred, &challenge, &step_err);
        if (status != LoginStatus::Challenge) {
            // step_err never contains credentials (guaranteed by GatewayClient).
            if (status != LoginStatus::Accepted && err)
                *err = step_err;
            return status;
        }
        if (challenged)
            *challenged = true;
        if (asked >= kMaxChallenges)
            return give_up("too many second-factor prompts");
        if (!impl_->cfg.ask) {
            return give_up("the server asks for a second factor (\"" + challenge.prompt +
                           "\") and there is no way to ask you for it");
        }
        const std::optional<std::string> answer = impl_->cfg.ask(challenge.prompt);
        if (interrupted(err))
            return LoginStatus::Failed;
        if (!answer || answer->empty())
            return give_up("no answer to the second-factor prompt");
        cred.secret_field = "passwd";
        cred.secret = *answer;
        cred.input_str = challenge.input_str;
    }
}

// Carry on with one of the gateways the portal lists.
bool ClientFlow::use_gateway(const protocol::PortalConfig& portal, const std::string& region,
                             std::string* err) {
    auto& im = *impl_;
    const protocol::GatewayEntry* entry =
        protocol::choose_gateway(portal, region, im.cfg.portal_gateway);
    if (!entry) {
        std::string names;
        for (const auto& g : portal.gateways) {
            names += (names.empty() ? "" : ", ") + g.address;
            if (!g.name.empty())
                names += " (" + protocol::sanitize_message(g.name, {}) + ")";
        }
        if (err)
            *err = "the portal has no gateway '" + im.cfg.portal_gateway + "'; it lists: " + names;
        return false;
    }
    if (im.cfg.portal_gateway.empty() && im.cfg.choose_gateway && portal.gateways.size() > 1) {
        const auto suggested = static_cast<size_t>(entry - portal.gateways.data());
        const std::optional<size_t> picked = im.cfg.choose_gateway(portal.gateways, suggested);
        if (!picked || *picked >= portal.gateways.size()) {
            if (err)
                *err = "no gateway chosen";
            return false;
        }
        entry = &portal.gateways[*picked];
    }
    gateway::GatewayConfig config = im.cfg.gateway;
    config.gateway_host = entry->address;
    // The portal's scheme: https, or http for a loopback test portal.
    config.base_url = config.base_url.substr(0, config.base_url.find("://") + 3) + entry->address;
    std::string step_err;
    auto next =
        gateway::GatewayClient::create(im.cfg.security, config, im.cfg.cookie_dir, &step_err);
    if (!next) {
        if (err)
            *err = "gateway " + entry->address + ": " + step_err;
        return false;
    }
    GP_TRACE("flow: using gateway ", entry->address);
    im.gateway_name = entry->address;
    im.app_version = portal.app_version;
    im.gw = std::move(next);
    return true;
}

bool ClientFlow::credential_for(protocol::Interface which, const Methods& methods,
                                gateway::Credential* cred, std::string* region, bool* used_saml,
                                std::string* err) {
    auto& im = *impl_;
    auto fail = [err](const std::string& msg) {
        if (err)
            *err = msg;
        return false;
    };
    const std::string server = protocol::interface_name(which);
    std::string step_err;
    protocol::Prelogin prelogin;
    GP_TRACE("flow: prelogin");
    if (!im.gw->prelogin(which, methods.style, &prelogin, &step_err))
        return fail("prelogin: " + step_err);
    *region = prelogin.region;
    *used_saml = prelogin.saml();
    *cred = {};
    if (prelogin.saml()) {
        if (!methods.saml)
            return fail("the " + server + " signs in through SAML; use --browser-auth");
        protocol::SamlResult result;
        if (!browser_round(prelogin, *methods.saml, &result, err))
            return false;
        cred->username = result.username;
        cred->secret_field = result.field;
        cred->secret = result.value;
        return true;
    }
    if (!methods.password) {
        return fail("the " + server +
                    " asks for a password, not a SAML sign-in; use --user with "
                    "--password-on-stdin, or --credentials-file");
    }
    const std::optional<Credentials> creds = methods.password();
    if (!creds)
        return fail("sign-in cancelled");
    cred->username = creds->username;
    cred->secret = creds->password;
    return true;
}

bool ClientFlow::sign_in(const Methods& methods, std::string* err) {
    using gateway::LoginStatus;
    auto& im = *impl_;
    const LoginRequest gateway_login = [&im](const gateway::Credential& c, gateway::Challenge* ch,
                                             std::string* e) { return im.gw->login(c, ch, e); };
    auto log_in = [&](const gateway::Credential& cred) {
        GP_TRACE("flow: login");
        return answer_challenges(cred, gateway_login, nullptr, err) == LoginStatus::Accepted;
    };
    gateway::Credential cred;
    std::string region;
    bool saml = false;
    if (!im.cfg.use_portal) {
        return credential_for(protocol::Interface::Gateway, methods, &cred, &region, &saml, err) &&
               log_in(cred);
    }

    if (!credential_for(protocol::Interface::Portal, methods, &cred, &region, &saml, err))
        return false;
    protocol::PortalConfig portal;
    bool challenged = false;
    const LoginRequest portal_login = [&im, &portal](const gateway::Credential& c,
                                                     gateway::Challenge* ch, std::string* e) {
        return im.gw->portal_config(c, &portal, ch, e);
    };
    if (answer_challenges(cred, portal_login, &challenged, err) != LoginStatus::Accepted ||
        !use_gateway(portal, region, err))
        return false;

    const bool has_cookie =
        !portal.userauthcookie.empty() || !portal.prelogon_userauthcookie.empty();
    if (!saml && (!challenged || has_cookie)) {
        // The portal's cookies, or a password it took without a second factor,
        // go straight to the gateway.
        cred.portal_userauthcookie = portal.userauthcookie;
        cred.portal_prelogonuserauthcookie = portal.prelogon_userauthcookie;
        GP_TRACE("flow: login");
        const LoginStatus status = answer_challenges(cred, gateway_login, nullptr, err);
        if (status != LoginStatus::Rejected || !methods.saml)
            return status == LoginStatus::Accepted;
        // The gateway may sign in through SAML instead. Only that is tried: a
        // password that was refused is not sent again.
        const std::string rejection = err ? *err : "";
        Methods saml_only = methods;
        saml_only.password = nullptr;
        std::string second;
        if (credential_for(protocol::Interface::Gateway, saml_only, &cred, &region, &saml, &second))
            return log_in(cred);
        if (err)
            *err = saml ? second : rejection;
        return false;
    }
    if (saml && has_cookie) {
        // The portal's cookie spares a second sign-in, if the gateway takes it.
        gateway::Credential handed_on;
        handed_on.username = cred.username;
        const bool user_cookie = !portal.userauthcookie.empty();
        handed_on.secret_field =
            user_cookie ? "portal-userauthcookie" : "portal-prelogonuserauthcookie";
        handed_on.secret = user_cookie ? portal.userauthcookie : portal.prelogon_userauthcookie;
        if (user_cookie)
            handed_on.portal_prelogonuserauthcookie = portal.prelogon_userauthcookie;
        const LoginStatus status = answer_challenges(handed_on, gateway_login, nullptr, err);
        if (status != LoginStatus::Rejected)
            return status == LoginStatus::Accepted;
        GP_TRACE("flow: the gateway did not take the portal's cookie");
    }
    // A one-time code cannot be used twice: the gateway is asked how to sign in.
    return credential_for(protocol::Interface::Gateway, methods, &cred, &region, &saml, err) &&
           log_in(cred);
}

bool ClientFlow::browser_round(const protocol::Prelogin& prelogin, const SignInHook& on_sign_in,
                               protocol::SamlResult* out, std::string* err) {
    auto& im = *impl_;
    auto fail = [err](const std::string& msg) {
        if (err)
            *err = msg;
        return false;
    };
    // The one-shot servers last as long as this sign-in.
    std::unique_ptr<gui::GuiProcess> gui_host;
    std::unique_ptr<gui::GuiProcess> window;
    struct Servers {
        Impl& im;
        ~Servers() {
            im.callback.reset();
            im.auth_server.reset();
        }
    } servers{im};

    // Local auth page server (H-2): sends the browser to the identity provider.
    auth::AuthServerConfig page;
    page.bind_address = "127.0.0.1";
    if (prelogin.saml_method == "REDIRECT") {
        if (!html::valid_redirect_target(prelogin.saml_request,
                                         im.cfg.security.allowed_redirect_hosts)) {
            return fail("the SAML sign-in URL (" + trace::redact_url(prelogin.saml_request) +
                        ") is not allowed; see --allow-redirect-host");
        }
        page.redirect_url = prelogin.saml_request;
    } else {
        html::Form form;
        std::string form_err;
        if (!html::parse_post_form(prelogin.saml_request, im.cfg.security.max_http_response_bytes,
                                   &form, &form_err))
            return fail("SAML sign-in page: " + form_err);
        if (!html::valid_redirect_target(form.action, im.cfg.security.allowed_redirect_hosts)) {
            return fail("the SAML sign-in URL (" + trace::redact_url(form.action) +
                        ") is not allowed; see --allow-redirect-host");
        }
        page.post_form = std::move(form);
    }

    // One-shot callback receiver (H-1): per-session token, size cap, deadline.
    std::string step_err;
    im.callback = std::make_unique<auth::CallbackListener>(im.cfg.security);
    if (!im.callback->start(&step_err))
        return fail("callback listener: " + step_err);
    GP_TRACE("flow: browser auth: callback listener on 127.0.0.1:", im.callback->port(),
             " (one-shot path hidden)");
    im.auth_server = std::make_unique<auth::AuthServer>(im.cfg.security);
    if (!im.auth_server->start(page, &step_err))
        return fail("auth server: " + step_err);
    GP_TRACE("flow: browser auth: sign-in page on 127.0.0.1:", im.auth_server->port(),
             " (one-shot URL hidden)");

    // Optional GUI host: the URL (with its one-time token) goes over STDIN,
    // never argv (H-3). It runs alongside the wait below and is stopped once
    // that ends. Spawn failure is not fatal — the operator can open the URL
    // manually.
    if (!im.cfg.gui_program.empty()) {
        gui::GuiConfig g;
        g.program = im.cfg.gui_program;
        gui_host = gui::GuiProcess::start(g, im.auth_server->url());
        if (!gui_host)
            GP_TRACE("flow: browser auth: could not run the GUI program");
    }

    const std::string server_url = im.gw->config().base_url;
    if (!im.cfg.login_window.empty()) {
        gui::GuiConfig g;
        g.program = im.cfg.login_window;
        g.args = {"--server", server_url};
        for (auto& a : im.cfg.security.tls_arguments())
            g.args.push_back(std::move(a));
        if (im.cfg.remember_login)
            g.args.push_back("--remember");
        g.capture_output = true;
        window = gui::GuiProcess::start(g, im.auth_server->url());
        if (!window)
            return fail("cannot run the sign-in window (" + im.cfg.login_window + ")");
    }

    // Both servers are up: hand the URLs to the caller (the CLI prints them;
    // tests use this to drive a simulated browser) before blocking.
    if (on_sign_in) {
        SignInPage info;
        info.auth_page_url = im.auth_server->url();
        info.callback_url =
            "http://127.0.0.1:" + std::to_string(im.callback->port()) + im.callback->url_path();
        info.default_browser = prelogin.saml_default_browser;
        info.server_url = server_url;
        info.window = window != nullptr;
        on_sign_in(info);
    }

    std::string link;
    for (;;) {
        if (auto r = im.callback->wait_for_callback(std::chrono::milliseconds(100))) {
            if (r->status != auth::CallbackResult::Status::Delivered)
                return fail("browser auth: " + r->reason);
            link = std::move(r->payload);
            break;
        }
        if (im.cfg.poll_sign_in_link) {
            if (auto pasted = im.cfg.poll_sign_in_link()) {
                link = std::move(*pasted);
                break;
            }
        }
        if (window) {
            // Read the status first: the link may be printed just before exit.
            const std::optional<int> status = window->exit_status();
            while (auto line = window->read_line()) {
                if (line->rfind("globalprotectcallback:", 0) == 0) {
                    link = std::move(*line);
                    break;
                }
            }
            if (!link.empty())
                break;
            if (status) {
                return fail(*status == 2 ? "browser auth: the sign-in window was closed"
                                         : "browser auth: the sign-in window failed (exit " +
                                               std::to_string(*status) + ")");
            }
        }
        if (interrupted(err))
            return false;
    }

    std::string parse_err;
    if (!protocol::parse_saml_callback(link, out, &parse_err))
        return fail("browser auth: " + parse_err);
    GP_TRACE("flow: browser auth: signed in (", link.size(), " byte link)");
    return true;
}

bool ClientFlow::finish(std::unique_ptr<tunnel::TunnelTransport> backend, std::string* err) {
    auto& im = *impl_;
    // The session is open from here on: log out again if the rest fails.
    struct LogoutOnFailure {
        gateway::GatewayClient& gw;
        bool armed = true;
        ~LogoutOnFailure() {
            std::string e;
            if (armed && !gw.logout(&e))
                GP_TRACE("flow: ", e);
        }
    } guard{*im.gw};

    if (interrupted(err))
        return false;
    std::string step_err;
    GP_TRACE("flow: connect");
    if (!im.gw->connect(im.app_version, &step_err)) {
        if (err)
            *err = step_err;
        return false;
    }
    im.endpoint = im.gw->tunnel_endpoint();
    im.settings = im.gw->tunnel_settings();
    im.user = im.gw->auth_cookie().user;
    if (im.settings.lifetime_s > 0) {
        im.expires =
            std::chrono::system_clock::now() + std::chrono::seconds(im.settings.lifetime_s);
    }

    if (interrupted(err))
        return false;

    if (im.cfg.want_tunnel) {
        im.tunnel = std::make_unique<tunnel::TunnelClient>(im.cfg.security, std::move(backend));
        tunnel::TunnelConfig tcfg = im.cfg.tunnel_cfg;
        tcfg.endpoint_url = im.endpoint;
        GP_TRACE("flow: tunnel connect: ", trace::redact_url(tcfg.endpoint_url),
                 " (proto=", tcfg.proto, ")");
        if (!im.tunnel->connect(tcfg, im.gw->auth_cookie().to_string(), &step_err)) {
            if (err)
                *err = "tunnel: " + step_err;
            return false;
        }
    }
    guard.armed = false;

    // Session check loop: notices when the gateway drops the session.
    im.check_stop.store(false);
    GP_TRACE("flow: session check loop started (every ", im.cfg.check_interval_s, "s)");
    im.check_thread = std::thread([this] { check_loop(); });
    return true;
}

void ClientFlow::check_loop() {
    auto& im = *impl_;
    using Clock = std::chrono::steady_clock;
    const auto interval = std::chrono::seconds(im.cfg.check_interval_s);
    auto next_check = Clock::now() + interval;
    while (!im.check_stop.load()) {
        {
            // The tunnel is looked at every second, the session less often.
            std::unique_lock<std::mutex> lk(im.check_mu);
            im.check_cv.wait_until(lk, std::min(next_check, Clock::now() + std::chrono::seconds(1)),
                                   [&] { return im.check_stop.load(); });
        }
        if (im.check_stop.load())
            break;
        if (im.tunnel && !im.tunnel->alive()) {
            GP_TRACE("flow: the tunnel went down");
            im.lost.store(true);
            break;
        }
        if (Clock::now() < next_check)
            continue;
        next_check = Clock::now() + interval;
        // Failures are not fatal (the gateway may be briefly unreachable): they
        // are reported and retried on the next tick. An expired session cannot
        // be revived, so the loop ends there.
        std::string err;
        if (im.gw->check_session(&err)) {
            im.hip_needed.store(im.gw->hip_report_needed());
            im.checks.fetch_add(1);
            continue;
        }
        GP_TRACE("flow: session check failed: ", err);
        {
            std::lock_guard<std::mutex> lk(im.error_mu);
            im.check_error = err;
        }
        im.failures.fetch_add(1);
        if (im.gw->session_expired()) {
            im.expired.store(true);
            break;
        }
    }
}

void ClientFlow::stop() {
    if (!impl_)
        return;
    auto& im = *impl_;
    // Repeatable: each step is a no-op once done, so a flow can run again.
    const bool was_running = im.check_thread.joinable();
    {
        // Set under the mutex, or the loop could miss the wake-up and sleep for
        // a whole interval.
        std::lock_guard<std::mutex> lk(im.check_mu);
        im.check_stop.store(true);
    }
    im.check_cv.notify_all();
    if (was_running)
        im.check_thread.join();
    // Stopped, not destroyed: metadata() stays readable until the next run.
    if (im.tunnel)
        im.tunnel->disconnect();
    // Invalidate the cookie, unless the gateway has done so itself.
    std::string err;
    if (im.gw && !im.expired.load() && !im.gw->logout(&err))
        GP_TRACE("flow: ", err);
    if (im.callback)
        im.callback->stop();
    if (im.auth_server)
        im.auth_server->stop();
    if (was_running)
        GP_TRACE("flow: stopped after ", im.checks.load(), " session check(s)");
}

const tunnel::SessionMetadata* ClientFlow::metadata() const {
    return impl_->tunnel ? impl_->tunnel->metadata() : nullptr;
}

const std::string& ClientFlow::tunnel_endpoint() const {
    return impl_->endpoint;
}

const std::string& ClientFlow::gateway_name() const {
    return impl_->gateway_name;
}

const std::string& ClientFlow::user() const {
    return impl_->user;
}

std::optional<std::chrono::system_clock::time_point> ClientFlow::session_expires() const {
    return impl_->expires;
}

const protocol::TunnelSettings& ClientFlow::tunnel_settings() const {
    return impl_->settings;
}

int ClientFlow::session_checks() const {
    return impl_->checks.load();
}

int ClientFlow::check_failures() const {
    return impl_->failures.load();
}

std::string ClientFlow::last_check_error() const {
    std::lock_guard<std::mutex> lk(impl_->error_mu);
    return impl_->check_error;
}

bool ClientFlow::session_expired() const {
    return impl_->expired.load();
}

bool ClientFlow::hip_report_needed() const {
    return impl_->hip_needed.load();
}

bool ClientFlow::tunnel_lost() const {
    return impl_->lost.load();
}

bool parse_gpclient_args(int argc, char** argv, ClientConfig& out, std::string* err) {
    // Shared security switches first (unknown args are ignored by from_args).
    if (!SecurityOptions::from_args(argc, argv, out.security, err))
        return false;

    auto fail = [&](const std::string& msg) {
        if (err)
            *err = msg;
        return false;
    };

    // A positive int: no sign, no overflow, no silent truncation.
    auto positive_int = [](const char* v, int* out_value) {
        if (*v < '0' || *v > '9')
            return false;
        errno = 0;
        char* end = nullptr;
        const long n = std::strtol(v, &end, 10);
        if (errno != 0 || *end != '\0' || n < 1 || n > INT_MAX)
            return false;
        *out_value = static_cast<int>(n);
        return true;
    };

    bool have_gateway = false;
    bool have_portal = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next_value = [&](const char* what) -> const char* {
            if (i + 1 >= argc) {
                std::ostringstream oss;
                oss << "missing value for " << what;
                fail(oss.str());
                return nullptr;
            }
            return argv[++i];
        };

        if (a == "--gateway" || a == "--portal") {
            const char* v = next_value(a.c_str());
            if (!v)
                return false;
            out.gateway.gateway_host = v;
            out.use_portal = a == "--portal";
            (out.use_portal ? have_portal : have_gateway) = true;
        } else if (a == "--base-url") {
            const char* v = next_value("--base-url");
            if (!v)
                return false;
            out.gateway.base_url = v;
        } else if (a == "--portal-gateway") {
            const char* v = next_value("--portal-gateway");
            if (!v)
                return false;
            out.portal_gateway = v;
        } else if (a == "--user") {
            const char* v = next_value("--user");
            if (!v)
                return false;
            out.username = v;
        } else if (a == "--password-on-stdin") {
            out.password_on_stdin = true;
        } else if (a == "--credentials-file") {
            const char* v = next_value("--credentials-file");
            if (!v)
                return false;
            out.credentials_file = v;
        } else if (a == "--cookie-dir") {
            const char* v = next_value("--cookie-dir");
            if (!v)
                return false;
            out.cookie_dir = v;
        } else if (a == "--tunnel-proto") {
            const char* v = next_value("--tunnel-proto");
            if (!v)
                return false;
            out.tunnel_cfg.proto = v;
            if (out.tunnel_cfg.proto != "ipsec" && out.tunnel_cfg.proto != "ssl")
                return fail("invalid --tunnel-proto value: " + out.tunnel_cfg.proto +
                            " (want ipsec or ssl)");
        } else if (a == "--tunnel") {
            const char* v = next_value("--tunnel");
            if (!v)
                return false;
            if (!tunnel::parse_backend(v, &out.tunnel_backend))
                return fail("invalid --tunnel value: " + std::string(v) +
                            " (want auto, openconnect or networkmanager)");
        } else if (a == "--vpnc-script") {
            const char* v = next_value("--vpnc-script");
            if (!v)
                return false;
            out.backend_options.vpnc_script = v;
        } else if (a == "--interface") {
            const char* v = next_value("--interface");
            if (!v)
                return false;
            out.backend_options.interface_name = v;
        } else if (a == "--no-tunnel") {
            out.want_tunnel = false;
        } else if (a == "--browser-auth") {
            out.browser_auth = true;
        } else if (a == "--embedded-login") {
            out.login_window = "gpc-login";
            out.browser_auth = true;
        } else if (a == "--login-window") {
            const char* v = next_value("--login-window");
            if (!v)
                return false;
            out.login_window = v;
            out.browser_auth = true;
        } else if (a == "--remember-login") {
            out.remember_login = true;
        } else if (a == "--gui-program") {
            const char* v = next_value("--gui-program");
            if (!v)
                return false;
            out.gui_program = v;
        } else if (a == "--posture-program") {
            const char* v = next_value("--posture-program");
            if (!v)
                return false;
            out.posture_check.program = v;
        } else if (a == "--posture-timeout-ms") {
            const char* v = next_value("--posture-timeout-ms");
            if (!v)
                return false;
            if (!positive_int(v, &out.posture_check.timeout_ms))
                return fail("invalid --posture-timeout-ms value: " + std::string(v));
        } else if (a == "--check-interval-s" || a == "--extend-interval-s") {  // old name
            const char* v = next_value(a.c_str());
            if (!v)
                return false;
            if (!positive_int(v, &out.check_interval_s))
                return fail("invalid " + a + " value: " + std::string(v));
        } else if (const int arity = SecurityOptions::switch_arity(a); arity >= 0) {
            i += arity;  // already parsed by SecurityOptions::from_args
        } else if (a != "--verbose" && a != "-v" && a != "--help" && a != "-h") {
            // A typo must not silently drop a protection. Do not echo anything
            // that could be a secret (a stray value, or --x=value).
            if (a.rfind("--", 0) != 0 && a.rfind('-', 0) != 0)
                return fail("unexpected argument " + std::to_string(i) + " (see gpclient --help)");
            return fail("unknown argument '" + a.substr(0, a.find('=')) +
                        "' (see gpclient --help)");
        }
    }

    if (have_gateway == have_portal)
        return fail("give exactly one of --portal <host> and --gateway <host>");
    if (have_gateway && !out.portal_gateway.empty())
        return fail("--portal-gateway only applies to --portal");
    if (out.remember_login && out.login_window.empty())
        return fail("--remember-login only applies to --embedded-login");
    // Default origin unless --base-url was given explicitly.
    if (out.gateway.base_url.empty())
        out.gateway.base_url = "https://" + out.gateway.gateway_host;
    if (out.password_on_stdin && !out.credentials_file.empty())
        return fail("--password-on-stdin and --credentials-file are mutually exclusive");

    // Direct-credential mode needs exactly one password source.
    if (!out.browser_auth) {
        if (out.password_on_stdin) {
            if (out.username.empty())
                return fail("--password-on-stdin requires --user <name>");
        } else if (out.credentials_file.empty()) {
            return fail("direct auth requires --password-on-stdin or --credentials-file");
        }
        // --credentials-file mode: the file itself holds username + password.
    }
    return true;
}

}  // namespace gp::client