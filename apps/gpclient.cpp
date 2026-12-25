// gpclient — GlobalProtect end-to-end client (Wave H).
//
// Flow: posture -> prelogin -> sign in (password, or SAML in the browser) ->
// [portal: gateway list, then gateway login] -> tunnel configuration. The
// session is checked periodically until Ctrl-C, then logged out.
//
// Secrets: the password is read from stdin (--password-on-stdin) or a 0600
// file (--credentials-file), NEVER argv (H-3). A browser sign-in needs no
// password: its result arrives as a "globalprotectcallback:" link, pasted here
// or POSTed to the callback listener. Terminal echo is off whenever a secret is
// typed or pasted.
//
// Tunnel: run as root, the client drives it with libopenconnect; otherwise it
// asks NetworkManager to (gp/tunnel_backends.h). If neither is possible it says
// so before reading any credential. --no-tunnel signs in and keeps the session
// without one.
#include <limits.h>
#include <poll.h>
#include <termios.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

#include "gp/client_flow.h"
#include "gp/trace.h"
#include "gp/tunnel_backends.h"

namespace {

volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) {
    g_stop = 1;
}

// The first Ctrl-C or SIGTERM cancels cleanly. SA_RESETHAND restores the
// default action, so a second one kills the process. Without SA_RESTART, so
// that a pending read returns.
void install_signal_handlers() {
    struct sigaction sa{};
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESETHAND;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGHUP, &sa, nullptr);  // a closed terminal: disconnect and log out
}

// Terminal echo off while in scope, so that secrets do not show on screen. With
// `whole_lines` off, input also arrives unbuffered: the terminal's line buffer
// would cut a long pasted link. Does nothing when stdin is not a terminal.
class QuietTerminal {
   public:
    explicit QuietTerminal(bool whole_lines = true) {
        if (::tcgetattr(STDIN_FILENO, &saved_) != 0)
            return;
        termios quiet = saved_;
        quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        if (!whole_lines) {
            quiet.c_lflag &= ~static_cast<tcflag_t>(ICANON);
            quiet.c_cc[VMIN] = 1;
            quiet.c_cc[VTIME] = 0;
        }
        active_ = ::tcsetattr(STDIN_FILENO, TCSANOW, &quiet) == 0;
    }
    ~QuietTerminal() {
        if (active_)
            ::tcsetattr(STDIN_FILENO, TCSANOW, &saved_);
    }
    QuietTerminal(const QuietTerminal&) = delete;
    QuietTerminal& operator=(const QuietTerminal&) = delete;
    bool active() const { return active_; }

   private:
    termios saved_{};
    bool active_ = false;
};

// Collects a pasted sign-in link from stdin without blocking.
class LinkReader {
   public:
    std::optional<std::string> poll() {
        // Reading the terminal from the background would stop the process.
        if (::isatty(STDIN_FILENO) && ::tcgetpgrp(STDIN_FILENO) != ::getpgrp())
            return std::nullopt;
        while (!closed_) {
            pollfd p{STDIN_FILENO, POLLIN, 0};
            if (::poll(&p, 1, 0) <= 0)
                break;
            char c = 0;
            const ssize_t n = ::read(STDIN_FILENO, &c, 1);
            if (n < 0 && errno == EINTR)
                break;
            closed_ = n <= 0;  // end of input ends the last line, too
            if (closed_ || c == '\n' || c == '\r') {
                if (auto link = take_line())
                    return link;
            } else if (c == 0x7f || c == '\b') {
                if (!line_.empty())
                    line_.pop_back();
            } else if (line_.size() < kMaxLine) {
                line_ += c;
            }
        }
        return std::nullopt;
    }

   private:
    static constexpr std::size_t kMaxLine = 1 << 20;

    std::optional<std::string> take_line() {
        std::string line;
        line.swap(line_);
        const std::size_t start = line.find_first_not_of(" \t");
        if (start == std::string::npos)
            return std::nullopt;
        line.erase(0, start);
        if (line.rfind("globalprotectcallback:", 0) == 0)
            return line;
        std::cerr << "gpclient: that is not a globalprotectcallback: link\n";
        return std::nullopt;
    }

    std::string line_;
    bool closed_ = false;
};

std::optional<std::string> ask_second_factor(const std::string& prompt) {
    std::cerr << "[auth] " << (prompt.empty() ? "second factor" : prompt) << ": " << std::flush;
    QuietTerminal quiet;
    std::string answer;
    const bool got = static_cast<bool>(std::getline(std::cin, answer));
    if (quiet.active())
        std::cerr << "\n";
    if (!got)
        return std::nullopt;
    while (!answer.empty() && answer.back() == '\r')
        answer.pop_back();
    return answer;
}

void print_usage() {
    std::cout
        << "usage: gpclient (--portal <host> | --gateway <host>) [options]\n"
           "\n"
           "server (one of):\n"
           "  --portal <host>                     sign in to a portal, then to one of its "
           "gateways\n"
           "  --gateway <host>                    sign in to a gateway directly\n"
           "\n"
           "auth mode (pick one):\n"
           "  --user <name> --password-on-stdin   direct credentials; password = one line on "
           "stdin\n"
           "  --credentials-file <path>           direct credentials from a 0600 file "
           "(username\\npassword\\n)\n"
           "  --browser-auth                      SAML sign-in in your browser; paste the\n"
           "                                       globalprotectcallback: link it ends with\n"
           "  --embedded-login                    SAML sign-in in a window of its own\n"
           "                                       (gpc-login); --login-window <path> for "
           "another\n"
           "  --remember-login                    keep the sign-in window's cookies for next "
           "time\n"
           "A second factor, if the server asks for one, is read from stdin.\n"
           "\n"
           "options:\n"
           "  --portal-gateway <name|address>     which of the portal's gateways (default: its "
           "best)\n"
           "  --base-url <url>                    server origin (default https://<host>)\n"
           "  --cookie-dir <dir>                  session cookie store (default\n"
           "                                       $XDG_RUNTIME_DIR/gpclient/cookies)\n"
           "  --tunnel <auto|openconnect|networkmanager>\n"
           "                                       who runs the VPN (default auto: libopenconnect\n"
           "                                       as root, otherwise NetworkManager)\n"
           "  --tunnel-proto <ipsec|ssl>          ESP with HTTPS fallback (default), or HTTPS "
           "only\n"
           "  --vpnc-script <path>                openconnect: sets up routes and DNS (default\n"
           "                                       /etc/vpnc/vpnc-script)\n"
           "  --interface <name>                  openconnect: name of the VPN interface\n"
           "  --no-tunnel                         sign in and keep the session without a tunnel\n"
           "  --gui-program <path>                GUI host for browser auth (URL on its stdin)\n"
           "  --posture-program <path>            posture check binary (fail closed on non-zero "
           "exit)\n"
           "  --posture-timeout-ms <n>            posture deadline (default 30000)\n"
           "  --check-interval-s <n>              how often the session is checked (default 300)\n"
           "  --verbose / -v                      trace the process to stderr (metadata only:\n"
           "                                       stages, URL paths, HTTP statuses; never "
           "credentials)\n"
           "\n"
           "security switches (shared):\n"
           "  --pin-cert <sha256>                 pin the server leaf certificate (portal and "
           "gateway)\n"
           "  --ca-bundle <path>                  CA bundle override (PEM)\n"
           "  --check-crl / --crl-bundle <path>   require valid CRLs (strictening)\n"
           "  --allow-redirect-host <host>        limit the SAML sign-in URL to these hosts\n"
           "  --ignore-tls-errors                 LENIENT: disable TLS validation (audited in "
           "logs)\n"
           "  --allow-remote-callback             LENIENT: allow non-loopback callback bind\n"
           "  --allow-insecure-key-file           LENIENT: relax 0600 checks on secret files\n"
           "  --http-connect-timeout-s <n> / --http-total-timeout-s <n> / --max-http-response "
           "<n>\n";
}

// gpc-login next to this program (a build tree), else where it is installed.
std::string find_login_window() {
    char self[PATH_MAX] = {};
    const ssize_t n = ::readlink("/proc/self/exe", self, sizeof self - 1);
    if (n > 0) {
        std::string path(self, static_cast<size_t>(n));
        path = path.substr(0, path.rfind('/')) + "/gpc-login";
        if (::access(path.c_str(), X_OK) == 0)
            return path;
    }
#ifdef GPC_LIBEXEC_DIR
    const std::string installed = GPC_LIBEXEC_DIR "/gpc-login";
    if (::access(installed.c_str(), X_OK) == 0)
        return installed;
#endif
    return "";
}

gp::client::ClientFlow::TransportFactory backend_factory(const gp::client::ClientConfig& cfg) {
    return [backend = cfg.tunnel_backend, options = cfg.backend_options] {
        return gp::tunnel::make_transport(backend, options);
    };
}

int report_failure(gp::client::ClientFlow& flow, const std::string& err) {
    std::cerr << "gpclient: " << (g_stop ? "interrupted" : err) << "\n";
    flow.stop();
    return g_stop ? 130 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    // Flush every write: the auth URL must show even when stdout is a pipe.
    std::cout << std::unitbuf;
    // No read-ahead: stdin is also read directly while waiting for a link.
    std::setvbuf(stdin, nullptr, _IONBF, 0);
    if (argc > 1 && (std::string(argv[1]) == "--help" || std::string(argv[1]) == "-h")) {
        print_usage();
        return 0;
    }

    // --verbose installs the process-wide trace sink. Lines are metadata only
    // (M-3); a mutex keeps lines atomic across the flow/check threads.
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--verbose" || a == "-v") {
            static std::mutex trace_mu;
            gp::trace::set_sink([&](const std::string& line) {
                std::lock_guard<std::mutex> lk(trace_mu);
                std::cerr << "[trace] " << line << "\n";
            });
            break;
        }
    }

    gp::client::ClientConfig cfg;
    std::string err;
    if (!gp::client::parse_gpclient_args(argc, argv, cfg, &err)) {
        std::cerr << "gpclient: " << err << "\n";
        return 2;
    }

    // Report exactly which security guarantees were weakened (or hardened).
    for (const auto& note : cfg.security.describe_policy())
        std::cout << "[policy] " << note << "\n";

    if (!cfg.login_window.empty()) {
        // A browser engine must not run as root; NetworkManager lets the
        // client run as you.
        if (::geteuid() == 0) {
            std::cerr << "gpclient: the sign-in window does not run as root; run gpclient as "
                         "your user\n";
            return 1;
        }
        if (cfg.login_window == "gpc-login") {
            cfg.login_window = find_login_window();
            if (cfg.login_window.empty()) {
                std::cerr << "gpclient: gpc-login is not installed (build with the desktop "
                             "libraries, or use --browser-auth)\n";
                return 1;
            }
        }
    }

    // Before any credential is asked for: can a tunnel be set up at all?
    gp::tunnel::Backend backend = gp::tunnel::Backend::Automatic;
    if (cfg.want_tunnel) {
        std::string why;
        backend = gp::tunnel::select_backend(cfg.tunnel_backend, &why);
        if (backend == gp::tunnel::Backend::Automatic) {
            std::cerr << "gpclient: no tunnel: " << why << "\n(--no-tunnel signs in without one)\n";
            return 1;
        }
        cfg.tunnel_backend = backend;
    }
    cfg.backend_options.cancelled = [] { return g_stop != 0; };

    LinkReader links;
    // Set while a pasted link is awaited. Released before anything else reads
    // the terminal: settings are restored in the reverse order of changing them.
    std::unique_ptr<QuietTerminal> quiet_paste;
    cfg.interrupted = [] { return g_stop != 0; };
    cfg.ask = [&quiet_paste](const std::string& prompt) {
        quiet_paste.reset();
        return ask_second_factor(prompt);
    };
    // A link is pasted only when the browser is the user's own.
    if (cfg.login_window.empty()) {
        cfg.poll_sign_in_link = [&links, &quiet_paste] {
            auto link = links.poll();
            if (link)
                quiet_paste.reset();
            return link;
        };
    }
    auto flow = gp::client::ClientFlow::create(cfg, &err);
    if (!flow) {
        std::cerr << "gpclient: " << err << "\n";
        return 1;
    }

    // Installed before the password is read, so that Ctrl-C at that prompt
    // still restores the terminal.
    install_signal_handlers();
    bool ok;
    if (cfg.browser_auth) {
        std::cout << "[auth] browser mode — waiting for the sign-in result...\n";
        ok = flow->run_browser_auth(
            backend_factory(cfg),
            [&quiet_paste](const gp::client::ClientFlow::SignInPage& page) {
                if (page.window) {
                    std::cout << "[auth] sign in to " << page.server_url
                              << " in the window that opened\n";
                    return;
                }
                std::cout << "[auth] open in your browser: " << page.auth_page_url << "\n"
                          << "[auth] then paste the globalprotectcallback: link here (input is "
                             "hidden),\n"
                          << "[auth] or POST it to " << page.callback_url << "\n";
                if (!page.default_browser) {
                    std::cout << "[auth] note: the server does not offer default-browser sign-in, "
                                 "so the browser may not end in such a link\n";
                }
                quiet_paste.reset();  // a second sign-in: restore before changing again
                quiet_paste = std::make_unique<QuietTerminal>(false);
            },
            &err);
        quiet_paste.reset();
    } else {
        gp::client::Credentials creds;
        bool have_credentials;
        {
            std::unique_ptr<QuietTerminal> quiet;
            if (cfg.password_on_stdin) {
                if (::isatty(STDIN_FILENO))
                    std::cerr << "Password: " << std::flush;
                quiet = std::make_unique<QuietTerminal>();
            }
            have_credentials = gp::client::read_direct_credentials(cfg, &creds, &err);
            if (quiet && quiet->active())
                std::cerr << "\n";
        }
        if (!have_credentials)
            return report_failure(*flow, g_stop ? "interrupted" : err);
        ok = flow->run_direct(creds, backend_factory(cfg), &err);
    }
    if (!ok)
        return report_failure(*flow, err);

    const auto& settings = flow->tunnel_settings();
    std::cout << "[session] gateway: " << flow->gateway_name() << ", address: "
              << (settings.ip_address.empty() ? settings.ip_address_v6 : settings.ip_address)
              << "\n";
    std::cout << "[tunnel] endpoint: " << flow->tunnel_endpoint() << "\n";
    if (cfg.want_tunnel)
        std::cout << "[tunnel] up via " << gp::tunnel::backend_name(backend) << "\n";
    if (const auto* m = flow->metadata()) {
        if (m->present) {
            std::cout << "[session] user=" << m->user;
            if (m->user_expires.has_value())
                std::cout << " expires=" << *m->user_expires;
            std::cout << "\n";
        }
    }
    std::cout << "[gpclient] session active — press Ctrl-C to disconnect\n";

    int failures_shown = 0;
    bool hip_shown = false;
    while (!g_stop && !flow->session_expired() && !flow->tunnel_lost()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        const int failures = flow->check_failures();
        if (failures != failures_shown && !flow->session_expired()) {
            failures_shown = failures;
            std::cerr << "gpclient: " << flow->last_check_error() << "\n";
        }
        if (!hip_shown && flow->hip_report_needed()) {
            hip_shown = true;
            std::cerr << "gpclient: the gateway asks for a HIP report, which this client does not "
                         "send; it may restrict access\n";
        }
    }
    if (flow->session_expired()) {
        std::cerr << "gpclient: the session has expired; run gpclient again to log in\n";
        flow->stop();
        return 1;
    }
    if (flow->tunnel_lost() && !g_stop) {
        std::cerr << "gpclient: the VPN tunnel went down\n";
        flow->stop();
        return 1;
    }

    std::cout << "\n[gpclient] shutting down (" << flow->session_checks() << " session checks)\n";
    flow->stop();
    return 0;
}
