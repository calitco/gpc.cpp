#include "gp/auth_server.h"

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <sstream>
#include <thread>

#include "gp/html_escape.h"
#include "gp/random.h"
#include "gp/trace.h"
#include "net_common.h"

namespace gp::auth {

namespace {
// Each connection gets this long for its whole request, however it paces it.
constexpr std::chrono::seconds kConnectionDeadline{5};
constexpr std::size_t kMaxConnections = 16;
}  // namespace

struct AuthServer::Impl {
    const SecurityOptions& opts;
    net::TcpListener listener;  // used only by the worker while it runs
    std::string token;
    uint16_t port = 0;
    std::string bind_address;
    AuthServerConfig cfg;
    bool started = false;
    std::atomic<bool> stopped{false};
    std::thread worker;
    std::mutex stop_mu;  // serializes stop() callers
    std::mutex m;        // guards the fields below
    std::condition_variable cv;
    bool claimed = false;  // a visit, a limit or stop() owns the one-shot
    bool done = false;     // result is published
    AuthServerResult result;

    explicit Impl(const SecurityOptions& o) : opts(o) {}

    // Claim the one-shot. Exactly one caller wins.
    bool claim() {
        std::lock_guard<std::mutex> lk(m);
        if (claimed)
            return false;
        claimed = true;
        return true;
    }

    void publish(AuthServerResult::Status status, std::string reason) {
        GP_TRACE("auth-server: ", reason);  // reasons are log-safe (no tokens)
        {
            std::lock_guard<std::mutex> lk(m);
            result.status = status;
            result.reason = std::move(reason);
            done = true;
        }
        cv.notify_all();
    }

    bool finished() {
        std::lock_guard<std::mutex> lk(m);
        return done;
    }

    void handle(int fd, net::Deadline deadline);
};

AuthServer::AuthServer(const SecurityOptions& opts) : impl_(std::make_unique<Impl>(opts)) {}

AuthServer::~AuthServer() {
    stop();
}

namespace {
// The identity provider gets the request the gateway made, by way of a form
// that submits itself.
std::string render_post_page(const html::Form& form) {
    std::ostringstream oss;
    oss << "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">\n"
        << "<title>Signing in</title></head>\n<body>\n"
        << "<form id=\"saml\" method=\"post\" action=\"" << html::escape_text(form.action)
        << "\">\n";
    for (const auto& [name, value] : form.fields) {
        oss << "<input type=\"hidden\" name=\"" << html::escape_text(name) << "\" value=\""
            << html::escape_text(value) << "\">\n";
    }
    // Called through the prototype: a field named "submit" would hide submit().
    oss << "<button type=\"submit\">Continue to sign in</button>\n</form>\n"
        << "<script>HTMLFormElement.prototype.submit.call(document.getElementById('saml'));"
        << "</script>\n</body></html>\n";
    return oss.str();
}

// Locally generated template. The ONLY dynamic values are escaped before
// interpolation; there is no path where raw portal HTML reaches the page.
std::string render_page(const AuthServerConfig& cfg) {
    std::ostringstream oss;
    oss << "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">\n"
        << "<title>" << html::escape_text(cfg.page_title) << "</title></head>\n"
        << "<body style=\"font-family:sans-serif;max-width:640px;margin:2em auto;\">\n"
        << "<h1>" << html::escape_text(cfg.page_title) << "</h1>\n"
        << "<p>Your browser is being used to complete a GlobalProtect "
           "authentication request.</p>\n";
    if (!cfg.portal_display_url.empty()) {
        oss << "<p>Portal: <code>" << html::escape_text(cfg.portal_display_url) << "</code></p>\n";
    }
    oss << "<p>If you did not start a VPN connection, close this page.</p>\n"
        << "</body></html>\n";
    return oss.str();
}
}  // namespace

bool AuthServer::start(const AuthServerConfig& cfg, std::string* err) {
    auto& im = *impl_;
    if (im.started) {
        if (err)
            *err = "server already started";
        return false;
    }

    // Non-loopback bind requires the explicit opt-in switch. This is enforced
    // at the API level, not only in CLI parsing.
    if (!net::TcpListener::is_loopback(cfg.bind_address) && !im.opts.allow_remote_callback_bind) {
        if (err)
            *err = "refusing to bind " + cfg.bind_address +
                   ": non-loopback bind requires --allow-remote-callback";
        return false;
    }

    // Fail closed on a malformed redirect target instead of panicking/hanging.
    if (cfg.redirect_url.has_value() &&
        !html::valid_redirect_target(*cfg.redirect_url, im.opts.allowed_redirect_hosts)) {
        if (err)
            *err = "refusing to serve: invalid redirect target '" + *cfg.redirect_url + "'";
        return false;
    }

    if (cfg.post_form.has_value() &&
        !html::valid_redirect_target(cfg.post_form->action, im.opts.allowed_redirect_hosts)) {
        if (err)
            *err = "refusing to serve: invalid form target '" + cfg.post_form->action + "'";
        return false;
    }

    im.token = rand::to_base64url(rand::random_bytes(32));
    if (!im.listener.bind_to(cfg.bind_address, cfg.port)) {
        if (err)
            *err = "cannot bind auth server to " + cfg.bind_address;
        return false;
    }
    im.port = im.listener.port();
    im.bind_address = cfg.bind_address;
    im.cfg = cfg;
    im.started = true;
    im.worker = std::thread([this] { worker_loop(); });
    GP_TRACE("auth-server: listening on ", cfg.bind_address, ":", im.port,
             " (one-shot URL hidden)");
    return true;
}

void AuthServer::Impl::handle(int fd, net::Deadline deadline) {
    net::set_send_timeout(fd, 5000);
    net::ParsedRequest req;
    if (!net::parse_request_head(fd, req, 8192, deadline))
        return;

    const std::string want_path = "/" + token;
    const bool path_ok = req.path.size() == want_path.size() &&
                         rand::constant_time_equals(req.path.data(), req.path.size(),
                                                    want_path.data(), want_path.size());
    if (!path_ok || (req.method != "GET" && req.method != "HEAD")) {
        net::send_response(fd, "404 Not Found", "not found");  // uniform: no token oracle
        return;
    }
    if (req.content_length > 65536) {
        net::send_response(fd, "413 Payload Too Large", "too large");
        return;
    }
    if (!claim()) {
        net::send_response(fd, "404 Not Found", "not found");
        return;
    }
    // Valid visit: consume the one-shot.
    if (cfg.redirect_url.has_value()) {
        net::send_response_ext(fd, "302 Found", "", "text/plain",
                               {"Location: " + *cfg.redirect_url});
    } else {
        net::send_response(fd, "200 OK",
                           cfg.post_form ? render_post_page(*cfg.post_form) : render_page(cfg),
                           "text/html; charset=utf-8");
    }
    publish(AuthServerResult::Status::Visited, "one-shot URL visited");
}

void AuthServer::worker_loop() {
    auto& im = *impl_;
    const auto deadline = net::Clock::now() + im.opts.auth_server_timeout;
    net::ConnectionSet connections(kMaxConnections);
    std::size_t total_requests = 0;

    while (!im.stopped.load() && !im.finished()) {
        if (total_requests >= im.opts.max_auth_server_requests) {
            connections.join_all();  // one of them may be the valid visit
            if (im.claim()) {
                im.publish(AuthServerResult::Status::RequestLimit,
                           "request cap reached without a valid visit");
            }
            break;
        }
        const auto now = net::Clock::now();
        if (now >= deadline) {
            if (im.claim()) {
                im.publish(
                    AuthServerResult::Status::Timeout,
                    "deadline reached (" + std::to_string(total_requests) + " request(s) seen)");
            }
            break;
        }
        // Accept in short slices so stop() and the deadline are noticed.
        const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - now).count();
        const int cfd =
            im.listener.accept_with_timeout(static_cast<int>(std::min<long long>(left, 100)));
        if (cfd < 0)
            continue;
        ++total_requests;
        const auto conn_deadline = std::min(net::Clock::now() + kConnectionDeadline, deadline);
        connections.spawn(cfd, [&im, conn_deadline](int fd) { im.handle(fd, conn_deadline); });
    }
    if (!im.stopped.load() && !im.finished())
        connections.join_all();  // let the visit in progress finish
    im.listener.close_fd();
    connections.close_all();
}

uint16_t AuthServer::port() const {
    return impl_->port;
}
const std::string& AuthServer::token() const {
    return impl_->token;
}
std::string AuthServer::url() const {
    return "http://" + impl_->bind_address + ":" + std::to_string(impl_->port) + "/" + impl_->token;
}

AuthServerResult AuthServer::wait_for_visit() {
    auto& im = *impl_;
    if (!im.started) {
        AuthServerResult r;
        r.status = AuthServerResult::Status::Error;
        r.reason = "server not started";
        return r;
    }
    std::unique_lock<std::mutex> lk(im.m);
    im.cv.wait(lk, [&] { return im.done; });
    return im.result;
}

void AuthServer::stop() {
    auto& im = *impl_;
    std::lock_guard<std::mutex> stop_lk(im.stop_mu);
    if (!im.started)
        return;
    im.stopped.store(true);
    if (im.worker.joinable())
        im.worker.join();
    im.listener.close_fd();
    // Wake anyone still waiting.
    if (im.claim())
        im.publish(AuthServerResult::Status::Cancelled, "cancelled by stop()");
    GP_TRACE("auth-server: stopped");
}

}  // namespace gp::auth
