#include "gp/callback_listener.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdlib>
#include <mutex>
#include <thread>

#include "gp/random.h"
#include "gp/trace.h"
#include "net_common.h"

namespace gp::auth {

namespace {
// Each connection gets this long for its whole request, however it paces it.
constexpr std::chrono::seconds kConnectionDeadline{5};
constexpr std::size_t kMaxConnections = 16;
}  // namespace

struct CallbackListener::Impl {
    const SecurityOptions& opts;
    net::TcpListener listener;  // used only by the worker while it runs
    std::string token;
    uint16_t port = 0;
    std::string port_file;
    std::atomic<bool> stopped{false};
    std::atomic<int> rejected{0};
    std::thread worker;
    std::mutex stop_mu;  // serializes stop() callers
    std::mutex m;        // guards the fields below
    std::condition_variable cv;
    bool started = false;
    bool claimed = false;  // a delivery, the deadline or stop() owns the one-shot
    bool done = false;     // result is published
    bool waited = false;   // wait_for_callback() already returned the result
    CallbackResult result;

    explicit Impl(const SecurityOptions& o) : opts(o) {}

    // Claim the one-shot. Exactly one caller wins.
    bool claim() {
        std::lock_guard<std::mutex> lk(m);
        if (claimed)
            return false;
        claimed = true;
        return true;
    }

    void publish(CallbackResult::Status status, std::string reason, std::string payload = "") {
        // Reasons are log-safe: byte counts and rejection tallies, never the
        // payload itself (M-3).
        GP_TRACE("callback: ", reason);
        {
            std::lock_guard<std::mutex> lk(m);
            result.status = status;
            result.reason = std::move(reason);
            result.payload = std::move(payload);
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

void CallbackListener::Impl::handle(int fd, net::Deadline deadline) {
    net::set_send_timeout(fd, 5000);
    net::ParsedRequest req;
    if (!net::parse_request_head(fd, req, 8192, deadline))
        return;  // garbage or slow connection: ignore, keep waiting

    const std::string want_path = "/" + token;
    // Lengths are not secret; only compare bytes constant-time when equal.
    const bool token_ok = req.path.size() == want_path.size() &&
                          rand::constant_time_equals(req.path.data(), req.path.size(),
                                                     want_path.data(), want_path.size());

    if (!token_ok || (req.method != "GET" && req.method != "POST")) {
        // Uniform 404: no oracle about whether the token was close/correct.
        net::send_response(fd, "404 Not Found", "not found");
        ++rejected;
    } else if (req.content_length == 0) {
        // A clicked link or a prefetch carries no payload: keep the one-shot.
        net::send_response(fd, "405 Method Not Allowed", "POST the callback payload to this URL");
        ++rejected;
    } else if (req.content_length > opts.max_callback_payload_bytes) {
        // Oversized: refuse BEFORE reading anything (no unbounded read).
        net::send_response(fd, "413 Payload Too Large", "payload too large");
        ++rejected;
    } else {
        std::string body;
        if (!net::read_body(fd, body, req.content_length, req.extra, deadline))
            return;  // incomplete body: ignore, keep waiting
        if (!claim()) {
            net::send_response(fd, "404 Not Found", "not found");
            return;
        }
        // Answer before publishing: once published, the listener may shut the
        // connection down.
        net::send_response(fd, "200 OK", "ok");
        const std::string reason = "delivered (" + std::to_string(body.size()) + " bytes)";
        publish(CallbackResult::Status::Delivered, reason, std::move(body));
    }
}

CallbackListener::CallbackListener(const SecurityOptions& opts)
    : impl_(std::make_unique<Impl>(opts)) {}

CallbackListener::~CallbackListener() {
    stop();
}

uint16_t CallbackListener::port() const {
    return impl_->port;
}
const std::string& CallbackListener::token() const {
    return impl_->token;
}
std::string CallbackListener::url_path() const {
    return "/" + impl_->token;
}
const std::string& CallbackListener::port_file() const {
    return impl_->port_file;
}

bool CallbackListener::start(std::string* err) {
    auto& im = *impl_;
    auto fail = [&](const char* msg) {
        if (err)
            *err = msg;
        return false;
    };
    if (im.worker.joinable() || im.stopped.load())
        return fail("callback listener already used");
    im.token = rand::to_base64url(rand::random_bytes(32));  // 256-bit token
    if (!im.listener.bind_to("127.0.0.1", 0))
        return fail("cannot bind callback listener to 127.0.0.1");
    im.port = im.listener.port();

    // Port file, 0600. Its name is random and unrelated to the token (names in
    // a shared directory are visible to everyone). The token is not in the
    // file either: reading the port is not enough to inject a payload.
    const char* tmpdir = std::getenv("TMPDIR");
    const std::string dir = (tmpdir && *tmpdir) ? tmpdir : "/tmp";
    const std::string path = dir + "/gp_callback_port." + std::to_string(::getpid()) + "." +
                             rand::to_hex(rand::random_bytes(8));
    const int fd =
        ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return fail("cannot create port file");
    // fchmod defeats a restrictive or permissive umask.
    ::fchmod(fd, 0600);
    const std::string content = std::to_string(im.port);
    const ssize_t n = ::write(fd, content.data(), content.size());
    ::close(fd);
    if (n != static_cast<ssize_t>(content.size())) {
        ::unlink(path.c_str());
        return fail("short write to port file");
    }
    im.port_file = path;
    {
        std::lock_guard<std::mutex> lk(im.m);
        im.started = true;
    }
    im.worker = std::thread([this] { worker_loop(); });
    GP_TRACE("callback: listener on 127.0.0.1:", im.port, " (one-shot path hidden)");
    return true;
}

void CallbackListener::worker_loop() {
    auto& im = *impl_;
    const auto deadline = net::Clock::now() + im.opts.callback_timeout;
    net::ConnectionSet connections(kMaxConnections);

    while (!im.stopped.load() && !im.finished()) {
        const auto now = net::Clock::now();
        if (now >= deadline) {
            // Unless a delivery is being answered right now, give up.
            if (im.claim()) {
                im.publish(CallbackResult::Status::Timeout,
                           "deadline reached without valid delivery (" +
                               std::to_string(im.rejected.load()) + " rejected connection(s))");
            }
            break;
        }
        // Accept in short slices so stop() and the deadline are noticed.
        const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - now).count();
        const int cfd = im.listener.accept_with_timeout(
            static_cast<int>(std::min<long long>(left, 100)));
        if (cfd < 0)
            continue;
        const auto conn_deadline = std::min(net::Clock::now() + kConnectionDeadline, deadline);
        connections.spawn(cfd, [&im, conn_deadline](int fd) { im.handle(fd, conn_deadline); });
    }
    if (!im.stopped.load() && !im.finished())
        connections.join_all();  // let the delivery in progress finish
    im.listener.close_fd();
    ::unlink(im.port_file.c_str());
    connections.close_all();
}

std::optional<CallbackResult> CallbackListener::wait_for_callback(
    std::chrono::milliseconds max_wait) {
    auto& im = *impl_;
    std::unique_lock<std::mutex> lk(im.m);
    if (!im.started) {
        CallbackResult r;
        r.status = CallbackResult::Status::Error;
        r.reason = "listener not started";
        return r;
    }
    if (im.waited) {
        // One-shot already consumed by an earlier wait.
        CallbackResult r;
        r.status = im.result.status == CallbackResult::Status::Delivered
                       ? CallbackResult::Status::AlreadyDelivered
                       : im.result.status;
        r.reason = "one-shot already consumed";
        return r;
    }
    if (!im.cv.wait_for(lk, max_wait, [&] { return im.done; }))
        return std::nullopt;
    im.waited = true;
    return im.result;
}

CallbackResult CallbackListener::wait_for_callback() {
    for (;;) {
        if (auto r = wait_for_callback(std::chrono::hours(1)))
            return *r;
    }
}

void CallbackListener::stop() {
    auto& im = *impl_;
    std::lock_guard<std::mutex> stop_lk(im.stop_mu);
    im.stopped.store(true);
    if (im.worker.joinable())
        im.worker.join();
    im.listener.close_fd();
    bool started;
    {
        std::lock_guard<std::mutex> lk(im.m);
        started = im.started;
    }
    // Wake anyone still waiting.
    if (started && im.claim())
        im.publish(CallbackResult::Status::Cancelled, "cancelled by stop()");
    GP_TRACE("callback: listener stopped");
}

}  // namespace gp::auth
