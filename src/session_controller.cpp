// Session control for user interfaces — see include/gp/session_controller.h.
#include "gp/session_controller.h"

#include <utility>

#include "gp/trace.h"

namespace gp::client {

namespace {
constexpr std::chrono::milliseconds kPoll{200};
}  // namespace

SessionController::SessionController(Listener listener) : listener_(std::move(listener)) {}

SessionController::~SessionController() {
    disconnect();
    wait();
}

bool SessionController::connect(Setup setup) {
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (status_.state != SessionState::Idle)
            return false;
        status_ = SessionStatus{};
        status_.state = SessionState::Connecting;
        status_.server = setup.config.gateway.gateway_host;
        cancel_ = false;
    }
    wait();  // the previous session's thread has finished its work
    thread_ = std::thread([this, setup = std::move(setup)]() mutable { run(std::move(setup)); });
    return true;
}

void SessionController::disconnect() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        cancel_ = true;
    }
    cv_.notify_all();
}

bool SessionController::busy() const {
    std::lock_guard<std::mutex> lk(mu_);
    return status_.state != SessionState::Idle;
}

SessionStatus SessionController::status() const {
    std::lock_guard<std::mutex> lk(mu_);
    return status_;
}

void SessionController::wait() {
    if (thread_.joinable())
        thread_.join();
}

bool SessionController::cancelled() const {
    std::lock_guard<std::mutex> lk(mu_);
    return cancel_;
}

void SessionController::publish(const SessionStatus& status) {
    {
        std::lock_guard<std::mutex> lk(mu_);
        status_ = status;
    }
    if (listener_)
        listener_(status);
}

void SessionController::run(Setup setup) {
    SessionStatus s = status();
    publish(s);
    setup.config.interrupted = [this] { return cancelled(); };

    std::string err;
    auto flow = ClientFlow::create(setup.config, &err);
    const bool connected = flow && flow->run(setup.transport, setup.on_sign_in, &err);
    if (!connected) {
        s.state = SessionState::Idle;
        s.problem = cancelled() ? "" : err;
        flow.reset();
        publish(s);
        return;
    }

    s.state = SessionState::Connected;
    s.gateway = flow->gateway_name();
    s.user = flow->user();
    const auto& settings = flow->tunnel_settings();
    s.address = settings.ip_address.empty() ? settings.ip_address_v6 : settings.ip_address;
    s.expires = flow->session_expires();
    publish(s);

    for (;;) {
        {
            std::unique_lock<std::mutex> lk(mu_);
            if (cv_.wait_for(lk, kPoll, [this] { return cancel_; }))
                break;
        }
        if (flow->session_expired()) {
            s.problem = "the session has expired";
            s.dropped = true;
            break;
        }
        if (flow->tunnel_lost()) {
            s.problem = "the VPN tunnel went down";
            s.dropped = true;
            break;
        }
        if (flow->hip_report_needed() && !s.hip_report_needed) {
            s.hip_report_needed = true;
            publish(s);
        }
    }

    s.state = SessionState::Disconnecting;
    publish(s);
    flow->stop();  // disconnect and log out
    flow.reset();
    s.state = SessionState::Idle;
    publish(s);
}

}  // namespace gp::client
