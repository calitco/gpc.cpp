// Runs one VPN session at a time for a user interface: ClientFlow on a thread of
// its own, with state changes reported as they happen. It has no toolkit code,
// so the desktop app's behavior is tested without a display.
#pragma once

#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

#include "gp/client_flow.h"

namespace gp::client {

enum class SessionState { Idle, Connecting, Connected, Disconnecting };

struct SessionStatus {
    SessionState state = SessionState::Idle;
    std::string server;   // the portal or gateway asked for
    std::string gateway;  // the gateway in use
    std::string user;
    std::string address;
    std::optional<std::chrono::system_clock::time_point> expires;
    bool hip_report_needed = false;
    // Back to Idle: what went wrong; empty when the user ended it.
    std::string problem;
    // The session ended by itself, which is worth telling the user.
    bool dropped = false;
};

class SessionController {
   public:
    // Called on the session's thread after every change.
    using Listener = std::function<void(const SessionStatus&)>;

    // One connection. The config's hooks (ask_password, ask, choose_gateway,
    // poll_sign_in_link) are called on the session's thread and may block there;
    // after disconnect() the caller has to let a blocked one return.
    // config.interrupted is set by the controller.
    struct Setup {
        ClientConfig config;
        ClientFlow::TransportFactory transport;
        ClientFlow::SignInHook on_sign_in;
    };

    explicit SessionController(Listener listener);
    ~SessionController();  // disconnects and waits
    SessionController(const SessionController&) = delete;
    SessionController& operator=(const SessionController&) = delete;

    // Start connecting; false while a session is in progress.
    bool connect(Setup setup);
    // Cancel connecting, or end the session. Returns at once.
    void disconnect();
    bool busy() const;  // not Idle
    SessionStatus status() const;
    void wait();  // until the session's thread has ended

   private:
    void run(Setup setup);
    void publish(const SessionStatus& status);
    bool cancelled() const;

    const Listener listener_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    SessionStatus status_;
    bool cancel_ = false;
    std::thread thread_;
};

}  // namespace gp::client
