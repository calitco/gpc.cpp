// Tests for the session controller behind the desktop app, against the fake
// portal and gateway.
#include <gp/session_controller.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "gp_test_server.h"
#include "test_framework.h"

using namespace gp::client;
using gp::test::FakeGlobalProtect;
namespace tunnel = gp::tunnel;

namespace {

struct TempDir {
    std::string path;
    TempDir() {
        char tmpl[] = "/tmp/gp_session_XXXXXX";
        const char* made = mkdtemp(tmpl);
        path = made ? made : "";
    }
    ~TempDir() {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }
};

struct FakeTransport : tunnel::TunnelTransport {
    explicit FakeTransport(std::shared_ptr<std::atomic<bool>> up) : up(std::move(up)) {}
    bool connect(const tunnel::TunnelConfig&, const std::string&, CertCallback,
                 std::string*) override {
        connected_ = true;
        return true;
    }
    void disconnect() override { connected_ = false; }
    bool connected() const override { return connected_ && *up; }
    std::string session_metadata_xml() const override { return ""; }
    std::shared_ptr<std::atomic<bool>> up;
    bool connected_ = false;
};

// Records every state the controller reports.
struct Recorder {
    std::mutex mu;
    std::vector<SessionStatus> seen;
    SessionController::Listener listener() {
        return [this](const SessionStatus& s) {
            std::lock_guard<std::mutex> lk(mu);
            seen.push_back(s);
        };
    }
    std::vector<SessionState> states() {
        std::lock_guard<std::mutex> lk(mu);
        std::vector<SessionState> out;
        for (const auto& s : seen)
            out.push_back(s.state);
        return out;
    }
    SessionStatus last() {
        std::lock_guard<std::mutex> lk(mu);
        return seen.empty() ? SessionStatus{} : seen.back();
    }
};

SessionController::Setup setup_for(const FakeGlobalProtect& server, const TempDir& dir,
                                   std::shared_ptr<std::atomic<bool>> up,
                                   const std::string& password = "secret123") {
    SessionController::Setup setup;
    setup.config.gateway.gateway_host = server.address();
    setup.config.gateway.base_url = server.base_url();
    setup.config.cookie_dir = dir.path + "/jar";
    setup.config.check_interval_s = 1;
    setup.config.ask_password = [password](const std::string&) {
        return std::optional<Credentials>(Credentials{"alice", password});
    };
    setup.transport = [up]() -> std::unique_ptr<tunnel::TunnelTransport> {
        return std::make_unique<FakeTransport>(up);
    };
    return setup;
}

bool wait_for_state(SessionController& c, SessionState state) {
    for (int i = 0; i < 200 && c.status().state != state; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    return c.status().state == state;
}

using S = SessionState;

}  // namespace

TEST(session, connects_reports_and_disconnects) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    Recorder r;
    auto up = std::make_shared<std::atomic<bool>>(true);
    {
        SessionController c(r.listener());
        CHECK(!c.busy());
        REQUIRE(c.connect(setup_for(server, dir, up)));
        CHECK(!c.connect(setup_for(server, dir, up)));  // one at a time
        REQUIRE(wait_for_state(c, S::Connected));
        const auto status = c.status();
        CHECK_EQ(status.server, server.address());
        CHECK_EQ(status.gateway, server.address());
        CHECK_EQ(status.user, std::string("alice"));
        CHECK_EQ(status.address, std::string("10.9.8.7"));
        CHECK(status.expires.has_value());
        c.disconnect();
        c.wait();
        CHECK(!c.busy());
    }
    CHECK(r.states() == (std::vector<S>{S::Connecting, S::Connected, S::Disconnecting, S::Idle}));
    CHECK(r.last().problem.empty());
    CHECK(!r.last().dropped);
    CHECK_EQ(server.count("/ssl-vpn/logout.esp"), 1);
}

TEST(session, reports_a_failed_sign_in) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    Recorder r;
    SessionController c(r.listener());
    REQUIRE(c.connect(setup_for(server, dir, std::make_shared<std::atomic<bool>>(true), "wrong")));
    c.wait();
    CHECK(r.states() == (std::vector<S>{S::Connecting, S::Idle}));
    CHECK(r.last().problem.find("invalid username or password") != std::string::npos);
    CHECK(!r.last().dropped);
    // The controller can be used again.
    REQUIRE(c.connect(setup_for(server, dir, std::make_shared<std::atomic<bool>>(true))));
    CHECK(wait_for_state(c, S::Connected));
}

TEST(session, cancelling_while_a_question_is_open_is_not_an_error) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    Recorder r;
    SessionController c(r.listener());
    std::atomic<bool> asked{false}, answer{false};
    auto setup = setup_for(server, dir, std::make_shared<std::atomic<bool>>(true));
    setup.config.ask_password = [&](const std::string&) -> std::optional<Credentials> {
        asked = true;
        while (!answer)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        return std::nullopt;  // the dialog was closed
    };
    REQUIRE(c.connect(std::move(setup)));
    while (!asked)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    c.disconnect();
    answer = true;
    c.wait();
    CHECK(r.last().state == S::Idle);
    CHECK(r.last().problem.empty());
}

TEST(session, a_dropped_tunnel_or_session_is_reported_as_such) {
    for (const bool expire : {false, true}) {
        FakeGlobalProtect server;
        REQUIRE(server.start());
        TempDir dir;
        Recorder r;
        auto up = std::make_shared<std::atomic<bool>>(true);
        SessionController c(r.listener());
        REQUIRE(c.connect(setup_for(server, dir, up)));
        REQUIRE(wait_for_state(c, S::Connected));
        if (expire)
            server.expire_session = true;
        else
            *up = false;
        REQUIRE(wait_for_state(c, S::Idle));
        const auto status = c.status();
        CHECK(status.dropped);
        CHECK(status.problem.find(expire ? "expired" : "tunnel") != std::string::npos);
        CHECK_EQ(server.count("/ssl-vpn/logout.esp"), expire ? 0 : 1);
    }
}

TEST(session, destroying_the_controller_ends_the_session) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    Recorder r;
    {
        SessionController c(r.listener());
        REQUIRE(c.connect(setup_for(server, dir, std::make_shared<std::atomic<bool>>(true))));
        REQUIRE(wait_for_state(c, S::Connected));
    }
    CHECK(r.last().state == S::Idle);
    CHECK_EQ(server.count("/ssl-vpn/logout.esp"), 1);
}

int main() {
    return gp::test::Registry::instance().run_all();
}
