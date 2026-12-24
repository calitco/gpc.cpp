// Tests for gp::gui — URL-via-stdin launch protocol (H-3 fix), deadline kill.
#include <sys/resource.h>

#include <chrono>

#include "gp/gui.h"
#include "test_framework.h"

using gp::gui::GuiConfig;
using gp::gui::GuiResult;

namespace {
const std::string kUrl = "https://127.0.0.1:8443/callback?token=abc123";
}  // namespace

TEST(gui, url_delivered_via_stdin) {
    GuiConfig cfg;
    cfg.program = "/bin/cat";  // echoes stdin back: proves delivery
    GuiResult r = gp::gui::launch(cfg, kUrl);
    CHECK(r.completed);
    CHECK(!r.timed_out);
    CHECK_EQ(r.exit_code, 0);
    CHECK_EQ(r.stdout_text, kUrl + "\n");
}

TEST(gui, url_never_in_argv) {
    // Child prints its own argv. If the URL leaked into arguments it would show
    // up here; it must not (the URL travels on stdin only).
    GuiConfig cfg;
    cfg.program = "/bin/sh";
    cfg.args = {"-c", "printf '%s\\n' \"$@\""};
    GuiResult r = gp::gui::launch(cfg, kUrl);
    CHECK(r.completed);
    CHECK_EQ(r.exit_code, 0);
    CHECK(r.stdout_text.find("token=abc123") == std::string::npos);
}

TEST(gui, timeout_kills_hung_gui) {
    GuiConfig cfg;
    cfg.program = "/bin/sleep";
    cfg.args = {"5"};
    cfg.timeout_ms = 300;
    GuiResult r = gp::gui::launch(cfg, kUrl);
    CHECK(r.timed_out);
    CHECK(!r.completed);
    CHECK_EQ(r.exit_code, 128 + 9);
}

TEST(gui, nonzero_exit_reported) {
    GuiConfig cfg;
    cfg.program = "/bin/sh";
    cfg.args = {"-c", "read u; exit 3"};
    GuiResult r = gp::gui::launch(cfg, kUrl);
    CHECK(r.completed);
    CHECK_EQ(r.exit_code, 3);
}

TEST(gui, missing_program_reports_spawn_failure) {
    GuiConfig cfg;
    cfg.program = "/nonexistent/gui-host";
    GuiResult r = gp::gui::launch(cfg, kUrl);
    CHECK(r.spawn_failed);
    CHECK(!r.completed);
}

// A child that exits without reading its stdin must not kill us (SIGPIPE).
TEST(gui, child_that_does_not_read_is_not_fatal) {
    GuiConfig cfg;
    cfg.program = "/bin/true";
    const std::string huge(1 << 20, 'x');  // more than a pipe buffer holds
    GuiResult r = gp::gui::launch(cfg, huge);
    CHECK(r.completed);
    CHECK_EQ(r.exit_code, 0);
}

// Closing stdout early must not turn the wait into a busy loop.
TEST(gui, closed_stdout_does_not_spin) {
    GuiConfig cfg;
    cfg.program = "/bin/sh";
    cfg.args = {"-c", "read u; exec >&-; sleep 1"};
    rusage before{}, after{};
    getrusage(RUSAGE_SELF, &before);
    GuiResult r = gp::gui::launch(cfg, kUrl);
    getrusage(RUSAGE_SELF, &after);
    CHECK(r.completed);
    auto seconds = [](const rusage& u) {
        return u.ru_utime.tv_sec + u.ru_stime.tv_sec +
               (u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1e6;
    };
    CHECK(seconds(after) - seconds(before) < 0.5);
}

TEST(gui, background_process_starts_and_stops) {
    GuiConfig cfg;
    cfg.program = "/bin/sh";
    cfg.args = {"-c", "read u; sleep 30"};
    const auto t0 = std::chrono::steady_clock::now();
    auto p = gp::gui::GuiProcess::start(cfg, kUrl);
    REQUIRE(p != nullptr);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(2));  // did not wait
    p->stop();
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5));

    cfg.program = "/nonexistent/gui-host";
    CHECK(gp::gui::GuiProcess::start(cfg, kUrl) == nullptr);
}

int main() {
    return gp::test::Registry::instance().run_all();
}