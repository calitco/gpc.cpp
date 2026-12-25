// GUI launch layer — port of the Rust `launch-gui` seam. The real Tauri
// webview cannot be rendered here (no display, and Tauri is a Rust framework),
// so this module ports what matters security-wise: the LAUNCH PROTOCOL.
//
//  - The auth URL (which embeds the one-time callback token) is passed to the
//    child over STDIN — one line, then EOF — NEVER via argv. This fixes H-3
//    by construction for any GUI host that reads its URL from stdin (the
//    Rust Tauri app already did this with --read-secrets-on-stdin).
//  - Hard deadline: a hung webview is killed after timeout_ms instead of
//    blocking the client forever.
//  - stdout capture is capped; stderr is inherited so GUI logs reach the
//    operator's terminal (they are not secret material).
//
// Child protocol: read one line from stdin (the URL), open it, exit 0 on
// success / non-zero on failure.
#pragma once

#include <sys/types.h>

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace gp::gui {

struct GuiConfig {
    std::string program;            // GUI host binary (Tauri app, webview wrapper, ...)
    std::vector<std::string> args;  // static args only — never the URL
    int timeout_ms = 30000;
    size_t max_stdout_bytes = 1 << 20;
    // GuiProcess: keep the child's stdout for read_line() instead of passing
    // it to the caller's stderr.
    bool capture_output = false;
};

struct GuiResult {
    bool completed = false;  // child exited (any code) within the deadline
    bool timed_out = false;
    bool spawn_failed = false;
    int exit_code = -1;
    std::string stdout_text;  // capped at max_stdout_bytes
};

// Launch the GUI with `url` delivered on stdin and wait for it (up to
// cfg.timeout_ms). The URL never appears in the child's argv (verifiable via
// /proc/<pid>/cmdline).
GuiResult launch(const GuiConfig& cfg, const std::string& url);

// A GUI host that keeps running while the caller waits for the sign-in to
// finish. Its stdout goes to the caller's stderr, unless captured.
class GuiProcess {
   public:
    // Start cfg.program, deliver `url` on its stdin and return at once; nullptr
    // when it cannot be run. cfg.timeout_ms does not apply: the caller decides
    // when to stop it.
    static std::unique_ptr<GuiProcess> start(const GuiConfig& cfg, const std::string& url);
    ~GuiProcess();  // stop()
    GuiProcess(const GuiProcess&) = delete;
    GuiProcess& operator=(const GuiProcess&) = delete;
    // Ask the child to exit (SIGTERM), kill it after grace_ms, and reap it.
    void stop(int grace_ms = 2000);
    // With capture_output: the next complete line the child has printed, if
    // there is one. Never blocks.
    std::optional<std::string> read_line();
    // The exit status once the child has exited (128 + signal when killed). Its
    // remaining output can still be read.
    std::optional<int> exit_status();

   private:
    GuiProcess(pid_t pid, int output_fd, size_t max_bytes)
        : pid_(pid), output_fd_(output_fd), max_bytes_(max_bytes) {}
    void drain_output();
    pid_t pid_ = -1;
    std::optional<int> status_;
    int output_fd_ = -1;
    size_t max_bytes_ = 0;
    std::string output_;  // captured, not yet returned by read_line()
};

}  // namespace gp::gui