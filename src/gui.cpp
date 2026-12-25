// GUI launch implementation. See include/gp/gui.h for the protocol and the
// H-3 property (URL via stdin, never argv).
#include "gp/gui.h"

#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstring>

#include "process_util.h"

namespace gp::gui {

namespace {

int wait_blocking(pid_t pid) {
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    return status;
}

// Start the GUI host with `url` on its stdin and `stdout_fd` as its stdout
// (stderr is inherited: GUI logs are not secret material). Returns the pid, or
// -1 when the program could not be run.
pid_t spawn_with_url(const GuiConfig& cfg, const std::string& url, int stdout_fd) {
    if (cfg.program.empty() || url.find('\n') != std::string::npos)
        return -1;

    int in_pipe[2] = {-1, -1};    // parent -> child stdin (carries the URL)
    int exec_pipe[2] = {-1, -1};  // child signals exec failure
    auto close_pipes = [&] {
        for (int fd : {in_pipe[0], in_pipe[1], exec_pipe[0], exec_pipe[1]}) {
            if (fd >= 0)
                ::close(fd);
        }
    };
    if (pipe2(in_pipe, O_CLOEXEC) != 0 || pipe2(exec_pipe, O_CLOEXEC) != 0) {
        close_pipes();
        return -1;
    }
    // argv is built before fork: no allocation in the child.
    std::vector<const char*> argv{cfg.program.c_str()};
    for (const auto& a : cfg.args)
        argv.push_back(a.c_str());  // static args only, never the URL
    argv.push_back(nullptr);

    const pid_t pid = fork();
    if (pid < 0) {
        close_pipes();
        return -1;
    }
    if (pid == 0) {
        dup2(in_pipe[0], STDIN_FILENO);  // dup2 clears close-on-exec
        dup2(stdout_fd, STDOUT_FILENO);
        execvp(cfg.program.c_str(), const_cast<char* const*>(argv.data()));
        const char sig = 'E';
        const ssize_t wn = write(exec_pipe[1], &sig, 1);
        (void)wn;
        _exit(127);
    }

    ::close(in_pipe[0]);
    ::close(exec_pipe[1]);
    // A child that exits without reading must not kill us with SIGPIPE.
    const std::string payload = url + "\n";
    proc::write_all_nosigpipe(in_pipe[1], payload.data(), payload.size());
    ::close(in_pipe[1]);

    // EOF means exec succeeded; a byte means it failed.
    char sig = 0;
    ssize_t n;
    do {
        n = ::read(exec_pipe[0], &sig, 1);
    } while (n < 0 && errno == EINTR);
    ::close(exec_pipe[0]);
    if (n > 0) {
        wait_blocking(pid);
        return -1;
    }
    return pid;
}

}  // namespace

GuiResult launch(const GuiConfig& cfg, const std::string& url) {
    GuiResult res;
    int out_pipe[2] = {-1, -1};  // child stdout -> parent (capped)
    if (cfg.timeout_ms <= 0 || pipe2(out_pipe, O_CLOEXEC) != 0) {
        res.spawn_failed = true;
        return res;
    }
    const pid_t pid = spawn_with_url(cfg, url, out_pipe[1]);
    ::close(out_pipe[1]);
    if (pid < 0) {
        ::close(out_pipe[0]);
        res.spawn_failed = true;
        return res;
    }
    fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);

    const long long deadline = proc::now_ms() + cfg.timeout_ms;
    long long drain_until = 0;  // after exit: background children may hold the pipe
    bool out_eof = false;
    bool reaped = false;
    int status = 0;

    for (;;) {
        if (!reaped) {
            int st = 0;
            const pid_t r = waitpid(pid, &st, WNOHANG);
            if (r == pid) {
                reaped = true;
                status = st;
                drain_until = proc::now_ms() + 200;
            } else if (r < 0 && errno != EINTR) {
                break;
            }
        }
        if (reaped && (out_eof || proc::now_ms() >= drain_until))
            break;
        if (!reaped && proc::now_ms() >= deadline) {
            ::kill(pid, SIGKILL);
            res.timed_out = true;
            break;
        }
        // Once stdout is closed, poll on nothing (a short sleep) instead of
        // spinning on the hung-up pipe.
        struct pollfd pfd{out_pipe[0], POLLIN, 0};
        if (poll(&pfd, out_eof ? 0 : 1, 10) < 0 && errno != EINTR)
            break;
        if (!out_eof && (pfd.revents & (POLLIN | POLLHUP | POLLERR)))
            out_eof = proc::drain(out_pipe[0], res.stdout_text, cfg.max_stdout_bytes);
    }
    ::close(out_pipe[0]);
    if (!reaped)
        status = wait_blocking(pid);

    if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
        res.completed = !res.timed_out;
    } else if (WIFSIGNALED(status)) {
        res.exit_code = 128 + WTERMSIG(status);
        res.completed = false;
    } else {
        res.spawn_failed = true;
    }
    return res;
}

std::unique_ptr<GuiProcess> GuiProcess::start(const GuiConfig& cfg, const std::string& url) {
    int out_pipe[2] = {-1, -1};
    if (cfg.capture_output && pipe2(out_pipe, O_CLOEXEC) != 0)
        return nullptr;
    const pid_t pid = spawn_with_url(cfg, url, cfg.capture_output ? out_pipe[1] : STDERR_FILENO);
    if (out_pipe[1] >= 0)
        ::close(out_pipe[1]);
    if (pid < 0) {
        if (out_pipe[0] >= 0)
            ::close(out_pipe[0]);
        return nullptr;
    }
    if (out_pipe[0] >= 0)
        fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    return std::unique_ptr<GuiProcess>(new GuiProcess(pid, out_pipe[0], cfg.max_stdout_bytes));
}

GuiProcess::~GuiProcess() {
    stop();
    if (output_fd_ >= 0)
        ::close(output_fd_);
}

void GuiProcess::drain_output() {
    if (output_fd_ >= 0 && proc::drain(output_fd_, output_, max_bytes_)) {
        ::close(output_fd_);
        output_fd_ = -1;
    }
}

std::optional<std::string> GuiProcess::read_line() {
    drain_output();
    const size_t end = output_.find('\n');
    if (end == std::string::npos)
        return std::nullopt;
    std::string line = output_.substr(0, end);
    output_.erase(0, end + 1);
    return line;
}

std::optional<int> GuiProcess::exit_status() {
    if (pid_ >= 0) {
        int status = 0;
        const pid_t r = waitpid(pid_, &status, WNOHANG);
        if (r == 0 || (r < 0 && errno == EINTR))
            return std::nullopt;
        pid_ = -1;
        if (r < 0)
            status_ = 1;
        else
            status_ = WIFSIGNALED(status) ? 128 + WTERMSIG(status) : WEXITSTATUS(status);
    }
    return status_;
}

void GuiProcess::stop(int grace_ms) {
    if (pid_ < 0)
        return;
    int status = 0;
    pid_t r = waitpid(pid_, &status, WNOHANG);
    if (r == 0) {
        ::kill(pid_, SIGTERM);
        const long long until = proc::now_ms() + grace_ms;
        while ((r = waitpid(pid_, &status, WNOHANG)) == 0 && proc::now_ms() < until)
            poll(nullptr, 0, 10);
        if (r == 0) {
            ::kill(pid_, SIGKILL);
            wait_blocking(pid_);
        }
    }
    pid_ = -1;
}

}  // namespace gp::gui
