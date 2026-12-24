// Posture check execution implementation. See include/gp/posture.h for the
// security properties (no shell, deadline kill, output caps).
#include "gp/posture.h"

#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>

#include "process_util.h"

namespace gp::posture {

CheckResult run_check(const CheckConfig& cfg) {
    CheckResult res;
    if (cfg.program.empty() || cfg.timeout_ms <= 0) {
        res.spawn_failed = true;
        return res;
    }

    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    int exec_pipe[2] = {-1, -1};
    if (pipe(out_pipe) != 0 || pipe(err_pipe) != 0 || pipe(exec_pipe) != 0) {
        res.spawn_failed = true;
        for (int fd :
             {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1], exec_pipe[0], exec_pipe[1]}) {
            if (fd >= 0)
                ::close(fd);
        }
        return res;
    }
    fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);
    fcntl(exec_pipe[0], F_SETFL, O_NONBLOCK);
    // Closed automatically across a successful execvp; the failure path writes
    // to it before _exit, so the parent can tell exec failure from exit codes.
    fcntl(exec_pipe[1], F_SETFD, FD_CLOEXEC);

    pid_t pid = fork();
    if (pid < 0) {
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);
        ::close(exec_pipe[0]);
        ::close(exec_pipe[1]);
        res.spawn_failed = true;
        return res;
    }

    if (pid == 0) {
        // Child: redirect, exec. Never a shell. Signal exec success via
        // exec_pipe so the parent can distinguish exec failure from exit codes.
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);
        std::vector<const char*> argv;
        argv.push_back(cfg.program.c_str());
        for (const auto& a : cfg.args)
            argv.push_back(a.c_str());
        argv.push_back(nullptr);
        execvp(cfg.program.c_str(), const_cast<char* const*>(argv.data()));
        // exec failed: signal the parent via exec_pipe (before _exit), report on
        // the (captured) stderr, and exit 127.
        char sig = 'E';
        ssize_t wn = write(exec_pipe[1], &sig, 1);
        (void)wn;
        const char msg[] = "gp::posture: exec failed\n";
        write(STDERR_FILENO, msg, sizeof msg - 1);
        _exit(127);
    }

    // Parent.
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);
    ::close(exec_pipe[1]);

    // Wait for the child to exit, not just for its pipes to close: a script may
    // redirect its output and keep working.
    const long long deadline = proc::now_ms() + cfg.timeout_ms;
    long long drain_until = 0;  // after exit: background children may hold pipes
    bool out_eof = false;
    bool err_eof = false;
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
        if (reaped && ((out_eof && err_eof) || proc::now_ms() >= drain_until))
            break;
        if (!reaped && proc::now_ms() >= deadline) {
            ::kill(pid, SIGKILL);
            res.timed_out = true;
            break;
        }

        struct pollfd pfs[2];
        nfds_t nfds = 0;
        if (!out_eof)
            pfs[nfds++] = {out_pipe[0], POLLIN, 0};
        if (!err_eof)
            pfs[nfds++] = {err_pipe[0], POLLIN, 0};
        // With both pipes closed this simply sleeps until the next check.
        if (poll(pfs, nfds, 10) < 0 && errno != EINTR)
            break;
        for (nfds_t k = 0; k < nfds; ++k) {
            if (!(pfs[k].revents & (POLLIN | POLLHUP | POLLERR)))
                continue;
            const bool is_out = pfs[k].fd == out_pipe[0];
            std::string& sink = is_out ? res.stdout_text : res.stderr_text;
            if (proc::drain(pfs[k].fd, sink, cfg.max_output_bytes))
                (is_out ? out_eof : err_eof) = true;
        }
    }

    ::close(out_pipe[0]);
    ::close(err_pipe[0]);
    if (!reaped) {
        ::kill(pid, SIGKILL);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
        }
        status = st;
        reaped = true;
    }

    // Exec-failure signal: the child writes here only on the execvp failure
    // path, so any byte means "the program never ran".
    char sig = 0;
    ssize_t sn = ::read(exec_pipe[0], &sig, 1);
    ::close(exec_pipe[0]);
    bool exec_failed = (sn > 0) && !res.timed_out;

    if (reaped && WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
        res.ok = !res.timed_out && !exec_failed;
        if (exec_failed)
            res.spawn_failed = true;
    } else if (reaped && WIFSIGNALED(status)) {
        res.exit_code = 128 + WTERMSIG(status);
        res.ok = false;
    } else {
        res.spawn_failed = true;
    }
    return res;
}

std::map<std::string, std::string> parse_key_value(const std::string& text) {
    std::map<std::string, std::string> out;
    size_t start = 0;
    while (start <= text.size()) {
        size_t eol = text.find('\n', start);
        std::string line =
            text.substr(start, eol == std::string::npos ? std::string::npos : eol - start);
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        size_t eq = line.find('=');
        if (eq != std::string::npos) {
            std::string key = line.substr(0, eq);
            size_t b = key.find_first_not_of(" \t");
            size_t e = key.find_last_not_of(" \t");
            if (b != std::string::npos && b <= e) {
                out[key.substr(b, e - b + 1)] = line.substr(eq + 1);
            }
        }
        if (eol == std::string::npos)
            break;
        start = eol + 1;
    }
    return out;
}

}  // namespace gp::posture