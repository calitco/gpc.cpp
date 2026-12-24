// Internal helpers for running child processes (posture checks, GUI host,
// secret hand-over).
#pragma once

#include <pthread.h>
#include <signal.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <string>

namespace gp::proc {

inline long long now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

// Read what is available on a non-blocking pipe into `out`, keeping at most
// `cap` bytes (the rest is discarded so a chatty child never blocks). Returns
// true at EOF. Bounded per call, so a child that never stops writing cannot
// keep the caller from checking its deadline.
inline bool drain(int fd, std::string& out, std::size_t cap) {
    char buf[8192];
    for (int reads = 0; reads < 64; ++reads) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n > 0) {
            const std::size_t space = out.size() < cap ? cap - out.size() : 0;
            out.append(buf, static_cast<std::size_t>(n) < space ? static_cast<std::size_t>(n)
                                                                : space);
        } else if (n == 0) {
            return true;
        } else if (errno != EINTR) {
            return errno != EAGAIN && errno != EWOULDBLOCK;  // other errors: EOF
        }
    }
    return false;
}

// Write everything, reporting a reader that has gone away as a failure instead
// of dying of SIGPIPE. Only this thread's signal mask is touched, so the host
// program's handlers are left alone.
inline bool write_all_nosigpipe(int fd, const char* data, std::size_t len) {
    sigset_t pipe_set, old_set, pending;
    sigemptyset(&pipe_set);
    sigaddset(&pipe_set, SIGPIPE);
    sigpending(&pending);
    const bool was_pending = sigismember(&pending, SIGPIPE) == 1;
    pthread_sigmask(SIG_BLOCK, &pipe_set, &old_set);

    bool ok = true;
    int error = 0;
    for (std::size_t off = 0; off < len;) {
        const ssize_t n = ::write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            error = errno;
            ok = false;
            break;
        }
        off += static_cast<std::size_t>(n);
    }
    // Consume the SIGPIPE this write raised, so unblocking does not deliver it.
    if (error == EPIPE && !was_pending) {
        const timespec zero{0, 0};
        while (sigtimedwait(&pipe_set, nullptr, &zero) < 0 && errno == EINTR) {
        }
    }
    pthread_sigmask(SIG_SETMASK, &old_set, nullptr);
    return ok;
}

}  // namespace gp::proc
