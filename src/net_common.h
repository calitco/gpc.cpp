// Internal POSIX socket helpers shared by AuthServer, CallbackListener and
// ServiceDaemon.
#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <list>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace gp::net {

using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;

// Not thread-safe: while an accept loop is running, only that thread may call
// accept_with_timeout() or close_fd(). Others ask the loop to stop, join it,
// and only then touch the listener.
class TcpListener {
   public:
    TcpListener() = default;
    ~TcpListener() { close_fd(); }
    TcpListener(const TcpListener&) = delete;
    TcpListener& operator=(const TcpListener&) = delete;

    // Bind to addr:port (port 0 = ephemeral). Returns false on error.
    bool bind_to(const std::string& addr, uint16_t port) {
        close_fd();
        fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd_ < 0)
            return false;
        int one = 1;
        setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        if (::inet_pton(AF_INET, addr.c_str(), &sa.sin_addr) != 1)
            return false;
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0)
            return false;
        if (::listen(fd_, 8) != 0)
            return false;
        sockaddr_in bound{};
        socklen_t slen = sizeof(bound);
        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&bound), &slen) == 0)
            port_ = ntohs(bound.sin_port);
        return true;
    }

    // Accept with a deadline (ms). Returns -1 on timeout/error.
    int accept_with_timeout(int timeout_ms) {
        if (fd_ < 0)
            return -1;
        pollfd pfd{fd_, POLLIN, 0};
        if (::poll(&pfd, 1, timeout_ms) <= 0)
            return -1;
        return ::accept4(fd_, nullptr, nullptr, SOCK_CLOEXEC);
    }

    uint16_t port() const { return port_; }
    int fd() const { return fd_; }
    void close_fd() {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    // True only for loopback addresses (127.0.0.0/8). Anything else —
    // including 0.0.0.0 and LAN IPs — requires the explicit opt-in switch.
    static bool is_loopback(const std::string& addr) { return addr.rfind("127.", 0) == 0; }

   private:
    int fd_ = -1;
    uint16_t port_ = 0;
};

// One thread per accepted connection, bounded. Finished threads are joined as
// new connections arrive. The set owns the descriptors (handlers must not close
// them), so close_all() can never shut down a reused descriptor number.
class ConnectionSet {
   public:
    explicit ConnectionSet(std::size_t max_active) : max_active_(max_active) {}
    ~ConnectionSet() { close_all(); }
    ConnectionSet(const ConnectionSet&) = delete;
    ConnectionSet& operator=(const ConnectionSet&) = delete;

    // Takes ownership of fd. Returns false (and closes fd) at the cap or when
    // no thread can be created. expire() shuts the socket down after `expires`.
    bool spawn(int fd, std::function<void(int)> handler, Deadline expires = Deadline::max());
    // Shut down connections whose lifetime is over, whatever they are doing.
    void expire(Deadline now = Clock::now());
    // Wait for every handler to return on its own.
    void join_all();
    // Shut down the sockets of running handlers, then join them. Idempotent.
    void close_all();
    // Connections still tracked: running, or finished but not yet joined.
    std::size_t size() const;

   private:
    struct Conn {
        int fd = -1;
        bool done = false;  // handler returned and fd is closed
        Deadline expires = Deadline::max();
        std::thread thread;
    };
    mutable std::mutex mu_;
    std::list<Conn> conns_;
    std::size_t active_ = 0;
    const std::size_t max_active_;
};

// Bound how long a blocking send() may take.
inline void set_send_timeout(int fd, int ms) {
    timeval tv{ms / 1000, (ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

// recv() that never waits past `deadline`. Returns the byte count, 0 on EOF,
// or -1 on error or when the deadline passes.
ssize_t recv_before(int fd, void* buf, std::size_t len, Deadline deadline);

// A parsed request head.
struct ParsedRequest {
    std::string method;
    std::string path;
    std::size_t content_length = 0;
    // Headers as (lowercased-name, trimmed-value) pairs, in wire order.
    std::vector<std::pair<std::string, std::string>> headers;
    // Bytes received beyond the header terminator (often the whole body, since
    // clients send request+body in one segment). MUST be consumed before any
    // further recv() — data read from the socket cannot be re-read.
    std::string extra;
};

// Read and parse the request head. Fails on EOF, malformed input, more than
// `header_limit` bytes, or when `deadline` passes (an absolute limit, so a
// client trickling bytes cannot extend it).
bool parse_request_head(int fd, ParsedRequest& out, std::size_t header_limit, Deadline deadline);

// Read a body of exactly `limit` bytes (caller must ensure the declared
// length is <= cap). `extra` holds any body bytes already received by
// parse_request_head and is consumed first.
bool read_body(int fd, std::string& body, std::size_t limit, const std::string& extra,
               Deadline deadline);

inline void send_all(int fd, const char* data, std::size_t len) {
    std::size_t off = 0;
    while (off < len) {
        ssize_t n = ::send(fd, data + off, len - off, MSG_NOSIGNAL);
        if (n <= 0)
            return;
        off += static_cast<std::size_t>(n);
    }
}

inline void send_response_ext(int fd, const std::string& status_line, const std::string& body,
                              const std::string& content_type,
                              const std::vector<std::string>& extra_headers) {
    std::string resp = "HTTP/1.1 " + status_line + "\r\n";
    for (const auto& h : extra_headers)
        resp += h + "\r\n";
    resp += "Content-Type: " + content_type + "\r\n" +
            "Content-Length: " + std::to_string(body.size()) + "\r\n" +
            "Connection: close\r\n\r\n" + body;
    send_all(fd, resp.data(), resp.size());
}

inline void send_response(int fd, const std::string& status_line, const std::string& body,
                          const std::string& content_type = "text/plain") {
    send_response_ext(fd, status_line, body, content_type, {});
}

}  // namespace gp::net
