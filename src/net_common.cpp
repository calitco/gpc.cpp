#include "net_common.h"

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <climits>
#include <system_error>

namespace gp::net {

bool ConnectionSet::spawn(int fd, std::function<void(int)> handler, Deadline expires) {
    std::lock_guard<std::mutex> lk(mu_);
    // Join handlers that have finished; a done handler no longer takes mu_.
    for (auto it = conns_.begin(); it != conns_.end();) {
        if (it->done) {
            it->thread.join();
            it = conns_.erase(it);
        } else {
            ++it;
        }
    }
    if (active_ >= max_active_) {
        ::close(fd);
        return false;
    }
    conns_.emplace_back();
    Conn* conn = &conns_.back();  // std::list: the address is stable
    conn->fd = fd;
    conn->expires = expires;
    try {
        conn->thread = std::thread([this, conn, handler = std::move(handler)] {
            handler(conn->fd);
            std::lock_guard<std::mutex> done_lk(mu_);
            ::close(conn->fd);
            conn->done = true;
            --active_;
        });
    } catch (const std::system_error&) {
        ::close(fd);
        conns_.pop_back();
        return false;
    }
    ++active_;
    return true;
}

void ConnectionSet::expire(Deadline now) {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& c : conns_) {
        if (!c.done && now >= c.expires) {
            ::shutdown(c.fd, SHUT_RDWR);
            c.expires = Deadline::max();  // once is enough
        }
    }
}

void ConnectionSet::join_all() {
    std::list<Conn> finished;
    {
        std::lock_guard<std::mutex> lk(mu_);
        finished.splice(finished.end(), conns_);
    }
    for (auto& c : finished) {
        if (c.thread.joinable())
            c.thread.join();
    }
}

void ConnectionSet::close_all() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& c : conns_) {
            if (!c.done)
                ::shutdown(c.fd, SHUT_RDWR);  // wakes poll()/recv()/send()
        }
    }
    join_all();
}

std::size_t ConnectionSet::size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return conns_.size();
}

ssize_t recv_before(int fd, void* buf, std::size_t len, Deadline deadline) {
    for (;;) {
        const auto left =
            std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
        if (left <= 0)
            return -1;
        pollfd pfd{fd, POLLIN, 0};
        const int pr = ::poll(&pfd, 1, static_cast<int>(std::min<long long>(left, INT_MAX)));
        if (pr < 0 && errno != EINTR)
            return -1;
        if (pr <= 0)
            continue;  // timed out or interrupted: re-check the deadline
        const ssize_t n = ::recv(fd, buf, len, MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        return n;
    }
}

bool parse_request_head(int fd, ParsedRequest& out, std::size_t header_limit, Deadline deadline) {
    std::string buf;
    buf.reserve(1024);
    char tmp[512];
    // Read until end of headers or limit.
    while (buf.find("\r\n\r\n") == std::string::npos) {
        if (buf.size() > header_limit)
            return false;  // oversized headers
        ssize_t n = recv_before(fd, tmp, sizeof(tmp), deadline);
        if (n <= 0)
            return false;  // deadline or closed
        buf.append(tmp, static_cast<std::size_t>(n));
    }

    // Request line: METHOD SP PATH SP HTTP/1.x
    auto eol = buf.find("\r\n");
    std::string head = buf.substr(0, eol);
    auto sp1 = head.find(' ');
    auto sp2 = head.rfind(' ');
    if (sp1 == std::string::npos || sp2 == sp1)
        return false;
    out.method = head.substr(0, sp1);
    out.path = head.substr(sp1 + 1, sp2 - sp1 - 1);

    // Preserve anything already received after the headers (usually the body).
    auto hsep = buf.find("\r\n\r\n");
    if (hsep != std::string::npos)
        out.extra = buf.substr(hsep + 4);

    auto lower = [](const std::string& s) {
        std::string r = s;
        for (auto& c : r)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return r;
    };
    // Headers: name lowercased, value trimmed, wire order preserved.
    out.headers.clear();
    size_t line_start = eol + 2;
    while (line_start < hsep) {
        size_t line_end = buf.find("\r\n", line_start);
        if (line_end == std::string::npos || line_end > hsep)
            break;
        std::string line = buf.substr(line_start, line_end - line_start);
        auto colon = line.find(':');
        if (colon != std::string::npos) {
            size_t vs = colon + 1;
            while (vs < line.size() && line[vs] == ' ')
                ++vs;
            size_t ve = line.find_last_not_of(" \t");
            std::string val =
                (ve != std::string::npos && ve >= vs) ? line.substr(vs, ve - vs + 1) : "";
            out.headers.emplace_back(lower(line.substr(0, colon)), std::move(val));
        }
        line_start = line_end + 2;
    }

    // Content-Length header (case-insensitive).
    out.content_length = 0;
    for (const auto& h : out.headers) {
        if (h.first != "content-length")
            continue;
        for (char c : h.second) {
            if (c < '0' || c > '9')
                return false;  // malformed
            out.content_length = out.content_length * 10 + static_cast<std::size_t>(c - '0');
        }
        break;
    }
    return true;
}

bool read_body(int fd, std::string& body, std::size_t limit, const std::string& extra,
               Deadline deadline) {
    body = extra;  // consume bytes already pulled from the socket
    if (body.size() > limit)
        return false;  // more data than declared: reject
    char tmp[4096];
    while (body.size() < limit) {
        ssize_t n = recv_before(fd, tmp, sizeof(tmp), deadline);
        if (n <= 0)
            return false;
        body.append(tmp, static_cast<std::size_t>(n));
    }
    return true;
}

}  // namespace gp::net
