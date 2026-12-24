// Local service daemon implementation. See include/gp/service_daemon.h for
// the hardened properties (0600 lock file, loopback-only, caps, AEAD).
#include "gp/service_daemon.h"

#include <openssl/rand.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>

#include "gp/aead.h"
#include "gp/json.h"
#include "gp/secret_transport.h"
#include "gp/ws.h"
#include "net_common.h"

namespace gp::service {

namespace {

const std::string* find_header(const net::ParsedRequest& req, const char* name) {
    for (const auto& h : req.headers) {
        if (h.first == name)
            return &h.second;
    }
    return nullptr;
}

// Escape a string for embedding in JSON (client-supplied values must never
// be spliced into replies raw).
std::string json_escape(const std::string& s) {
    std::string out = "\"";
    for (char c : s) {
        switch (c) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char b[8];
                    std::snprintf(b, sizeof b, "\\u%04x", static_cast<unsigned char>(c));
                    out += b;
                } else {
                    out += c;
                }
        }
    }
    out += "\"";
    return out;
}

// Buffered WebSocket connection: assembles full messages from frames,
// answers pings inline, and treats close/protocol errors as session end.
class WsConn {
   public:
    WsConn(int fd, net::Deadline deadline, size_t max_message)
        : fd_(fd), deadline_(deadline), max_message_(max_message) {}

    // Read one complete text/binary message of at most max_message bytes.
    // Returns false on EOF, deadline, protocol error, an oversized message, or
    // peer Close (a Close ack is sent in that case).
    bool read_message(std::string& out) {
        std::vector<unsigned char> msg;
        bool in_msg = false;
        for (;;) {
            for (;;) {
                // Refuse from the header alone, before buffering the payload.
                uint64_t declared = 0;
                const bool data_frame = !buf_.empty() && (buf_[0] & 0x08) == 0;
                if (data_frame &&
                    ws::declared_payload_length(buf_.data(), buf_.size(), &declared) &&
                    declared > max_message_ - msg.size()) {
                    close_too_large();
                    return false;
                }
                long long fsz = ws::frame_size(buf_.data(), buf_.size());
                if (fsz == 0)
                    return false;  // malformed frame
                if (fsz > 0 && buf_.size() >= static_cast<size_t>(fsz))
                    break;
                if (!recv_more())
                    return false;  // deadline or EOF
            }
            ws::Frame f;
            size_t consumed = 0;
            if (!ws::decode_frame(buf_.data(), buf_.size(), &f, &consumed))
                return false;
            buf_.erase(buf_.begin(), buf_.begin() + static_cast<long>(consumed));

            if (f.opcode == ws::Opcode::kPing) {
                send_frame(ws::Opcode::kPong, f.payload.data(), f.payload.size());
                continue;
            }
            if (f.opcode == ws::Opcode::kClose) {
                send_frame(ws::Opcode::kClose, f.payload.data(), f.payload.size());
                return false;  // session ended by peer
            }
            if (f.opcode == ws::Opcode::kText || f.opcode == ws::Opcode::kBinary) {
                if (in_msg)
                    return false;  // new data frame while continuation pending
                in_msg = true;
                msg.clear();
                msg.insert(msg.end(), f.payload.begin(), f.payload.end());
            } else if (f.opcode == ws::Opcode::kContinuation) {
                if (!in_msg)
                    return false;  // continuation without a start frame
                msg.insert(msg.end(), f.payload.begin(), f.payload.end());
            } else {
                return false;  // reserved opcode
            }
            if (f.fin) {
                out.assign(reinterpret_cast<const char*>(msg.data()), msg.size());
                return true;
            }
        }
    }

    void send_frame(ws::Opcode op, const unsigned char* data, size_t len) {
        std::string frame = ws::encode_frame(op, data, len, false);  // server: unmasked
        if (!frame.empty())
            net::send_all(fd_, frame.data(), frame.size());
    }

    // Close with status 1009 (message too big), then discard what the peer is
    // still sending for a moment: closing with unread input resets the
    // connection and can lose the Close frame.
    void close_too_large() {
        static const char kPayload[] = "\x03\xf1message too large";
        send_frame(ws::Opcode::kClose, reinterpret_cast<const unsigned char*>(kPayload),
                   sizeof kPayload - 1);
        ::shutdown(fd_, SHUT_WR);
        const auto until = std::min(deadline_, net::Clock::now() + std::chrono::seconds(1));
        char sink[4096];
        size_t drained = 0;
        ssize_t n;
        while (drained < (1u << 20) && (n = net::recv_before(fd_, sink, sizeof sink, until)) > 0)
            drained += static_cast<size_t>(n);
    }

   private:
    bool recv_more() {
        char tmp[4096];
        ssize_t n = net::recv_before(fd_, tmp, sizeof tmp, deadline_);
        if (n <= 0)
            return false;  // deadline or EOF
        buf_.insert(buf_.end(), tmp, tmp + n);
        return true;
    }

    int fd_;
    const net::Deadline deadline_;
    const size_t max_message_;
    std::vector<unsigned char> buf_;
};

}  // namespace

ServiceDaemon::ServiceDaemon() = default;

std::unique_ptr<ServiceDaemon> ServiceDaemon::start(const DaemonConfig& cfg, std::string* err) {
    auto d = std::unique_ptr<ServiceDaemon>(new ServiceDaemon());
    if (!cfg.key.valid()) {
        if (err)
            *err = "invalid AEAD key (use ServiceKey::generate or a 0600 file)";
        return nullptr;
    }
    d->cfg_ = cfg;
    // Loopback-only by construction: no configuration path to other binds.
    d->listener_ = std::make_unique<gp::net::TcpListener>();
    if (!d->listener_->bind_to("127.0.0.1", static_cast<uint16_t>(cfg.port))) {
        if (err)
            *err = "bind to 127.0.0.1 failed";
        return nullptr;
    }
    d->port_ = d->listener_->port();

    // Lock file: pid:port, written 0600 with post-write mode verification
    // (L-2 remediation — the Rust version used default-umask creation).
    d->lock_path_ = cfg.dir + "/gpservice.lock";
    const std::string content = std::to_string(::getpid()) + ":" + std::to_string(d->port_) + "\n";
    if (!secrets::write_secret_file(d->lock_path_, content, true, err)) {
        d->listener_.reset();
        return nullptr;
    }

    d->stopping_ = false;
    d->connections_ = std::make_unique<gp::net::ConnectionSet>(
        static_cast<size_t>(std::max(cfg.max_connections, 0)));
    // Raw pointer: the daemon outlives its acceptor (the destructor joins it),
    // and unique_ptr cannot be captured by value.
    ServiceDaemon* self = d.get();
    d->acceptor_ = std::thread([self] { self->accept_loop(); });
    return d;
}

ServiceDaemon::~ServiceDaemon() {
    stop();
}

void ServiceDaemon::stop() {
    if (stopping_.exchange(true))
        return;
    if (acceptor_.joinable())
        acceptor_.join();  // notices stopping_ within one accept slice
    listener_.reset();     // only after the acceptor has stopped using it
    if (connections_)
        connections_->close_all();
    if (!lock_path_.empty())
        ::unlink(lock_path_.c_str());
}

pid_t ServiceDaemon::pid() const {
    return ::getpid();
}

void ServiceDaemon::accept_loop() {
    while (!stopping_) {
        connections_->expire();  // enforce the absolute lifetime
        int cfd = listener_->accept_with_timeout(100);
        if (cfd < 0)
            continue;  // timeout or stopping
        const auto deadline =
            net::Clock::now() + std::chrono::milliseconds(cfg_.conn_lifetime_ms);
        // Over the cap the connection is dropped immediately.
        connections_->spawn(
            cfd, [this, deadline](int fd) { handle_conn(fd, deadline); }, deadline);
    }
}

void ServiceDaemon::handle_conn(int fd, std::chrono::steady_clock::time_point deadline) {
    // The request head gets much less time than the session as a whole.
    const auto head_deadline = std::min(deadline, net::Clock::now() + std::chrono::seconds(10));
    net::set_send_timeout(fd, 10000);
    net::ParsedRequest req;
    if (!net::parse_request_head(fd, req, 8192, head_deadline))
        return;

    if (req.method == "GET" && req.path == "/health") {
        net::send_response_ext(fd, "200 OK", "{\"status\":\"ok\"}", "application/json", {});
        return;
    }

    if (req.method == "GET" && req.path == "/ws") {
        const std::string* key = find_header(req, "sec-websocket-key");
        const std::string* upgrade = find_header(req, "upgrade");
        std::string token = upgrade ? *upgrade : "";
        for (auto& c : token)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (!key || key->empty() || token.find("websocket") == std::string::npos) {
            net::send_response(fd, "400 Bad Request", "missing websocket headers");
            return;
        }
        const std::string resp =
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: " +
            ws::accept_key(*key) + "\r\n\r\n";
        net::send_all(fd, resp.data(), resp.size());
        ws_session(fd, deadline);
        return;
    }

    net::send_response(fd, "404 Not Found", "not found");
}

bool ServiceDaemon::ws_session(int fd, std::chrono::steady_clock::time_point deadline) {
    // Wire format per message: 12-byte nonce || ciphertext || 16-byte tag.
    WsConn conn(fd, deadline, cfg_.max_message_bytes + aead::kNonceSize + aead::kTagSize);
    for (;;) {
        std::string wire;
        if (!conn.read_message(wire))
            return false;  // closed, oversized or protocol error
        if (wire.size() < aead::kNonceSize + aead::kTagSize) {
            return false;  // too short to be a sealed message: fail closed
        }

        unsigned char nonce[aead::kNonceSize];
        std::memcpy(nonce, wire.data(), aead::kNonceSize);
        std::string plaintext;
        if (!aead::open(cfg_.key.bytes(), nonce, wire.data() + aead::kNonceSize,
                        wire.size() - aead::kNonceSize, &plaintext)) {
            return false;  // authentication failure: fail closed, no reply
        }

        std::string reply = dispatch(plaintext);  // always valid JSON (error if bad input)
        unsigned char rnonce[aead::kNonceSize];
        if (RAND_bytes(rnonce, sizeof rnonce) != 1)
            return false;
        std::string sealed;
        if (!aead::seal(cfg_.key.bytes(), rnonce, reply.data(), reply.size(), &sealed)) {
            return false;
        }
        std::string out;
        out.append(reinterpret_cast<const char*>(rnonce), aead::kNonceSize);
        out += sealed;
        conn.send_frame(ws::Opcode::kBinary, reinterpret_cast<const unsigned char*>(out.data()),
                        out.size());
    }
}

std::string ServiceDaemon::dispatch(const std::string& plaintext) const {
    json::Value v;
    if (!json::parse_json(plaintext, cfg_.max_message_bytes, &v)) {
        return "{\"error\":\"bad_json\"}";
    }
    if (v.kind != json::Value::Kind::Object)
        return "{\"error\":\"bad_json\"}";
    const json::Value* cmd = v.find("cmd");
    if (!cmd || cmd->kind != json::Value::Kind::String)
        return "{\"error\":\"missing_cmd\"}";

    if (cmd->str == "health") {
        return "{\"status\":\"ok\"}";
    }
    if (cmd->str == "install_gui") {
        // Acknowledged only: the actual GUI install action is out of scope for
        // the C++ core (documented in the README). The echoed URL is JSON-escaped.
        const json::Value* url = v.find("url");
        std::string safe_url = (url && url->kind == json::Value::Kind::String) ? url->str : "";
        return "{\"status\":\"accepted\",\"echo_url\":" + json_escape(safe_url) + "}";
    }
    return "{\"error\":\"unknown_cmd\"}";
}

}  // namespace gp::service