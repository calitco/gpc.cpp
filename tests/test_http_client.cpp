// Tests for finding M-2 fix: mandatory timeouts + response size caps.
#include <gp/http_client.h>
#include <gp/security_options.h>
#include <openssl/ssl.h>

#include <csignal>
#include <functional>
#include <thread>

#include "cert_test_util.h"
#include "net_common.h"  // internal helper, exposed for tests
#include "test_framework.h"

using gp::SecurityOptions;

namespace {

// One-shot local HTTP server on an ephemeral loopback port.
struct LocalServer {
    gp::net::TcpListener listener;
    std::thread thread;
    uint16_t port = 0;

    bool start(std::function<void(int)> handler) {
        if (!listener.bind_to("127.0.0.1", 0))
            return false;
        port = listener.port();
        thread = std::thread([this, handler] {
            int cfd = listener.accept_with_timeout(5000);
            if (cfd >= 0) {
                handler(cfd);
                ::close(cfd);
            }
        });
        return true;
    }

    ~LocalServer() {
        if (thread.joinable())
            thread.join();  // the thread uses the listener until it returns
    }
};

}  // namespace

TEST(http, get_returns_body_and_status) {
    LocalServer srv;
    CHECK(srv.start([](int cfd) {
        std::string resp =
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
            "Connection: close\r\n\r\nhello";
        gp::net::send_all(cfd, resp.data(), resp.size());
    }));

    SecurityOptions o;
    gp::http::HttpClient c(o);
    auto r = c.get("http://127.0.0.1:" + std::to_string(srv.port) + "/");
    CHECK(r.ok);
    CHECK_EQ(r.status_code, 200L);
    CHECK_EQ(r.body, std::string("hello"));
}

TEST(http, response_size_cap_aborts_large_bodies) {
    LocalServer srv;
    CHECK(srv.start([](int cfd) {
        // Send a 10 KiB body regardless of client behavior.
        std::string body(10240, 'A');
        std::string resp = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) +
                           "\r\n" + "Connection: close\r\n\r\n" + body;
        gp::net::send_all(cfd, resp.data(), resp.size());
    }));

    SecurityOptions o;
    o.max_http_response_bytes = 1024;  // far below the 10 KiB body
    gp::http::HttpClient c(o);
    auto r = c.get("http://127.0.0.1:" + std::to_string(srv.port) + "/");
    CHECK(!r.ok);
    CHECK(r.error.find("size cap") != std::string::npos);
}

TEST(http, total_timeout_fires_on_slow_server) {
    LocalServer srv;
    CHECK(srv.start([](int cfd) {
        // Accept, then stall well past the client's total timeout.
        std::this_thread::sleep_for(std::chrono::seconds(3));
        std::string resp =
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
            "Connection: close\r\n\r\n";
        gp::net::send_all(cfd, resp.data(), resp.size());
    }));

    SecurityOptions o;
    o.http_total_timeout = std::chrono::seconds(1);
    o.http_connect_timeout = std::chrono::seconds(2);
    gp::http::HttpClient c(o);
    auto t0 = std::chrono::steady_clock::now();
    auto r = c.get("http://127.0.0.1:" + std::to_string(srv.port) + "/");
    auto elapsed = std::chrono::steady_clock::now() - t0;
    CHECK(!r.ok);
    CHECK(r.error.find("timeout") != std::string::npos);
    CHECK(elapsed >= std::chrono::milliseconds(900));  // the 1 s timeout, not 1 ms
    CHECK(elapsed < std::chrono::seconds(3));          // did NOT wait for the server
}

TEST(http, post_sends_body_and_content_type) {
    LocalServer srv;
    CHECK(srv.start([](int cfd) {
        // Read headers + exactly Content-Length body bytes (NOT until EOF: the
        // client keeps the connection open while waiting for the response).
        gp::net::ParsedRequest req;
        const auto deadline = gp::net::Clock::now() + std::chrono::seconds(5);
        if (!gp::net::parse_request_head(cfd, req, 8192, deadline))
            return;
        std::string body;
        if (req.content_length > 0)
            gp::net::read_body(cfd, body, req.content_length, req.extra, deadline);
        std::string resp = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) +
                           "\r\n" + "Connection: close\r\n\r\n" + body;
        gp::net::send_all(cfd, resp.data(), resp.size());
    }));

    SecurityOptions o;
    gp::http::HttpClient c(o);
    auto r = c.post("http://127.0.0.1:" + std::to_string(srv.port) + "/submit",
                    "user=alice&ticket=xyz-123");
    CHECK(r.ok);
    CHECK_EQ(r.status_code, 200L);
    CHECK_EQ(r.body, std::string("user=alice&ticket=xyz-123"));
}

namespace {

// Answer one request over HTTP/2 (RFC 9113 frames, static HPACK index for
// ":status: 200").
void serve_h2(SSL* ssl) {
    auto frame = [ssl](unsigned char type, unsigned char flags, unsigned stream,
                       const std::string& payload) {
        std::string f = {0,
                         0,
                         static_cast<char>(payload.size()),
                         static_cast<char>(type),
                         static_cast<char>(flags),
                         0,
                         0,
                         0,
                         static_cast<char>(stream)};
        f += payload;
        SSL_write(ssl, f.data(), static_cast<int>(f.size()));
    };
    frame(4, 0, 0, "");  // SETTINGS
    std::string in;
    size_t pos = 24;  // client connection preface
    char buf[4096];
    for (;;) {
        while (in.size() >= pos + 9) {
            auto byte = [&](size_t k) { return static_cast<unsigned char>(in[pos + k]); };
            const size_t len = (byte(0) << 16) | (byte(1) << 8) | byte(2);
            if (in.size() < pos + 9 + len)
                break;
            const bool request_headers = byte(3) == 1;
            pos += 9 + len;
            if (request_headers) {
                frame(4, 1, 0, "");                    // SETTINGS ack
                frame(1, 4, 1, std::string(1, '\x88'));  // HEADERS, END_HEADERS
                frame(0, 1, 1, "ok");                  // DATA, END_STREAM
                SSL_read(ssl, buf, sizeof buf);        // client's ack / goaway
                return;
            }
        }
        const int n = SSL_read(ssl, buf, sizeof buf);
        if (n <= 0)
            return;
        in.append(buf, static_cast<size_t>(n));
    }
}

int select_h2(SSL*, const unsigned char** out, unsigned char* outlen, const unsigned char* in,
              unsigned int inlen, void*) {
    static const unsigned char h2[] = {2, 'h', '2'};
    if (SSL_select_next_proto(const_cast<unsigned char**>(out), outlen, h2, sizeof h2, in,
                              inlen) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_NOACK;
    return SSL_TLSEXT_ERR_OK;
}

// A CA, a "localhost" leaf, and a one-request HTTPS server using them.
struct TlsFixture {
    gp::certtest::TestCert ca, other_ca, leaf;
    std::string ca_path = "/tmp/gp_http_ca." + std::to_string(::getpid());
    std::string other_path = "/tmp/gp_http_other." + std::to_string(::getpid());
    std::string crl_path = "/tmp/gp_http_crl." + std::to_string(::getpid());

    TlsFixture() {
        gp::certtest::make_ca(ca, "HTTP Test CA");
        gp::certtest::make_ca(other_ca, "Unrelated CA");
        gp::certtest::make_leaf(leaf, ca, "localhost", {"localhost"});
        gp::certtest::write_ca_pem(ca, ca_path);
        gp::certtest::write_ca_pem(other_ca, other_path);
        std::vector<unsigned char> crl;
        REQUIRE(gp::certtest::make_crl(ca, {999}, &crl));
        gp::certtest::write_crl_pem({crl}, crl_path);
    }
    ~TlsFixture() {
        ::unlink(ca_path.c_str());
        ::unlink(other_path.c_str());
        ::unlink(crl_path.c_str());
    }

    std::string leaf_pin() const {
        unsigned char md[EVP_MAX_MD_SIZE];
        unsigned int n = 0;
        X509_digest(leaf.cert, EVP_sha256(), md, &n);
        static const char* hex = "0123456789ABCDEF";
        std::string out;
        for (unsigned int i = 0; i < n; ++i) {
            out += hex[md[i] >> 4];
            out += hex[md[i] & 15];
            out += ':';
        }
        out.pop_back();
        return out;
    }

    // Serve one HTTPS request with `opts` on the client side.
    gp::http::HttpResponse fetch(const SecurityOptions& opts, bool http2 = false) const {
        SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX_use_certificate(ctx, leaf.cert);
        SSL_CTX_use_PrivateKey(ctx, leaf.key);
        if (http2)
            SSL_CTX_set_alpn_select_cb(ctx, select_h2, nullptr);
        gp::http::HttpResponse res;
        {
            LocalServer srv;
            REQUIRE(srv.start([ctx, http2](int cfd) {
                SSL* ssl = SSL_new(ctx);
                SSL_set_fd(ssl, cfd);
                char buf[4096];
                if (http2) {
                    if (SSL_accept(ssl) == 1)
                        serve_h2(ssl);
                } else if (SSL_accept(ssl) == 1 && SSL_read(ssl, buf, sizeof buf) > 0) {
                    const char resp[] =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    SSL_write(ssl, resp, sizeof resp - 1);
                    SSL_shutdown(ssl);
                }
                SSL_free(ssl);
            }));
            gp::http::HttpClient c(opts);
            res = c.get("https://localhost:" + std::to_string(srv.port) + "/");
        }
        SSL_CTX_free(ctx);
        return res;
    }
};

}  // namespace

// --ca-bundle, --pin-cert and --check-crl must govern portal HTTPS too: that
// is the connection that carries the password.
TEST(http, tls_policy_applies_to_https_requests) {
    TlsFixture f;
    SecurityOptions base;
    base.ca_bundle_path = f.ca_path;
    CHECK(f.fetch(base).ok);

    SecurityOptions other = base;
    other.ca_bundle_path = f.other_path;
    CHECK(!f.fetch(other).ok);

    SecurityOptions pinned = base;
    pinned.pinned_gateway_cert_sha256 = f.leaf_pin();
    CHECK(f.fetch(pinned).ok);
    pinned.pinned_gateway_cert_sha256 = std::string(64, '0');
    CHECK(!f.fetch(pinned).ok);

    SecurityOptions crl = base;
    crl.check_crl = true;
    CHECK(!f.fetch(crl).ok);  // no CRL available: fail closed
    crl.crl_bundle_path = f.crl_path;
    CHECK(f.fetch(crl).ok);

    SecurityOptions insecure = pinned;  // wrong pin, but the operator opted out
    insecure.allow_insecure_tls = true;
    CHECK(f.fetch(insecure).ok);
}

TEST(http, status_is_read_from_http2_responses) {
    TlsFixture f;
    SecurityOptions o;
    o.allow_insecure_tls = true;  // isolates status parsing from verification
    auto r = f.fetch(o, /*http2=*/true);
    CHECK(r.ok);
    CHECK_EQ(r.status_code, 200L);
    CHECK_EQ(r.body, std::string("ok"));
}

// The timeouts are in seconds: an ordinary network delay must not trip them.
TEST(http, default_timeouts_allow_a_slow_reply) {
    LocalServer srv;
    CHECK(srv.start([](int cfd) {
        gp::net::ParsedRequest req;
        if (!gp::net::parse_request_head(cfd, req, 8192,
                                         gp::net::Clock::now() + std::chrono::seconds(5)))
            return;
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        const std::string resp =
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        gp::net::send_all(cfd, resp.data(), resp.size());
    }));
    SecurityOptions o;
    gp::http::HttpClient c(o);
    auto r = c.get("http://127.0.0.1:" + std::to_string(srv.port) + "/");
    CHECK(r.ok);
    CHECK_EQ(r.body, std::string("ok"));
}

int main() {
    // The HTTPS fixture writes to connections the client may have abandoned.
    ::signal(SIGPIPE, SIG_IGN);
    return gp::test::Registry::instance().run_all();
}
