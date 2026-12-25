// Tests for the certificate probe used to pin a gateway for NetworkManager.
#include <gp/tls_probe.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <signal.h>

#include <atomic>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include "cert_test_util.h"
#include "net_common.h"
#include "test_framework.h"

using namespace std::chrono_literals;

namespace {

// Serves each connection with `handler` until destroyed.
struct Server {
    gp::net::TcpListener listener;
    std::thread thread;
    std::atomic<bool> stopping{false};
    std::string sni;

    template <typename Handler>
    bool start(Handler handler) {
        if (!listener.bind_to("127.0.0.1", 0))
            return false;
        thread = std::thread([this, handler] {
            // The probe hangs up early. Only this thread ignores the pipe
            // signal: the probe's own protection stays under test.
            sigset_t pipe_set;
            sigemptyset(&pipe_set);
            sigaddset(&pipe_set, SIGPIPE);
            pthread_sigmask(SIG_BLOCK, &pipe_set, nullptr);
            while (!stopping) {
                const int fd = listener.accept_with_timeout(20);
                if (fd < 0)
                    continue;
                handler(fd);
                ::close(fd);
            }
        });
        return true;
    }
    ~Server() {
        stopping = true;
        if (thread.joinable())
            thread.join();
    }
};

std::vector<unsigned char> der_of(X509* cert) {
    std::vector<unsigned char> der(static_cast<size_t>(i2d_X509(cert, nullptr)));
    unsigned char* p = der.data();
    i2d_X509(cert, &p);
    return der;
}

// The pin computed another way: from the public key itself.
std::string expected_pin(const gp::certtest::TestCert& c) {
    unsigned char* spki = nullptr;
    const int len = i2d_PUBKEY(c.key, &spki);
    unsigned char md[32];
    unsigned int n = 0;
    EVP_Digest(spki, static_cast<size_t>(len), md, &n, EVP_sha256(), nullptr);
    OPENSSL_free(spki);
    unsigned char b64[64] = {};
    EVP_EncodeBlock(b64, md, static_cast<int>(n));
    return std::string("pin-sha256:") + reinterpret_cast<char*>(b64);
}

}  // namespace

TEST(tls_probe, returns_the_presented_chain_and_sends_sni) {
    gp::certtest::TestCert ca, intermediate, leaf;
    gp::certtest::make_ca(ca, "Probe CA");
    gp::certtest::make_intermediate(intermediate, ca, "Probe Intermediate");
    gp::certtest::make_leaf(leaf, intermediate, "localhost", {"localhost"});

    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(ctx, leaf.cert);
    SSL_CTX_use_PrivateKey(ctx, leaf.key);
    X509_up_ref(intermediate.cert);
    SSL_CTX_add_extra_chain_cert(ctx, intermediate.cert);
    Server server;
    REQUIRE(server.start([ctx, &server](int fd) {
        SSL* ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        if (SSL_accept(ssl) == 1) {
            if (const char* name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name))
                server.sni = name;
            SSL_shutdown(ssl);
        }
        SSL_free(ssl);
    }));

    gp::tls::PeerChain chain;
    std::string err;
    REQUIRE(gp::tls::fetch_peer_chain("localhost", server.listener.port(), 5000ms, &chain, &err));
    CHECK(chain.leaf_der == der_of(leaf.cert));
    CHECK_EQ(chain.intermediates.size(), size_t{1});
    CHECK(chain.intermediates.front() == der_of(intermediate.cert));
    CHECK_EQ(chain.address, std::string("127.0.0.1"));
    server.stopping = true;
    server.thread.join();
    CHECK_EQ(server.sni, std::string("localhost"));
    SSL_CTX_free(ctx);

    CHECK_EQ(gp::tls::spki_pin(chain.leaf_der), expected_pin(leaf));
    CHECK(gp::tls::spki_pin({1, 2, 3}).empty());
}

TEST(tls_probe, fails_cleanly) {
    gp::tls::PeerChain chain;
    std::string err;
    // Not a TLS server, and one that hangs up mid-handshake: no SIGPIPE.
    Server plain;
    REQUIRE(plain.start([](int fd) {
        const char reply[] = "HTTP/1.1 400 Bad Request\r\n\r\n";
        gp::net::send_all(fd, reply, sizeof reply - 1);
    }));
    CHECK(!gp::tls::fetch_peer_chain("127.0.0.1", plain.listener.port(), 2000ms, &chain, &err));
    CHECK(err.find("handshake") != std::string::npos);

    Server silent;
    REQUIRE(silent.start([](int fd) {
        char byte = 0;
        (void)!::recv(fd, &byte, 1, 0);
    }));
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(!gp::tls::fetch_peer_chain("127.0.0.1", silent.listener.port(), 500ms, &chain, &err));
    CHECK(std::chrono::steady_clock::now() - t0 < 5s);

    uint16_t closed_port = 0;
    {
        gp::net::TcpListener once;
        REQUIRE(once.bind_to("127.0.0.1", 0));
        closed_port = once.port();
    }
    CHECK(!gp::tls::fetch_peer_chain("127.0.0.1", closed_port, 2000ms, &chain, &err));
    CHECK(err.find("cannot connect") != std::string::npos);
    CHECK(!gp::tls::fetch_peer_chain("no-such-host.invalid", 443, 2000ms, &chain, &err));
    CHECK(err.find("cannot resolve") != std::string::npos);
}

int main() {
    return gp::test::Registry::instance().run_all();
}
