// TLS certificate probe — see include/gp/tls_probe.h.
#include "gp/tls_probe.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <memory>

namespace gp::tls {

namespace {

// Keeps a peer that hangs up from killing the process while in scope.
class NoSigpipe {
   public:
    NoSigpipe() {
        sigemptyset(&pipe_);
        sigaddset(&pipe_, SIGPIPE);
        sigset_t pending;
        sigpending(&pending);
        was_pending_ = sigismember(&pending, SIGPIPE) == 1;
        pthread_sigmask(SIG_BLOCK, &pipe_, &old_);
    }
    ~NoSigpipe() {
        if (!was_pending_) {
            const timespec zero{0, 0};
            while (sigtimedwait(&pipe_, nullptr, &zero) < 0 && errno == EINTR) {
            }
        }
        pthread_sigmask(SIG_SETMASK, &old_, nullptr);
    }
    NoSigpipe(const NoSigpipe&) = delete;
    NoSigpipe& operator=(const NoSigpipe&) = delete;

   private:
    sigset_t pipe_{};
    sigset_t old_{};
    bool was_pending_ = false;
};

struct Socket {
    int fd = -1;
    ~Socket() {
        if (fd >= 0)
            ::close(fd);
    }
};

// Connect within `timeout`, then keep that limit on reads and writes.
bool connect_socket(const addrinfo& ai, std::chrono::milliseconds timeout, Socket* out) {
    Socket s;
    s.fd = ::socket(ai.ai_family, ai.ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, ai.ai_protocol);
    if (s.fd < 0)
        return false;
    if (::connect(s.fd, ai.ai_addr, ai.ai_addrlen) != 0) {
        if (errno != EINPROGRESS)
            return false;
        pollfd p{s.fd, POLLOUT, 0};
        int n;
        while ((n = ::poll(&p, 1, static_cast<int>(timeout.count()))) < 0 && errno == EINTR) {
        }
        int error = 0;
        socklen_t len = sizeof error;
        if (n <= 0 || getsockopt(s.fd, SOL_SOCKET, SO_ERROR, &error, &len) != 0 || error != 0)
            return false;
    }
    const int flags = fcntl(s.fd, F_GETFL);
    fcntl(s.fd, F_SETFL, flags & ~O_NONBLOCK);
    timeval tv{};
    tv.tv_sec = static_cast<time_t>(timeout.count() / 1000);
    tv.tv_usec = static_cast<suseconds_t>((timeout.count() % 1000) * 1000);
    setsockopt(s.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(s.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    out->fd = s.fd;
    s.fd = -1;
    return true;
}

std::string numeric_address(const addrinfo& ai) {
    char buf[NI_MAXHOST] = {};
    if (getnameinfo(ai.ai_addr, ai.ai_addrlen, buf, sizeof buf, nullptr, 0, NI_NUMERICHOST) != 0)
        return "";
    return buf;
}

std::vector<unsigned char> to_der(X509* cert) {
    std::vector<unsigned char> der;
    const int len = i2d_X509(cert, nullptr);
    if (len > 0) {
        der.resize(static_cast<size_t>(len));
        unsigned char* p = der.data();
        i2d_X509(cert, &p);
    }
    return der;
}

bool is_ip_address(const std::string& host) {
    in_addr a4{};
    in6_addr a6{};
    return inet_pton(AF_INET, host.c_str(), &a4) == 1 ||
           inet_pton(AF_INET6, host.c_str(), &a6) == 1;
}

}  // namespace

bool fetch_peer_chain(const std::string& host, std::uint16_t port,
                      std::chrono::milliseconds timeout, PeerChain* out, std::string* err) {
    auto fail = [err](const std::string& msg) {
        if (err)
            *err = msg;
        return false;
    };
    std::string name = host;
    if (name.size() > 1 && name.front() == '[' && name.back() == ']')
        name = name.substr(1, name.size() - 2);

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* list = nullptr;
    const std::string service = std::to_string(port);
    if (const int rc = getaddrinfo(name.c_str(), service.c_str(), &hints, &list); rc != 0)
        return fail("cannot resolve " + name + ": " + gai_strerror(rc));
    std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> addresses(list, &freeaddrinfo);

    Socket sock;
    std::string address;
    for (const addrinfo* ai = list; ai; ai = ai->ai_next) {
        if (connect_socket(*ai, timeout, &sock)) {
            address = numeric_address(*ai);
            break;
        }
    }
    if (sock.fd < 0)
        return fail("cannot connect to " + name + " port " + service);

    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()),
                                                          &SSL_CTX_free);
    if (!ctx)
        return fail("cannot set up TLS");
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_NONE, nullptr);  // the caller verifies
    std::unique_ptr<SSL, decltype(&SSL_free)> ssl(SSL_new(ctx.get()), &SSL_free);
    if (!ssl || SSL_set_fd(ssl.get(), sock.fd) != 1)
        return fail("cannot set up TLS");
    if (!is_ip_address(name))
        SSL_set_tlsext_host_name(ssl.get(), name.c_str());

    NoSigpipe guard;
    if (SSL_connect(ssl.get()) != 1)
        return fail("TLS handshake with " + name + " failed");

    // On the client side the chain includes the leaf.
    STACK_OF(X509)* chain = SSL_get_peer_cert_chain(ssl.get());
    if (!chain || sk_X509_num(chain) < 1)
        return fail(name + " presented no certificate");
    PeerChain result;
    result.address = address;
    result.leaf_der = to_der(sk_X509_value(chain, 0));
    for (int i = 1; i < sk_X509_num(chain); ++i)
        result.intermediates.push_back(to_der(sk_X509_value(chain, i)));
    SSL_shutdown(ssl.get());
    if (result.leaf_der.empty())
        return fail(name + " presented an unreadable certificate");
    *out = std::move(result);
    return true;
}

std::string spki_pin(const std::vector<unsigned char>& cert_der) {
    const unsigned char* p = cert_der.data();
    std::unique_ptr<X509, decltype(&X509_free)> cert(
        d2i_X509(nullptr, &p, static_cast<long>(cert_der.size())), &X509_free);
    if (!cert)
        return "";
    unsigned char* spki = nullptr;
    const int len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert.get()), &spki);
    if (len <= 0)
        return "";
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    const int ok = EVP_Digest(spki, static_cast<size_t>(len), md, &md_len, EVP_sha256(), nullptr);
    OPENSSL_free(spki);
    if (ok != 1)
        return "";
    unsigned char b64[2 * EVP_MAX_MD_SIZE] = {};
    EVP_EncodeBlock(b64, md, static_cast<int>(md_len));
    return std::string("pin-sha256:") + reinterpret_cast<const char*>(b64);
}

}  // namespace gp::tls
