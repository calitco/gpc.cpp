// libopenconnect backend — see openconnect_transport.h.
//
// libopenconnect only asks about a certificate that fails its own checks, so
// system trust is turned off: every gateway certificate then goes to the
// caller's policy (CertPolicyCallback), which verifies the chain and name.
#include "openconnect_transport.h"

#include <openconnect.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <utility>
#include <vector>

#include "gp/gp_protocol.h"
#include "gp/trace.h"

namespace gp::tunnel {

namespace {

// As openconnect's command-line client does.
constexpr int kReconnectTimeoutS = 300;
constexpr int kReconnectIntervalS = 10;
constexpr int kEspAttemptPeriodS = 60;
constexpr std::chrono::milliseconds kCancelPoll{200};

void init_ssl_once() {
    static std::once_flag once;
    std::call_once(once, [] { openconnect_init_ssl(); });
}

// "https://host[:port]/" from an endpoint URL; empty if it is not https.
std::string origin_of(const std::string& url) {
    if (url.rfind("https://", 0) != 0)
        return "";
    const size_t end = url.find_first_of("/?#", 8);
    return url.substr(0, end) + "/";
}

std::string cookie_value(const std::string& cookie, const std::string& name) {
    for (size_t pos = 0; pos < cookie.size();) {
        const size_t end = std::min(cookie.find('&', pos), cookie.size());
        if (cookie.compare(pos, name.size() + 1, name + "=") == 0) {
            const size_t start = pos + name.size() + 1;
            return protocol::percent_decode(cookie.substr(start, end - start), true);
        }
        pos = end + 1;
    }
    return "";
}

// The library may log request URLs, which carry the cookie.
std::string redact(std::string line, const std::string& secret) {
    for (size_t at = line.find("authcookie="); at != std::string::npos;
         at = line.find("authcookie=", at + 14)) {
        const size_t start = at + 11;
        const size_t end = std::min(line.find_first_of("& \t\r\n\"'", start), line.size());
        line.replace(start, end - start, "***");
    }
    return protocol::sanitize_message(line, {secret});
}

}  // namespace

OpenConnectTransport::OpenConnectTransport(BackendOptions options) : options_(std::move(options)) {}

OpenConnectTransport::~OpenConnectTransport() {
    disconnect();
}

int OpenConnectTransport::validate_certificate(void* self, const char*) {
    auto* t = static_cast<OpenConnectTransport*>(self);
    PresentedCert pc;
    oc_cert* chain = nullptr;
    const int n = openconnect_get_peer_cert_chain(t->vpn_, &chain);
    for (int i = 0; i < n; ++i) {
        std::vector<unsigned char> der(chain[i].der_data, chain[i].der_data + chain[i].der_len);
        if (i == 0)
            pc.leaf_der = std::move(der);
        else
            pc.intermediates.push_back(std::move(der));
    }
    if (n > 0)
        openconnect_free_peer_cert_chain(t->vpn_, chain);
    if (const char* name = openconnect_get_dnsname(t->vpn_))
        pc.host_or_ip = name;
    if (pc.host_or_ip.size() > 1 && pc.host_or_ip.front() == '[')
        pc.host_or_ip = pc.host_or_ip.substr(1, pc.host_or_ip.size() - 2);
    const bool accepted = !pc.leaf_der.empty() && t->on_cert_ && t->on_cert_(pc);
    return accepted ? 0 : 1;  // non-zero aborts the handshake
}

void OpenConnectTransport::progress(void* self, int level, const char* fmt, ...) {
    if (level > PRG_INFO)
        return;  // debug output includes HTTP traffic
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(buf, sizeof buf, fmt, args);
    va_end(args);
    auto* t = static_cast<OpenConnectTransport*>(self);
    const std::string line = redact(buf, t->secret_);
    if (line.empty())
        return;
    if (level == PRG_ERR) {
        std::lock_guard<std::mutex> lk(t->log_mu_);
        t->last_error_ = line;
    }
    GP_TRACE("openconnect: ", line);
}

std::string OpenConnectTransport::last_error() const {
    std::lock_guard<std::mutex> lk(log_mu_);
    return last_error_;
}

bool OpenConnectTransport::connect(const TunnelConfig& cfg, const std::string& session_cookie,
                                   CertCallback on_cert, std::string* err) {
    auto fail = [&](const std::string& msg) {
        const std::string detail = last_error();
        if (err)
            *err = "openconnect: " + msg + (detail.empty() ? "" : " (" + detail + ")");
        destroy();
        return false;
    };
    if (vpn_)
        return fail("already connected");
    const std::string origin = origin_of(cfg.endpoint_url);
    if (origin.empty())
        return fail("the gateway must be https");

    init_ssl_once();
    on_cert_ = std::move(on_cert);
    secret_ = cookie_value(session_cookie, "authcookie");
    last_error_.clear();
    vpn_ = openconnect_vpninfo_new("PAN GlobalProtect", &validate_certificate, nullptr, nullptr,
                                   &progress, this);
    if (!vpn_)
        return fail("cannot initialise libopenconnect");
    openconnect_set_loglevel(vpn_, PRG_INFO);
    openconnect_set_system_trust(vpn_, 0);
    if (openconnect_set_protocol(vpn_, "gp") != 0 ||
        openconnect_parse_url(vpn_, origin.c_str()) != 0 ||
        openconnect_set_cookie(vpn_, session_cookie.c_str()) != 0)
        return fail("cannot configure the connection");
    if (cfg.proto == "ssl")
        openconnect_disable_dtls(vpn_);  // no ESP: HTTPS only
    command_fd_ = openconnect_setup_cmd_pipe(vpn_);
    if (command_fd_ < 0)
        return fail("cannot create the control pipe");
    // The library's blocking calls give up when told to on the pipe.
    std::atomic<bool> connecting{true};
    std::thread watcher([this, &connecting] {
        while (connecting && options_.cancelled) {
            if (options_.cancelled()) {
                command(OC_CMD_CANCEL);
                break;
            }
            std::this_thread::sleep_for(kCancelPoll);
        }
    });
    const int made = openconnect_make_cstp_connection(vpn_);
    connecting = false;
    watcher.join();
    if (options_.cancelled && options_.cancelled())
        return fail("cancelled");
    if (made != 0)
        return fail("the gateway did not accept the tunnel");
    if (openconnect_setup_tun_device(
            vpn_, options_.vpnc_script.c_str(),
            options_.interface_name.empty() ? nullptr : options_.interface_name.c_str()) != 0)
        return fail("cannot set up the VPN interface");
    if (openconnect_setup_dtls(vpn_, kEspAttemptPeriodS) != 0)
        GP_TRACE("openconnect: ESP is not available; using HTTPS");

    running_.store(true);
    loop_ = std::thread([this] {
        // Returns 0 to ask for a reconnect; anything else ends the tunnel.
        while (openconnect_mainloop(vpn_, kReconnectTimeoutS, kReconnectIntervalS) == 0) {
        }
        running_.store(false);
        GP_TRACE("openconnect: the tunnel has ended");
    });
    return true;
}

void OpenConnectTransport::command(char c) const {
    while (::write(command_fd_, &c, 1) < 0 && errno == EINTR) {
    }
}

void OpenConnectTransport::destroy() {
    if (loop_.joinable()) {
        command(OC_CMD_CANCEL);
        loop_.join();  // the main loop logs out before it returns
    }
    if (vpn_) {
        openconnect_vpninfo_free(vpn_);  // runs the script's "disconnect"
        vpn_ = nullptr;
        command_fd_ = -1;  // closed with the rest
    }
    running_.store(false);
}

void OpenConnectTransport::disconnect() {
    destroy();
}

}  // namespace gp::tunnel
