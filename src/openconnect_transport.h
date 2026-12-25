// TunnelTransport on libopenconnect, run in this process. Needs CAP_NET_ADMIN.
#pragma once

#include <atomic>
#include <mutex>
#include <string>
#include <thread>

#include "gp/tunnel_backends.h"
#include "gp/tunnel_client.h"

struct openconnect_info;

namespace gp::tunnel {

class OpenConnectTransport : public TunnelTransport {
   public:
    explicit OpenConnectTransport(BackendOptions options);
    ~OpenConnectTransport() override;  // disconnects
    OpenConnectTransport(const OpenConnectTransport&) = delete;
    OpenConnectTransport& operator=(const OpenConnectTransport&) = delete;

    bool connect(const TunnelConfig& cfg, const std::string& session_cookie, CertCallback on_cert,
                 std::string* err) override;
    // Stops the tunnel, removes the interface and routes, and logs out.
    void disconnect() override;
    // False once the tunnel has ended, also on its own.
    bool connected() const override { return running_.load(); }
    std::string session_metadata_xml() const override { return ""; }

   private:
    static int validate_certificate(void* self, const char* reason);
    static void progress(void* self, int level, const char* fmt, ...)
        __attribute__((format(printf, 3, 4)));
    std::string last_error() const;
    void command(char c) const;  // to the main loop, or to a blocking connect
    void destroy();

    BackendOptions options_;
    openconnect_info* vpn_ = nullptr;
    int command_fd_ = -1;  // writing to it controls the main loop
    std::thread loop_;
    std::atomic<bool> running_{false};
    CertCallback on_cert_;
    std::string secret_;  // the authcookie, masked in log lines
    mutable std::mutex log_mu_;
    std::string last_error_;
};

}  // namespace gp::tunnel
