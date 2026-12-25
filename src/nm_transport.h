// TunnelTransport on NetworkManager and its OpenConnect plugin. The plugin runs
// openconnect as its own unprivileged user; this process needs no privileges.
//
// NetworkManager's openconnect cannot call back with certificates, so they are
// checked first: the gateway's chain is fetched, put through the caller's
// policy, and the connection is pinned to the approved key.
//
// The connection is volatile and tied to this process: NetworkManager takes the
// VPN down if it exits, and then forgets it. Nothing is written to disk; while
// the VPN is up, NetworkManager keeps the cookie in a root-only file under /run
// (memory), as it does for any connection with stored secrets.
#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>

#include "gp/tunnel_client.h"  // BackendOptions

namespace gp::tunnel {

class NetworkManagerTransport : public TunnelTransport {
   public:
    explicit NetworkManagerTransport(BackendOptions options,
                                     std::chrono::seconds timeout = std::chrono::seconds(60));
    ~NetworkManagerTransport() override;  // disconnects
    NetworkManagerTransport(const NetworkManagerTransport&) = delete;
    NetworkManagerTransport& operator=(const NetworkManagerTransport&) = delete;

    // NetworkManager is running and has the OpenConnect plugin.
    static bool usable(std::string* why);

    bool connect(const TunnelConfig& cfg, const std::string& session_cookie, CertCallback on_cert,
                 std::string* err) override;
    void disconnect() override;
    // False once the VPN has gone down, also when switched off in the desktop.
    bool connected() const override { return up_.load(); }
    std::string session_metadata_xml() const override { return ""; }

   private:
    struct Impl;
    const BackendOptions options_;
    const std::chrono::seconds timeout_;
    std::unique_ptr<Impl> impl_;
    std::atomic<bool> up_{false};
};

}  // namespace gp::tunnel
