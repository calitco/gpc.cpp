// Drives one tunnel backend against tests/integration/fake_gateway.py, to check
// that the certificate policy governs the tunnel connection itself.
//
// usage: transport_check <openconnect|networkmanager> <host:port> <ca.pem>
#include <gp/tunnel_backends.h>
#include <gp/tunnel_client.h>

#include <chrono>
#include <iostream>
#include <string>
#include <thread>

using namespace gp::tunnel;

namespace {

const char* kCookie =
    "authcookie=0123456789abcdef0123456789abcdef&portal=Portal&user=alice&domain=corp&"
    "computer=check";

int failures = 0;

void check(const std::string& what, bool ok, const std::string& detail = "") {
    std::cout << (ok ? "PASS " : "FAIL ") << what << (detail.empty() ? "" : ": " + detail) << "\n";
    failures += ok ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    Backend backend = Backend::Automatic;
    if (argc != 4 || !parse_backend(argv[1], &backend)) {
        std::cerr << "usage: transport_check <backend> <host:port> <ca.pem>\n";
        return 2;
    }
    const TunnelConfig cfg{std::string("https://") + argv[2] + "/ssl-tunnel-connect.sslvpn", "ssl"};
    const std::string ca = argv[3];

    auto attempt = [&](gp::SecurityOptions opts, bool expect_up, const std::string& what) {
        std::string err;
        auto transport = make_transport(backend, BackendOptions{}, &err);
        if (!transport) {
            check(what, false, err);
            return;
        }
        TunnelClient tunnel(opts, std::move(transport));
        const bool up = tunnel.connect(cfg, kCookie, &err);
        const bool asked = !tunnel.cert_decisions().empty();
        check(what + " (certificate policy asked)", asked);
        check(what, up == expect_up, err);
        if (up) {
            std::this_thread::sleep_for(std::chrono::seconds(2));
            check(what + " (stays up)", tunnel.alive());
            tunnel.disconnect();
        }
    };

    gp::SecurityOptions trusted;
    trusted.ca_bundle_path = ca;
    attempt(trusted, true, "the gateway's CA is accepted");

    gp::SecurityOptions pinned = trusted;
    pinned.pinned_gateway_cert_sha256 = std::string(64, '0');
    attempt(pinned, false, "a wrong pin is refused");

    attempt(gp::SecurityOptions{}, false, "an unknown CA is refused");

    return failures == 0 ? 0 : 1;
}
