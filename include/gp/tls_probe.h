// Fetches the certificates a TLS server presents, so that the certificate
// policy can be applied to a gateway whose tunnel another program will open,
// and pins the key it approved (see gp::tunnel::NetworkManagerTransport).
#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace gp::tls {

struct PeerChain {
    std::vector<unsigned char> leaf_der;
    std::vector<std::vector<unsigned char>> intermediates;
    std::string address;  // the IP address that was connected to
};

// Connect to host:port and return the presented certificates WITHOUT verifying
// them: the caller decides. `host` may be a name or an IP address (IPv6 with or
// without brackets); a name is sent as SNI.
bool fetch_peer_chain(const std::string& host, std::uint16_t port,
                      std::chrono::milliseconds timeout, PeerChain* out,
                      std::string* err = nullptr);

// "pin-sha256:<base64 SHA-256 of the SubjectPublicKeyInfo>", the form that
// openconnect --servercert takes. Empty if `cert_der` is not a certificate.
std::string spki_pin(const std::vector<unsigned char>& cert_der);

}  // namespace gp::tls
