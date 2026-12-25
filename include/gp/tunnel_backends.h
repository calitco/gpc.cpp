// The tunnel backends behind gp::tunnel::TunnelTransport:
//
//   openconnect     libopenconnect in this process. Creating the interface
//                   needs CAP_NET_ADMIN, in practice root.
//   networkmanager  NetworkManager's OpenConnect plugin runs the tunnel. The
//                   caller stays unprivileged and the VPN shows up in the
//                   desktop's network menu.
//
// Each is compiled in only when its library is found at build time.
#pragma once

#include <memory>
#include <string>

#include "gp/tunnel_client.h"  // Backend, BackendOptions

namespace gp::tunnel {

// The backend that `wanted` would use now. Automatic, with *why saying what is
// missing, when none can be used.
Backend select_backend(Backend wanted, std::string* why);

// A transport of the selected backend; nullptr with *err when there is none.
std::unique_ptr<TunnelTransport> make_transport(Backend wanted, const BackendOptions& options,
                                                std::string* err = nullptr);

}  // namespace gp::tunnel
