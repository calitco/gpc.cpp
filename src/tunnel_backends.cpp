// Tunnel backend selection — see include/gp/tunnel_backends.h.
#include "gp/tunnel_backends.h"

#include <linux/capability.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifdef GPC_HAVE_OPENCONNECT
#include "openconnect_transport.h"
#endif
#ifdef GPC_HAVE_LIBNM
#include "nm_transport.h"
#endif

namespace gp::tunnel {

namespace {

#ifdef GPC_HAVE_OPENCONNECT
// CAP_NET_ADMIN is what creating a tun interface takes.
bool can_create_interfaces() {
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct data[2]{};
    if (syscall(SYS_capget, &header, data) != 0)
        return geteuid() == 0;
    return (data[CAP_TO_INDEX(CAP_NET_ADMIN)].effective & CAP_TO_MASK(CAP_NET_ADMIN)) != 0;
}
#endif

bool openconnect_usable(std::string* why) {
#ifdef GPC_HAVE_OPENCONNECT
    if (can_create_interfaces())
        return true;
    *why = "creating the VPN interface needs root (run with sudo)";
    return false;
#else
    *why = "this build has no libopenconnect backend";
    return false;
#endif
}

bool networkmanager_usable(std::string* why) {
#ifdef GPC_HAVE_LIBNM
    return NetworkManagerTransport::usable(why);
#else
    *why = "this build has no NetworkManager backend";
    return false;
#endif
}

}  // namespace

Backend select_backend(Backend wanted, std::string* why) {
    std::string oc, nm;
    if (wanted == Backend::OpenConnect) {
        if (openconnect_usable(&oc))
            return Backend::OpenConnect;
        *why = oc;
    } else if (wanted == Backend::NetworkManager) {
        if (networkmanager_usable(&nm))
            return Backend::NetworkManager;
        *why = nm;
    } else {
        // Root drives the tunnel itself; anyone else asks NetworkManager.
        if (openconnect_usable(&oc))
            return Backend::OpenConnect;
        if (networkmanager_usable(&nm))
            return Backend::NetworkManager;
        *why = oc + "; " + nm;
    }
    return Backend::Automatic;
}

std::unique_ptr<TunnelTransport> make_transport(Backend wanted,
                                                [[maybe_unused]] const BackendOptions& options,
                                                std::string* err) {
    std::string why;
    [[maybe_unused]] const Backend selected = select_backend(wanted, &why);
#ifdef GPC_HAVE_OPENCONNECT
    if (selected == Backend::OpenConnect)
        return std::make_unique<OpenConnectTransport>(options);
#endif
#ifdef GPC_HAVE_LIBNM
    if (selected == Backend::NetworkManager)
        return std::make_unique<NetworkManagerTransport>(options);
#endif
    if (err)
        *err = why;
    return nullptr;
}

}  // namespace gp::tunnel
