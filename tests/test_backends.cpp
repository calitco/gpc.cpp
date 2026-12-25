// Tests for tunnel backend selection. What can be selected depends on the build
// and the machine, so these check the contract that holds everywhere; the
// backends themselves are exercised by tests/integration.
#include <gp/tunnel_backends.h>
#include <unistd.h>

#include <string>

#include "test_framework.h"

using namespace gp::tunnel;

TEST(backends, names_round_trip) {
    for (const Backend b : {Backend::Automatic, Backend::OpenConnect, Backend::NetworkManager}) {
        Backend parsed = Backend::Automatic;
        CHECK(parse_backend(backend_name(b), &parsed));
        CHECK(parsed == b);
    }
    Backend parsed = Backend::Automatic;
    CHECK(parse_backend("nm", &parsed));
    CHECK(parsed == Backend::NetworkManager);
    CHECK(!parse_backend("wireguard", &parsed));
    CHECK(!parse_backend("", &parsed));
}

TEST(backends, a_transport_exists_exactly_when_one_can_be_selected) {
    for (const Backend wanted :
         {Backend::Automatic, Backend::OpenConnect, Backend::NetworkManager}) {
        std::string why, err;
        const Backend selected = select_backend(wanted, &why);
        const auto transport = make_transport(wanted, BackendOptions{}, &err);
        if (selected == Backend::Automatic) {
            CHECK(!why.empty());
            CHECK(transport == nullptr);
            CHECK_EQ(err, why);
        } else {
            CHECK(wanted == Backend::Automatic || selected == wanted);
            CHECK(transport != nullptr);
            CHECK(!transport->connected());
        }
    }
}

TEST(backends, libopenconnect_needs_privileges) {
    std::string why;
    const Backend selected = select_backend(Backend::OpenConnect, &why);
    if (geteuid() != 0) {
        CHECK(selected == Backend::Automatic);
#ifdef GPC_HAVE_OPENCONNECT
        CHECK(why.find("root") != std::string::npos);
#else
        CHECK(why.find("libopenconnect") != std::string::npos);
#endif
    }
}

int main() {
    return gp::test::Registry::instance().run_all();
}
