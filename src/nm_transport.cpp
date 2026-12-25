// NetworkManager backend — see nm_transport.h.
#include "nm_transport.h"

#include <NetworkManager.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include <cstdlib>
#include <functional>
#include <future>
#include <thread>
#include <utility>

#include "gp/tls_probe.h"
#include "gp/trace.h"

namespace gp::tunnel {

namespace {

constexpr const char* kService = "org.freedesktop.NetworkManager.openconnect";
constexpr std::chrono::seconds kProbeTimeout{10};
constexpr std::chrono::seconds kDeactivateTimeout{20};

// A thread running a GLib main loop: libnm objects live on it.
class GlibThread {
   public:
    GlibThread()
        : context_(g_main_context_new()), loop_(g_main_loop_new(context_, FALSE)), thread_([this] {
              g_main_context_push_thread_default(context_);
              g_main_loop_run(loop_);
              g_main_context_pop_thread_default(context_);
          }) {}
    ~GlibThread() {
        post([this] { g_main_loop_quit(loop_); });
        thread_.join();
        g_main_loop_unref(loop_);
        g_main_context_unref(context_);
    }
    GlibThread(const GlibThread&) = delete;
    GlibThread& operator=(const GlibThread&) = delete;

    // Run `fn` on the thread, without waiting.
    void post(std::function<void()> fn) {
        GSource* source = g_idle_source_new();
        g_source_set_callback(
            source,
            [](gpointer data) -> gboolean {
                (*static_cast<std::function<void()>*>(data))();
                return G_SOURCE_REMOVE;
            },
            new std::function<void()>(std::move(fn)),
            [](gpointer data) { delete static_cast<std::function<void()>*>(data); });
        g_source_attach(source, context_);
        g_source_unref(source);
    }
    // Run `fn` on the thread and wait for it.
    void run(const std::function<void()>& fn) {
        std::promise<void> done;
        post([&] {
            fn();
            done.set_value();
        });
        done.get_future().wait();
    }

   private:
    GMainContext* context_;
    GMainLoop* loop_;
    std::thread thread_;
};

std::string take_message(GError* error) {
    std::string message = error && error->message ? error->message : "unknown error";
    g_clear_error(&error);
    return message;
}

std::string reason_name(guint reason) {
    auto* type = static_cast<GEnumClass*>(g_type_class_ref(NM_TYPE_ACTIVE_CONNECTION_STATE_REASON));
    const GEnumValue* value = g_enum_get_value(type, static_cast<gint>(reason));
    const std::string name = value ? value->value_nick : std::to_string(reason);
    g_type_class_unref(type);
    return name;
}

bool has_openconnect_plugin() {
    GSList* plugins = nm_vpn_plugin_info_list_load();
    const bool found = nm_vpn_plugin_info_list_find_by_service(plugins, kService) != nullptr;
    g_slist_free_full(plugins, g_object_unref);
    return found;
}

// "https://host[:port]/..." split into host and port.
bool split_endpoint(const std::string& url, std::string* host, std::string* authority,
                    std::uint16_t* port) {
    if (url.rfind("https://", 0) != 0)
        return false;
    *authority = url.substr(8, url.find_first_of("/?#", 8) - 8);
    size_t colon = authority->rfind(':');
    if (colon != std::string::npos && authority->find(']', colon) != std::string::npos)
        colon = std::string::npos;  // inside an IPv6 literal
    *host = authority->substr(0, colon);
    const long n = colon == std::string::npos ? 443 : std::atol(authority->c_str() + colon + 1);
    *port = static_cast<std::uint16_t>(n);
    return !host->empty() && n > 0 && n < 65536;
}

bool is_ip_literal(const std::string& host) {
    in_addr a4{};
    return (!host.empty() && host.front() == '[') || inet_pton(AF_INET, host.c_str(), &a4) == 1;
}

}  // namespace

struct NetworkManagerTransport::Impl {
    explicit Impl(std::atomic<bool>& up_flag) : up(up_flag) {}

    std::atomic<bool>& up;
    GlibThread glib;
    // Used on the GLib thread only.
    NMClient* client = nullptr;
    NMActiveConnection* active = nullptr;

    // Shared with the waiting thread.
    std::mutex mu;
    std::condition_variable cv;
    bool answered = false;  // the activation request has returned
    std::string error;
    guint state = NM_ACTIVE_CONNECTION_STATE_UNKNOWN;
    guint reason = 0;

    void set_state(guint new_state, guint new_reason) {
        {
            std::lock_guard<std::mutex> lk(mu);
            state = new_state;
            reason = new_reason;
        }
        up.store(new_state == NM_ACTIVE_CONNECTION_STATE_ACTIVATED);
        cv.notify_all();
    }

    static void on_state_changed(NMActiveConnection*, guint state, guint reason, gpointer self) {
        GP_TRACE("networkmanager: state ", state, " (", reason_name(reason), ")");
        static_cast<Impl*>(self)->set_state(state, reason);
    }

    static void on_activated(GObject* source, GAsyncResult* result, gpointer data) {
        auto* self = static_cast<Impl*>(data);
        GError* error = nullptr;
        GVariant* details = nullptr;
        NMActiveConnection* active = nm_client_add_and_activate_connection2_finish(
            NM_CLIENT(source), result, &details, &error);
        if (details)
            g_variant_unref(details);
        std::string message;
        if (active) {
            self->active = active;  // our reference
            g_signal_connect(active, "state-changed", G_CALLBACK(on_state_changed), self);
            self->set_state(nm_active_connection_get_state(active),
                            nm_active_connection_get_state_reason(active));
        } else {
            message = take_message(error);
        }
        {
            std::lock_guard<std::mutex> lk(self->mu);
            self->answered = true;
            self->error = message;
        }
        self->cv.notify_all();
    }

    // Deactivate and drop every libnm object.
    void close() {
        bool running = false;
        glib.run([&] {
            running = active && nm_active_connection_get_state(active) !=
                                    NM_ACTIVE_CONNECTION_STATE_DEACTIVATED;
            if (running)
                nm_client_deactivate_connection_async(client, active, nullptr, nullptr, nullptr);
        });
        if (running) {
            std::unique_lock<std::mutex> lk(mu);
            cv.wait_for(lk, kDeactivateTimeout,
                        [&] { return state == NM_ACTIVE_CONNECTION_STATE_DEACTIVATED; });
        }
        glib.run([&] {
            if (active) {
                g_signal_handlers_disconnect_by_data(active, this);
                g_clear_object(&active);
            }
            g_clear_object(&client);
        });
        up.store(false);
    }
};

NetworkManagerTransport::NetworkManagerTransport(BackendOptions options,
                                                 std::chrono::seconds timeout)
    : options_(std::move(options)), timeout_(timeout) {}

NetworkManagerTransport::~NetworkManagerTransport() {
    disconnect();
}

bool NetworkManagerTransport::usable(std::string* why) {
    // A context of its own: the default one may belong to the caller's main
    // loop, on another thread.
    GMainContext* context = g_main_context_new();
    g_main_context_push_thread_default(context);
    GError* error = nullptr;
    NMClient* client = nm_client_new(nullptr, &error);
    const bool running = client && nm_client_get_nm_running(client);
    g_clear_object(&client);
    while (g_main_context_iteration(context, FALSE)) {
    }
    g_main_context_pop_thread_default(context);
    g_main_context_unref(context);
    if (error) {
        *why = "cannot reach NetworkManager: " + take_message(error);
        return false;
    }
    if (!running) {
        *why = "NetworkManager is not running";
        return false;
    }
    if (!has_openconnect_plugin()) {
        *why = "NetworkManager's OpenConnect plugin is not installed (NetworkManager-openconnect)";
        return false;
    }
    return true;
}

bool NetworkManagerTransport::connect(const TunnelConfig& cfg, const std::string& session_cookie,
                                      CertCallback on_cert, std::string* err) {
    auto fail = [&](const std::string& msg) {
        if (err)
            *err = "networkmanager: " + msg;
        if (impl_) {
            impl_->close();
            impl_.reset();
        }
        return false;
    };
    if (impl_)
        return fail("already connected");
    std::string host, authority;
    std::uint16_t port = 0;
    if (!split_endpoint(cfg.endpoint_url, &host, &authority, &port))
        return fail("the gateway must be https");

    // Check the certificate here; NetworkManager is then pinned to its key.
    tls::PeerChain chain;
    std::string probe_error;
    if (!tls::fetch_peer_chain(host, port, kProbeTimeout, &chain, &probe_error))
        return fail(probe_error);
    PresentedCert pc;
    pc.leaf_der = chain.leaf_der;
    pc.intermediates = chain.intermediates;
    pc.host_or_ip = host.front() == '[' ? host.substr(1, host.size() - 2) : host;
    if (!on_cert || !on_cert(pc))
        return fail("certificate rejected");
    const std::string pin = tls::spki_pin(chain.leaf_der);
    if (pin.empty())
        return fail("cannot pin the gateway certificate");

    impl_ = std::make_unique<Impl>(up_);
    Impl& im = *impl_;
    std::string error;
    im.glib.run([&] {
        GError* gerror = nullptr;
        im.client = nm_client_new(nullptr, &gerror);
        if (!im.client) {
            error = take_message(gerror);
            return;
        }
        // The VPN runs over NetworkManager's primary connection.
        if (!nm_client_get_primary_connection(im.client)) {
            error = "NetworkManager has no network connection to run the VPN over";
            return;
        }

        NMConnection* connection = nm_simple_connection_new();
        auto* settings = NM_SETTING_CONNECTION(nm_setting_connection_new());
        char* uuid = nm_utils_uuid_generate();
        g_object_set(settings, NM_SETTING_CONNECTION_ID, ("GPC " + host).c_str(),
                     NM_SETTING_CONNECTION_UUID, uuid, NM_SETTING_CONNECTION_TYPE,
                     NM_SETTING_VPN_SETTING_NAME, NM_SETTING_CONNECTION_AUTOCONNECT, FALSE,
                     nullptr);
        g_free(uuid);
        nm_connection_add_setting(connection, NM_SETTING(settings));

        auto* vpn = NM_SETTING_VPN(nm_setting_vpn_new());
        g_object_set(vpn, NM_SETTING_VPN_SERVICE_TYPE, kService, nullptr);
        nm_setting_vpn_add_data_item(vpn, "gateway", authority.c_str());
        nm_setting_vpn_add_data_item(vpn, "protocol", "gp");
        if (cfg.proto == "ssl")
            nm_setting_vpn_add_data_item(vpn, "disable_udp", "yes");
        // NetworkManager needs the secrets with the request: there is no agent
        // to ask for them later.
        nm_setting_vpn_add_secret(vpn, "gateway", authority.c_str());
        nm_setting_vpn_add_secret(vpn, "cookie", session_cookie.c_str());
        nm_setting_vpn_add_secret(vpn, "gwcert", pin.c_str());
        // Connect where the certificate was checked, also if DNS changes.
        if (!is_ip_literal(host) && !chain.address.empty())
            nm_setting_vpn_add_secret(vpn, "resolve", (host + ":" + chain.address).c_str());
        nm_connection_add_setting(connection, NM_SETTING(vpn));

        GVariantBuilder options;
        g_variant_builder_init(&options, G_VARIANT_TYPE("a{sv}"));
        g_variant_builder_add(&options, "{sv}", "persist", g_variant_new_string("volatile"));
        g_variant_builder_add(&options, "{sv}", "bind-activation",
                              g_variant_new_string("dbus-client"));
        nm_client_add_and_activate_connection2(im.client, connection, nullptr, nullptr,
                                               g_variant_builder_end(&options), nullptr,
                                               &Impl::on_activated, &im);
        g_object_unref(connection);
    });
    if (!error.empty())
        return fail(error);

    std::string problem;
    {
        std::unique_lock<std::mutex> lk(im.mu);
        auto settled = [&] {
            return (im.answered && !im.error.empty()) ||
                   im.state == NM_ACTIVE_CONNECTION_STATE_ACTIVATED ||
                   im.state == NM_ACTIVE_CONNECTION_STATE_DEACTIVATED;
        };
        const auto deadline = std::chrono::steady_clock::now() + timeout_;
        bool cancelled = false;
        while (!settled() && !cancelled && std::chrono::steady_clock::now() < deadline) {
            im.cv.wait_for(lk, std::chrono::milliseconds(200), settled);
            cancelled = options_.cancelled && options_.cancelled();
        }
        if (cancelled)
            problem = "cancelled";
        else if (!settled())
            problem = "timed out waiting for the VPN";
        else if (!im.error.empty())
            problem = im.error;
        else if (im.state != NM_ACTIVE_CONNECTION_STATE_ACTIVATED)
            problem = "the VPN did not come up (" + reason_name(im.reason) +
                      "); see journalctl -u NetworkManager";
    }
    if (!problem.empty())
        return fail(problem);
    GP_TRACE("networkmanager: VPN is up");
    return true;
}

void NetworkManagerTransport::disconnect() {
    if (!impl_)
        return;
    impl_->close();
    impl_.reset();
}

}  // namespace gp::tunnel
