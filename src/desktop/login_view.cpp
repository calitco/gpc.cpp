// Sign-in web view — see login_view.h.
#include "login_view.h"

#include <libsoup/soup.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <sys/stat.h>

#include <cctype>
#include <map>
#include <utility>
#include <vector>

#include "gp/cert_policy.h"
#include "gp/gp_protocol.h"
#include "gp/tls_probe.h"
#include "gp/trace.h"
#include "gp/tunnel_client.h"

namespace gp::desktop {

namespace {

constexpr std::chrono::seconds kProbeTimeout{10};

std::string uri_host(const char* uri) {
    if (!uri)
        return "";
    GUri* parsed = g_uri_parse(uri, G_URI_FLAGS_NONE, nullptr);
    if (!parsed)
        return "";
    const char* host = g_uri_get_host(parsed);
    std::string out = host ? host : "";
    g_uri_unref(parsed);
    return out;
}

bool server_host_port(const std::string& server_url, std::string* host, int* port) {
    GUri* parsed = g_uri_parse(server_url.c_str(), G_URI_FLAGS_NONE, nullptr);
    if (!parsed)
        return false;
    const char* h = g_uri_get_host(parsed);
    *host = h ? h : "";
    *port = g_uri_get_port(parsed) > 0 ? g_uri_get_port(parsed) : 443;
    g_uri_unref(parsed);
    return !host->empty();
}

std::vector<unsigned char> der_of(GTlsCertificate* cert) {
    GByteArray* bytes = nullptr;
    g_object_get(cert, "certificate", &bytes, nullptr);
    if (!bytes)
        return {};
    std::vector<unsigned char> der(bytes->data, bytes->data + bytes->len);
    g_byte_array_unref(bytes);
    return der;
}

GTlsCertificate* certificate_from_der(const std::vector<unsigned char>& der) {
    const unsigned char* p = der.data();
    X509* x509 = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
    if (!x509)
        return nullptr;
    BIO* bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, x509);
    char* pem = nullptr;
    const long len = BIO_get_mem_data(bio, &pem);
    GTlsCertificate* cert = g_tls_certificate_new_from_pem(pem, static_cast<gssize>(len), nullptr);
    BIO_free(bio);
    X509_free(x509);
    return cert;
}

}  // namespace

struct LoginView::Impl {
    SignInRequest request;
    Done done;
    LoginView* owner = nullptr;
    std::string server_host;
    int server_port = 443;
    bool finished = false;
    bool allowed_certificate = false;
    WebKitNetworkSession* session = nullptr;
    WebKitWebView* view = nullptr;
    GCancellable* cancellable = g_cancellable_new();

    void finish(std::optional<std::string> link, const std::string& error) {
        if (finished)
            return;
        finished = true;
        if (link)
            GP_TRACE("sign-in window: signed in");
        else
            GP_TRACE("sign-in window: ", error);
        done(std::move(link), error);
    }

    // The client's TLS policy for the server, as for its own requests.
    bool acceptable(const std::vector<unsigned char>& leaf,
                    std::vector<std::vector<unsigned char>> intermediates, std::string* why) const {
        tunnel::PresentedCert pc{leaf, std::move(intermediates), server_host};
        const tunnel::CertPolicyCallback policy(
            request.security, std::make_unique<cert::OpenSslCertificateVerifier>(request.security));
        const auto result = policy(pc);
        *why = result.reason;
        return result.accept;
    }

    bool acceptable(GTlsCertificate* cert, std::string* why) const {
        std::vector<std::vector<unsigned char>> intermediates;
        for (GTlsCertificate* up = g_tls_certificate_get_issuer(cert); up;
             up = g_tls_certificate_get_issuer(up)) {
            intermediates.push_back(der_of(up));
        }
        return acceptable(der_of(cert), std::move(intermediates), why);
    }

    // A response from the server: check the certificate, then look for the
    // result in its headers.
    void inspect(WebKitWebResource* resource) {
        WebKitURIResponse* response = webkit_web_resource_get_response(resource);
        if (!response)
            return;
        const char* uri = webkit_uri_response_get_uri(response);
        if (!uri || !protocol::same_server(uri, request.server_url))
            return;  // only the server's own answers count

        GTlsCertificate* cert = nullptr;
        GTlsCertificateFlags errors{};
        std::string why = "no certificate";
        if (!webkit_web_view_get_tls_info(view, &cert, &errors) || !cert ||
            !acceptable(cert, &why)) {
            finish(std::nullopt, "the server's certificate was refused: " + why);
            return;
        }

        std::map<std::string, std::string> headers;
        if (SoupMessageHeaders* list = webkit_uri_response_get_http_headers(response)) {
            for (const char* name : {"saml-auth-status", "saml-username", "prelogin-cookie",
                                     "portal-userauthcookie"}) {
                if (const char* value = soup_message_headers_get_one(list, name))
                    headers[name] = value;
            }
        }
        protocol::SamlResult result;
        std::string error;
        if (protocol::saml_result_from_headers(headers, &result, &error)) {
            finish(protocol::saml_callback_link(result), "");
            return;
        }
        // Some servers only put the result in a comment in the page.
        webkit_web_resource_get_data(
            resource, cancellable,
            [](GObject* source, GAsyncResult* async, gpointer self) {
                gsize length = 0;
                GError* gerror = nullptr;
                guchar* data = webkit_web_resource_get_data_finish(WEBKIT_WEB_RESOURCE(source),
                                                                   async, &length, &gerror);
                if (!data) {
                    g_clear_error(&gerror);
                    return;  // also when the view is gone (cancelled)
                }
                const std::string page(reinterpret_cast<char*>(data), length);
                g_free(data);
                protocol::SamlResult from_page;
                std::string ignored;
                if (protocol::saml_result_from_page(page, &from_page, &ignored)) {
                    static_cast<Impl*>(self)->finish(protocol::saml_callback_link(from_page), "");
                }
            },
            this);
    }

    static void on_load_changed(WebKitWebView* view, WebKitLoadEvent event, gpointer self) {
        auto* impl = static_cast<Impl*>(self);
        if (event == WEBKIT_LOAD_FINISHED && !impl->finished) {
            if (WebKitWebResource* resource = webkit_web_view_get_main_resource(view))
                impl->inspect(resource);
        }
    }

    bool follow_link(const char* uri) {
        if (!uri || !g_str_has_prefix(uri, "globalprotectcallback:"))
            return false;
        finish(std::string(uri), "");
        return true;
    }

    static gboolean on_decide_policy(WebKitWebView* view, WebKitPolicyDecision* decision,
                                     WebKitPolicyDecisionType type, gpointer self) {
        if (type != WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION &&
            type != WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION)
            return FALSE;
        WebKitNavigationAction* action = webkit_navigation_policy_decision_get_navigation_action(
            WEBKIT_NAVIGATION_POLICY_DECISION(decision));
        WebKitURIRequest* request = webkit_navigation_action_get_request(action);
        const char* uri = webkit_uri_request_get_uri(request);
        if (static_cast<Impl*>(self)->follow_link(uri)) {
            webkit_policy_decision_ignore(decision);
            return TRUE;
        }
        if (type == WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION) {
            webkit_web_view_load_request(view, request);  // no pop-up windows
            webkit_policy_decision_ignore(decision);
            return TRUE;
        }
        return FALSE;
    }

    static gboolean on_load_failed(WebKitWebView*, WebKitLoadEvent, const char* uri, GError*,
                                   gpointer self) {
        // A redirect to the callback scheme may arrive as a failed load.
        return static_cast<Impl*>(self)->follow_link(uri) ? TRUE : FALSE;
    }

    static gboolean on_tls_errors(WebKitWebView*, const char* uri, GTlsCertificate* cert,
                                  GTlsCertificateFlags, gpointer self) {
        auto* impl = static_cast<Impl*>(self);
        std::string why;
        if (protocol::same_server(uri ? uri : "", impl->request.server_url) &&
            !impl->acceptable(cert, &why))
            impl->finish(std::nullopt, "the server's certificate was refused: " + why);
        return FALSE;  // WebKit's error page; no way past it
    }

    static void on_uri(WebKitWebView* view, GParamSpec*, gpointer self) {
        auto* impl = static_cast<Impl*>(self);
        if (impl->owner->on_host)
            impl->owner->on_host(uri_host(webkit_web_view_get_uri(view)));
    }

    void load() { webkit_web_view_load_uri(view, request.page_url.c_str()); }

    // With a CA bundle of its own (or --ignore-tls-errors), the server's
    // certificate may not satisfy the system: check it under the client's policy
    // first and tell WebKit about that one certificate.
    void allow_server_certificate() {
        struct Probe {
            Impl* impl;
            std::string host;
            int port;
            tls::PeerChain chain;
            std::string error;
        };
        auto* probe = new Probe{this, server_host, server_port, {}, {}};
        GTask* task = g_task_new(
            nullptr, cancellable,
            [](GObject*, GAsyncResult* result, gpointer data) {
                auto* probe = static_cast<Probe*>(data);
                GError* gerror = nullptr;
                const bool reached = g_task_propagate_boolean(G_TASK(result), &gerror);
                if (g_error_matches(gerror, G_IO_ERROR, G_IO_ERROR_CANCELLED)) {
                    g_clear_error(&gerror);
                    delete probe;
                    return;  // the view is gone
                }
                g_clear_error(&gerror);
                Impl* impl = probe->impl;
                std::string why = probe->error;
                if (reached &&
                    impl->acceptable(probe->chain.leaf_der, probe->chain.intermediates, &why)) {
                    if (GTlsCertificate* cert = certificate_from_der(probe->chain.leaf_der)) {
                        webkit_network_session_allow_tls_certificate_for_host(
                            impl->session, cert, impl->server_host.c_str());
                        g_object_unref(cert);
                        impl->allowed_certificate = true;
                    }
                    impl->load();
                } else {
                    impl->finish(std::nullopt, "the server's certificate was refused: " + why);
                }
                delete probe;
            },
            probe);
        g_task_set_task_data(task, probe, nullptr);
        g_task_run_in_thread(task, [](GTask* task, gpointer, gpointer data, GCancellable*) {
            auto* probe = static_cast<Probe*>(data);
            g_task_return_boolean(
                task, tls::fetch_peer_chain(probe->host, static_cast<std::uint16_t>(probe->port),
                                            kProbeTimeout, &probe->chain, &probe->error));
        });
        g_object_unref(task);
    }
};

LoginView::LoginView(SignInRequest request, Done done) : impl_(std::make_unique<Impl>()) {
    Impl& im = *impl_;
    im.request = std::move(request);
    im.done = std::move(done);
    im.owner = this;
    server_host_port(im.request.server_url, &im.server_host, &im.server_port);

    if (im.request.remember) {
        const std::string data = std::string(g_get_user_data_dir()) + "/gpc/webkit";
        const std::string cache = std::string(g_get_user_cache_dir()) + "/gpc/webkit";
        g_mkdir_with_parents(data.c_str(), 0700);
        ::chmod(data.c_str(), 0700);
        im.session = webkit_network_session_new(data.c_str(), cache.c_str());
        webkit_cookie_manager_set_persistent_storage(
            webkit_network_session_get_cookie_manager(im.session), (data + "/cookies.db").c_str(),
            WEBKIT_COOKIE_PERSISTENT_STORAGE_SQLITE);
    } else {
        im.session = webkit_network_session_new_ephemeral();
    }
    webkit_network_session_set_tls_errors_policy(im.session, WEBKIT_TLS_ERRORS_POLICY_FAIL);
    g_signal_connect(im.session, "download-started",
                     G_CALLBACK(+[](WebKitNetworkSession*, WebKitDownload* download, gpointer) {
                         webkit_download_cancel(download);
                     }),
                     nullptr);

    im.view =
        WEBKIT_WEB_VIEW(g_object_new(WEBKIT_TYPE_WEB_VIEW, "network-session", im.session, nullptr));
    g_object_ref_sink(im.view);
    gtk_widget_set_vexpand(GTK_WIDGET(im.view), TRUE);
    gtk_widget_set_hexpand(GTK_WIDGET(im.view), TRUE);
    g_signal_connect(im.view, "load-changed", G_CALLBACK(Impl::on_load_changed), &im);
    g_signal_connect(im.view, "decide-policy", G_CALLBACK(Impl::on_decide_policy), &im);
    g_signal_connect(im.view, "load-failed", G_CALLBACK(Impl::on_load_failed), &im);
    g_signal_connect(im.view, "load-failed-with-tls-errors", G_CALLBACK(Impl::on_tls_errors), &im);
    g_signal_connect(im.view, "notify::uri", G_CALLBACK(Impl::on_uri), &im);
    g_signal_connect(
        im.view, "permission-request",
        G_CALLBACK(+[](WebKitWebView*, WebKitPermissionRequest* permission, gpointer) -> gboolean {
            webkit_permission_request_deny(permission);
            return TRUE;
        }),
        nullptr);
}

LoginView::~LoginView() {
    Impl& im = *impl_;
    im.finished = true;
    g_cancellable_cancel(im.cancellable);
    g_signal_handlers_disconnect_by_data(im.view, &im);
    webkit_web_view_stop_loading(im.view);
    g_object_unref(im.view);
    g_object_unref(im.session);
    g_object_unref(im.cancellable);
}

GtkWidget* LoginView::widget() const {
    return GTK_WIDGET(impl_->view);
}

void LoginView::start() {
    const auto& security = impl_->request.security;
    if (security.ca_bundle_path || security.allow_insecure_tls)
        impl_->allow_server_certificate();
    else
        impl_->load();
}

}  // namespace gp::desktop
