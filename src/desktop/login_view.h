// A web view that carries out a SAML sign-in and returns its result, used by
// the gpc-login window and the desktop app.
//
// The result is taken only from the server being signed into (the same https
// host and port): from the response headers or tags on its pages, or from a
// "globalprotectcallback:" link the browser is sent to.
//
// TLS: the provider's pages are verified against the system trust store, with no
// way around a failure. The server's certificate is also held to the client's
// own policy (CA bundle, pin, CRLs), like the client's own requests.
//
// Nothing the pages store is kept, unless `remember` is set.
#pragma once

#include <webkit/webkit.h>

#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "gp/security_options.h"

namespace gp::desktop {

struct SignInRequest {
    std::string page_url;    // the client's one-shot page that leads to the provider
    std::string server_url;  // "https://host[:port]" being signed into
    SecurityOptions security;
    bool remember = false;  // keep the provider's cookies for next time
};

class LoginView {
   public:
    // Called once, with the sign-in link or the reason there is none. It may run
    // inside a signal of the view: destroy the view from an idle handler, not here.
    using Done = std::function<void(std::optional<std::string> link, const std::string& error)>;

    LoginView(SignInRequest request, Done done);
    ~LoginView();
    LoginView(const LoginView&) = delete;
    LoginView& operator=(const LoginView&) = delete;

    // The web view, to be put in a window.
    GtkWidget* widget() const;
    // Check the server's certificate if the policy asks for more than the
    // system does, then load the sign-in page.
    void start();

    // Called with the host of each page shown, for the window to display.
    std::function<void(const std::string& host)> on_host;

   private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace gp::desktop
