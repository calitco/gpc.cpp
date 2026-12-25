// gpc-login — shows a GlobalProtect SAML sign-in in a window of its own, for
// gpclient (--embedded-login) and other front ends.
//
// usage: gpc-login --server https://vpn.example.com [TLS switches] [--remember]
//
// The sign-in page's URL is read from stdin (never argv: it holds a one-time
// token). The resulting "globalprotectcallback:" link is printed on stdout.
// Exit status: 0 signed in, 2 closed by the user, 1 failed.
#include <adwaita.h>
#include <unistd.h>

#include <cstdio>
#include <iostream>
#include <memory>
#include <string>

#include "desktop/login_view.h"
#include "gp/security_options.h"

namespace {

struct Window {
    gp::desktop::SignInRequest request;
    std::unique_ptr<gp::desktop::LoginView> view;
    AdwApplication* app = nullptr;
    int status = 2;  // closed

    void finish(int code) {
        status = code;
        g_application_quit(G_APPLICATION(app));
    }

    static void on_activate(GApplication* app, gpointer data) {
        auto* self = static_cast<Window*>(data);
        GtkWidget* window = adw_application_window_new(GTK_APPLICATION(app));
        gtk_window_set_title(GTK_WINDOW(window), "Sign in");
        gtk_window_set_default_size(GTK_WINDOW(window), 900, 720);

        // The host of the page is always visible, so that it can be checked
        // before a password is typed into it.
        GtkWidget* title = adw_window_title_new("Sign in", "");
        GtkWidget* header = adw_header_bar_new();
        adw_header_bar_set_title_widget(ADW_HEADER_BAR(header), title);
        GtkWidget* toolbar = adw_toolbar_view_new();
        adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(toolbar), header);

        self->view = std::make_unique<gp::desktop::LoginView>(
            self->request, [self](std::optional<std::string> link, const std::string& error) {
                if (link) {
                    std::cout << *link << std::endl;
                    self->finish(0);
                } else {
                    std::cerr << "gpc-login: " << error << "\n";
                    self->finish(1);
                }
            });
        self->view->on_host = [title](const std::string& host) {
            adw_window_title_set_subtitle(ADW_WINDOW_TITLE(title), host.c_str());
        };
        adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(toolbar), self->view->widget());
        adw_application_window_set_content(ADW_APPLICATION_WINDOW(window), toolbar);

        auto* close = g_simple_action_new("close", nullptr);
        g_signal_connect_swapped(close, "activate", G_CALLBACK(gtk_window_close), window);
        g_action_map_add_action(G_ACTION_MAP(window), G_ACTION(close));
        g_object_unref(close);
        const char* keys[] = {"<Control>w", "<Control>q", nullptr};
        gtk_application_set_accels_for_action(GTK_APPLICATION(app), "win.close", keys);

        gtk_window_present(GTK_WINDOW(window));
        gtk_widget_grab_focus(self->view->widget());  // so that typing works at once
        self->view->start();
    }
};

}  // namespace

int main(int argc, char** argv) {
    // A browser engine must not run as root.
    if (geteuid() == 0) {
        std::cerr << "gpc-login: will not run as root; start the client as your user\n";
        return 1;
    }
    Window window;
    std::string err;
    if (!gp::SecurityOptions::from_args(argc, argv, window.request.security, &err)) {
        std::cerr << "gpc-login: " << err << "\n";
        return 1;
    }
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--server" && i + 1 < argc) {
            window.request.server_url = argv[++i];
        } else if (a == "--remember") {
            window.request.remember = true;
        } else if (const int arity = gp::SecurityOptions::switch_arity(a); arity >= 0) {
            i += arity;
        } else {
            std::cerr << "gpc-login: unknown argument\n";
            return 1;
        }
    }
    if (window.request.server_url.empty()) {
        std::cerr << "gpc-login: --server <url> is required\n";
        return 1;
    }
    if (!std::getline(std::cin, window.request.page_url) || window.request.page_url.empty()) {
        std::cerr << "gpc-login: no sign-in page on stdin\n";
        return 1;
    }

    window.app = adw_application_new("io.github.calitco.gpc.Login", G_APPLICATION_NON_UNIQUE);
    g_signal_connect(window.app, "activate", G_CALLBACK(Window::on_activate), &window);
    char* no_args[] = {argv[0], nullptr};
    g_application_run(G_APPLICATION(window.app), 1, no_args);
    window.view.reset();
    g_object_unref(window.app);
    return window.status;
}
