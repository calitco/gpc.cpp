// The GNOME app — see app.h. Everything here runs on the GTK thread except the
// session hooks (ask_*, take_link and the sign-in hook), which run on the
// session thread and hand over with on_main().
#include "app.h"

#include <adwaita.h>
#include <glib-unix.h>
#include <unistd.h>

#include <atomic>
#include <csignal>
#include <cstdio>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "gp/client_flow.h"
#include "gp/gp_protocol.h"
#include "gp/session_controller.h"
#include "gp/trace.h"
#include "gp/tunnel_backends.h"
#include "login_view.h"
#include "settings.h"

namespace gp::desktop {

namespace {

using client::ClientConfig;
using client::ClientFlow;
using client::Credentials;
using client::SessionController;
using client::SessionState;
using client::SessionStatus;

constexpr const char* kAppId = "io.github.calitco.gpc";
constexpr const char* kCallbackScheme = "globalprotectcallback:";

// Run `fn` on the GTK thread.
void on_main(std::function<void()> fn) {
    g_idle_add_full(
        G_PRIORITY_DEFAULT,
        [](gpointer data) -> gboolean {
            (*static_cast<std::function<void()>*>(data))();
            return G_SOURCE_REMOVE;
        },
        new std::function<void()>(std::move(fn)),
        [](gpointer data) { delete static_cast<std::function<void()>*>(data); });
}

// The answer to a question asked from the session thread.
template <typename T>
struct Answer {
    std::promise<std::optional<T>> promise;
    bool given = false;  // GTK thread only
    void give(std::optional<T> value) {
        if (!given) {
            given = true;
            promise.set_value(std::move(value));
        }
    }
};

std::string escape(const std::string& text) {
    char* escaped = g_markup_escape_text(text.c_str(), -1);
    std::string out = escaped;
    g_free(escaped);
    return out;
}

std::string sentence(std::string text) {
    if (!text.empty())
        text[0] = static_cast<char>(g_ascii_toupper(text[0]));
    return text;
}

std::string entry_text(GtkWidget* row) {
    return gtk_editable_get_text(GTK_EDITABLE(row));
}

std::string local_time(std::chrono::system_clock::time_point when) {
    GDateTime* time = g_date_time_new_from_unix_local(std::chrono::system_clock::to_time_t(when));
    char* text = time ? g_date_time_format(time, "%a %e %b, %H:%M") : nullptr;
    std::string out = text ? text : "";
    g_free(text);
    if (time)
        g_date_time_unref(time);
    return out;
}

// A row showing a value from the session: plain text, never markup.
GtkWidget* value_row(GtkWidget* group, const char* title) {
    GtkWidget* row = adw_action_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    gtk_widget_add_css_class(row, "property");
    adw_action_row_set_subtitle_selectable(ADW_ACTION_ROW(row), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), row);
    return row;
}

GtkWidget* pill_button(const char* label, const char* style) {
    GtkWidget* button = gtk_button_new_with_label(label);
    gtk_widget_add_css_class(button, "pill");
    if (style)
        gtk_widget_add_css_class(button, style);
    gtk_widget_set_halign(button, GTK_ALIGN_CENTER);
    return button;
}

class App {
   public:
    int run(int argc, char** argv);

   private:
    // ---- window ----------------------------------------------------------
    void ensure_window();
    GtkWidget* form_page();
    GtkWidget* busy_page();
    GtkWidget* connected_page();
    void show(const SessionStatus& status);
    void show_problem(const std::string& text);
    void notify(const char* id, const char* title, const std::string& body, bool disconnect);
    gboolean close_requested();

    // ---- actions ---------------------------------------------------------
    void connect();
    void cancel();
    void quit();
    void about();

    // ---- questions (session thread) ----------------------------------------
    template <typename T>
    std::optional<T> ask(std::function<void(std::shared_ptr<Answer<T>>)> open);
    std::optional<Credentials> ask_password(const std::string& server);
    std::optional<std::string> ask_code(const std::string& prompt);
    std::optional<size_t> ask_gateway(std::vector<protocol::GatewayEntry> gateways,
                                      size_t suggested);
    std::optional<std::string> take_link();

    // ---- sign-in ---------------------------------------------------------
    void show_sign_in(const ClientFlow::SignInPage& page);
    void show_link_dialog();
    void give_link(const std::string& link);
    void close_questions();  // dialogs and the sign-in window

    AdwApplication* app_ = nullptr;
    GtkWindow* window_ = nullptr;
    GtkStack* stack_ = nullptr;
    AdwBanner* banner_ = nullptr;
    GtkWidget* server_ = nullptr;
    GtkWidget* type_ = nullptr;
    GtkWidget* use_browser_ = nullptr;
    GtkWidget* remember_ = nullptr;
    GtkWidget* busy_ = nullptr;
    GtkWidget* cancel_button_ = nullptr;
    GtkWidget* hip_note_ = nullptr;
    GtkWidget* gateway_row_ = nullptr;
    GtkWidget* user_row_ = nullptr;
    GtkWidget* address_row_ = nullptr;
    GtkWidget* expires_row_ = nullptr;

    Settings settings_;
    std::unique_ptr<SessionController> controller_;
    std::atomic<bool> cancelled_{false};
    bool quitting_ = false;

    std::function<void()> dismiss_;  // closes the open dialog, unanswered
    GtkWidget* sign_in_window_ = nullptr;
    std::unique_ptr<LoginView> view_;
    bool browser_sign_in_ = false;
    std::string sign_in_problem_;
    std::mutex link_mu_;
    std::optional<std::string> link_;
};

// ---- window ------------------------------------------------------------------

void App::ensure_window() {
    if (window_)
        return;
    window_ = GTK_WINDOW(adw_application_window_new(GTK_APPLICATION(app_)));
    gtk_window_set_title(window_, "GPC");
    gtk_window_set_default_size(window_, 520, 640);
    g_signal_connect(window_, "close-request",
                     G_CALLBACK(+[](GtkWindow*, gpointer self) -> gboolean {
                         return static_cast<App*>(self)->close_requested();
                     }),
                     this);

    GtkWidget* header = adw_header_bar_new();
    GMenu* menu = g_menu_new();
    g_menu_append(menu, "About GPC", "app.about");
    g_menu_append(menu, "Quit", "app.quit");
    GtkWidget* menu_button = gtk_menu_button_new();
    gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(menu_button), "open-menu-symbolic");
    gtk_menu_button_set_menu_model(GTK_MENU_BUTTON(menu_button), G_MENU_MODEL(menu));
    gtk_menu_button_set_primary(GTK_MENU_BUTTON(menu_button), TRUE);
    gtk_widget_set_tooltip_text(menu_button, "Main Menu");
    adw_header_bar_pack_end(ADW_HEADER_BAR(header), menu_button);
    g_object_unref(menu);

    banner_ = ADW_BANNER(adw_banner_new(""));
    adw_banner_set_use_markup(banner_, FALSE);
    adw_banner_set_button_label(banner_, "Dismiss");
    g_signal_connect(banner_, "button-clicked", G_CALLBACK(+[](AdwBanner* banner, gpointer) {
                         adw_banner_set_revealed(banner, FALSE);
                     }),
                     nullptr);

    stack_ = GTK_STACK(gtk_stack_new());
    gtk_stack_set_transition_type(stack_, GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_add_named(stack_, form_page(), "form");
    gtk_stack_add_named(stack_, busy_page(), "busy");
    gtk_stack_add_named(stack_, connected_page(), "connected");

    GtkWidget* toolbar = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(toolbar), header);
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(toolbar), GTK_WIDGET(banner_));
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(toolbar), GTK_WIDGET(stack_));
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(window_), toolbar);
    gtk_widget_grab_focus(server_);
}

GtkWidget* App::form_page() {
    GtkWidget* page = adw_preferences_page_new();

    GtkWidget* group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(group), "Connect to a VPN");
    server_ = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(server_), "Portal or gateway address");
    gtk_editable_set_text(GTK_EDITABLE(server_), settings_.server.c_str());
    g_signal_connect_swapped(server_, "entry-activated",
                             G_CALLBACK(+[](App* self) { self->connect(); }), this);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), server_);

    type_ = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(type_), "The address is a");
    const char* kinds[] = {"Portal", "Gateway", nullptr};
    adw_combo_row_set_model(ADW_COMBO_ROW(type_), G_LIST_MODEL(gtk_string_list_new(kinds)));
    adw_combo_row_set_selected(ADW_COMBO_ROW(type_), settings_.portal ? 0 : 1);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), type_);

    use_browser_ = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(use_browser_),
                                  "Single sign-on in the web browser");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(use_browser_),
                                "For security keys, if the server allows it");
    adw_switch_row_set_active(ADW_SWITCH_ROW(use_browser_), settings_.use_browser);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), use_browser_);

    remember_ = adw_switch_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(remember_), "Remember single sign-on");
    adw_action_row_set_subtitle(ADW_ACTION_ROW(remember_), "Keep the sign-in window's cookies");
    adw_switch_row_set_active(ADW_SWITCH_ROW(remember_), settings_.remember_sign_in);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), remember_);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(group));

    GtkWidget* actions = adw_preferences_group_new();
    GtkWidget* button = pill_button("Connect", "suggested-action");
    g_signal_connect_swapped(button, "clicked", G_CALLBACK(+[](App* self) { self->connect(); }),
                             this);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(actions), button);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(actions));
    return page;
}

GtkWidget* App::busy_page() {
    busy_ = adw_status_page_new();
    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 24);
    GtkWidget* spinner = adw_spinner_new();
    gtk_widget_set_size_request(spinner, 48, 48);
    gtk_widget_set_halign(spinner, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(box), spinner);
    cancel_button_ = pill_button("Cancel", nullptr);
    g_signal_connect_swapped(cancel_button_, "clicked",
                             G_CALLBACK(+[](App* self) { self->cancel(); }), this);
    gtk_box_append(GTK_BOX(box), cancel_button_);
    adw_status_page_set_child(ADW_STATUS_PAGE(busy_), box);
    return busy_;
}

GtkWidget* App::connected_page() {
    GtkWidget* page = adw_preferences_page_new();

    GtkWidget* heading = adw_preferences_group_new();
    GtkWidget* title = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    GtkWidget* icon = gtk_image_new_from_icon_name("network-vpn-symbolic");
    gtk_image_set_pixel_size(GTK_IMAGE(icon), 64);
    gtk_widget_add_css_class(icon, "success");
    gtk_box_append(GTK_BOX(title), icon);
    GtkWidget* label = gtk_label_new("Connected");
    gtk_widget_add_css_class(label, "title-1");
    gtk_box_append(GTK_BOX(title), label);
    hip_note_ = gtk_label_new(
        "The gateway asks for a HIP report, which GPC does not send; access may be limited.");
    gtk_label_set_wrap(GTK_LABEL(hip_note_), TRUE);
    gtk_label_set_justify(GTK_LABEL(hip_note_), GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(hip_note_, "warning");
    gtk_widget_set_visible(hip_note_, FALSE);
    gtk_box_append(GTK_BOX(title), hip_note_);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(heading), title);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(heading));

    GtkWidget* details = adw_preferences_group_new();
    gateway_row_ = value_row(details, "Gateway");
    user_row_ = value_row(details, "User");
    address_row_ = value_row(details, "VPN address");
    expires_row_ = value_row(details, "Session expires");
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(details));

    GtkWidget* actions = adw_preferences_group_new();
    GtkWidget* button = pill_button("Disconnect", "destructive-action");
    g_signal_connect_swapped(button, "clicked", G_CALLBACK(+[](App* self) { self->cancel(); }),
                             this);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(actions), button);
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(actions));
    return page;
}

void App::show(const SessionStatus& s) {
    ensure_window();
    auto subtitle = [](GtkWidget* row, const std::string& value) {
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row), value.c_str());
        gtk_widget_set_visible(row, !value.empty());
    };
    switch (s.state) {
        case SessionState::Connecting:
            adw_banner_set_revealed(banner_, FALSE);
            adw_status_page_set_title(ADW_STATUS_PAGE(busy_), "Connecting");
            adw_status_page_set_description(ADW_STATUS_PAGE(busy_), escape(s.server).c_str());
            gtk_widget_set_visible(cancel_button_, TRUE);
            gtk_stack_set_visible_child_name(stack_, "busy");
            break;
        case SessionState::Connected:
            close_questions();
            subtitle(gateway_row_, s.gateway);
            subtitle(user_row_, s.user);
            subtitle(address_row_, s.address);
            subtitle(expires_row_, s.expires ? local_time(*s.expires) : "");
            gtk_widget_set_visible(hip_note_, s.hip_report_needed);
            gtk_stack_set_visible_child_name(stack_, "connected");
            break;
        case SessionState::Disconnecting:
            adw_status_page_set_title(ADW_STATUS_PAGE(busy_), "Disconnecting");
            gtk_widget_set_visible(cancel_button_, FALSE);
            gtk_stack_set_visible_child_name(stack_, "busy");
            break;
        case SessionState::Idle: {
            close_questions();
            gtk_stack_set_visible_child_name(stack_, "form");
            g_application_withdraw_notification(G_APPLICATION(app_), "background");
            const std::string problem = sign_in_problem_.empty() ? s.problem : sign_in_problem_;
            if (!problem.empty())
                show_problem(sentence(problem));
            if (s.dropped)
                notify("dropped", "VPN disconnected", sentence(s.problem), false);
            const bool hidden = !gtk_widget_get_visible(GTK_WIDGET(window_));
            // Disconnected from the notification while in the background.
            if (quitting_ || (hidden && !s.dropped))
                g_application_quit(G_APPLICATION(app_));
            break;
        }
    }
}

void App::show_problem(const std::string& text) {
    adw_banner_set_title(banner_, text.c_str());
    adw_banner_set_revealed(banner_, TRUE);
}

void App::notify(const char* id, const char* title, const std::string& body, bool disconnect) {
    GNotification* n = g_notification_new(title);
    g_notification_set_body(n, body.c_str());
    GIcon* icon = g_themed_icon_new("network-vpn-symbolic");
    g_notification_set_icon(n, icon);
    g_object_unref(icon);
    g_notification_set_default_action(n, "app.show");
    if (disconnect)
        g_notification_add_button(n, "Disconnect", "app.disconnect");
    g_application_send_notification(G_APPLICATION(app_), id, n);
    g_object_unref(n);
}

gboolean App::close_requested() {
    if (!controller_->busy())
        return FALSE;  // close, and so quit
    if (controller_->status().state == SessionState::Connected) {
        gtk_widget_set_visible(GTK_WIDGET(window_), FALSE);
        notify("background", "VPN stays connected", "Open GPC to disconnect.", true);
    } else {
        quit();  // still connecting: cancel, then close
    }
    return TRUE;
}

// ---- actions -----------------------------------------------------------------

void App::connect() {
    if (controller_->busy())
        return;
    std::string server = entry_text(server_);
    while (!server.empty() && g_ascii_isspace(server.back()))
        server.pop_back();
    while (!server.empty() && g_ascii_isspace(server.front()))
        server.erase(0, 1);
    if (server.rfind("https://", 0) == 0)
        server.erase(0, 8);
    while (!server.empty() && server.back() == '/')
        server.pop_back();
    if (server.empty() || server.find_first_of("/ @?#\\") != std::string::npos) {
        show_problem("Enter the address of a portal or gateway, such as vpn.example.com");
        return;
    }
    settings_.server = server;
    settings_.portal = adw_combo_row_get_selected(ADW_COMBO_ROW(type_)) == 0;
    settings_.use_browser = adw_switch_row_get_active(ADW_SWITCH_ROW(use_browser_));
    settings_.remember_sign_in = adw_switch_row_get_active(ADW_SWITCH_ROW(remember_));
    save_settings(settings_path(), settings_);

    // Before asking for anything: can a VPN be set up at all?
    std::string why;
    if (tunnel::select_backend(tunnel::Backend::Automatic, &why) == tunnel::Backend::Automatic) {
        show_problem("No way to set up a VPN: " + why);
        return;
    }

    cancelled_ = false;
    sign_in_problem_.clear();
    browser_sign_in_ = settings_.use_browser;
    take_link();  // forget a stale one

    SessionController::Setup setup;
    ClientConfig& cfg = setup.config;
    cfg.gateway.gateway_host = server;
    cfg.gateway.base_url = "https://" + server;
    cfg.use_portal = settings_.portal;
    cfg.embedded_view = !settings_.use_browser;
    cfg.ask_password = [this](const std::string& s) { return ask_password(s); };
    cfg.ask = [this](const std::string& prompt) { return ask_code(prompt); };
    cfg.choose_gateway = [this](const std::vector<protocol::GatewayEntry>& gateways,
                                size_t suggested) { return ask_gateway(gateways, suggested); };
    cfg.poll_sign_in_link = [this] { return take_link(); };
    setup.transport = [this] {
        tunnel::BackendOptions options;
        options.cancelled = [this] { return cancelled_.load(); };
        return tunnel::make_transport(tunnel::Backend::Automatic, options);
    };
    setup.on_sign_in = [this](const ClientFlow::SignInPage& page) {
        on_main([this, page] { show_sign_in(page); });
    };
    controller_->connect(std::move(setup));
}

void App::cancel() {
    cancelled_ = true;
    controller_->disconnect();
    close_questions();  // lets a waiting question return
}

void App::quit() {
    quitting_ = true;
    if (controller_->busy())
        cancel();  // quits once the session has ended
    else
        g_application_quit(G_APPLICATION(app_));
}

void App::about() {
    AdwDialog* dialog = adw_about_dialog_new();
    AdwAboutDialog* about = ADW_ABOUT_DIALOG(dialog);
    adw_about_dialog_set_application_name(about, "GPC");
    adw_about_dialog_set_application_icon(about, kAppId);
    adw_about_dialog_set_version(about, "0.1.0");
    adw_about_dialog_set_comments(about, "Connect to GlobalProtect VPNs");
    adw_about_dialog_set_developer_name(about, "GPC contributors");
    adw_about_dialog_set_license_type(about, GTK_LICENSE_APACHE_2_0);
    adw_about_dialog_set_website(about, "https://github.com/calitco/gpc.cpp");
    adw_about_dialog_set_issue_url(about, "https://github.com/calitco/gpc.cpp/issues");
    adw_dialog_present(dialog, GTK_WIDGET(window_));
}

// ---- questions ---------------------------------------------------------------

template <typename T>
std::optional<T> App::ask(std::function<void(std::shared_ptr<Answer<T>>)> open) {
    auto answer = std::make_shared<Answer<T>>();
    auto future = answer->promise.get_future();
    on_main([this, answer, open = std::move(open)] {
        if (cancelled_)
            answer->give(std::nullopt);
        else
            open(answer);
    });
    return future.get();
}

// A dialog with entry rows, answering through `value` when confirmed.
template <typename T>
struct Question {
    std::shared_ptr<Answer<T>> answer;
    std::function<T()> value;
    std::function<void()> dismissed;  // the user gave up
};

template <typename T>
void ask_dialog(GtkWidget* parent, AdwDialog* dialog, const char* confirm, Question<T>* question) {
    AdwAlertDialog* alert = ADW_ALERT_DIALOG(dialog);
    adw_alert_dialog_add_response(alert, "cancel", "Cancel");
    adw_alert_dialog_add_response(alert, "ok", confirm);
    adw_alert_dialog_set_response_appearance(alert, "ok", ADW_RESPONSE_SUGGESTED);
    adw_alert_dialog_set_default_response(alert, "ok");
    adw_alert_dialog_set_close_response(alert, "cancel");
    g_object_set_data_full(G_OBJECT(dialog), "question", question,
                           [](gpointer data) { delete static_cast<Question<T>*>(data); });
    g_signal_connect(
        dialog, "response", G_CALLBACK(+[](AdwAlertDialog* alert, const char* response, gpointer) {
            auto* q = static_cast<Question<T>*>(g_object_get_data(G_OBJECT(alert), "question"));
            if (q->answer->given)
                return;
            if (g_str_equal(response, "ok")) {
                q->answer->give(q->value());
            } else {
                q->dismissed();  // cancels the connection first
                q->answer->give(std::nullopt);
            }
        }),
        nullptr);
    adw_dialog_present(dialog, parent);
}

std::optional<Credentials> App::ask_password(const std::string& server) {
    return ask<Credentials>([this, server](std::shared_ptr<Answer<Credentials>> answer) {
        AdwDialog* dialog = adw_alert_dialog_new("Sign In", nullptr);
        adw_alert_dialog_set_body(ADW_ALERT_DIALOG(dialog), server.c_str());
        GtkWidget* group = adw_preferences_group_new();
        GtkWidget* user = adw_entry_row_new();
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(user), "User name");
        gtk_editable_set_text(GTK_EDITABLE(user), settings_.username.c_str());
        GtkWidget* password = adw_password_entry_row_new();
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(password), "Password");
        for (GtkWidget* row : {user, password}) {
            adw_entry_row_set_activates_default(ADW_ENTRY_ROW(row), TRUE);
            adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), row);
        }
        adw_alert_dialog_set_extra_child(ADW_ALERT_DIALOG(dialog), group);

        auto* question =
            new Question<Credentials>{answer,
                                      [this, user, password] {
                                          Credentials c{entry_text(user), entry_text(password)};
                                          settings_.username = c.username;
                                          save_settings(settings_path(), settings_);
                                          return c;
                                      },
                                      [this] {
                                          cancelled_ = true;
                                          controller_->disconnect();
                                      }};
        dismiss_ = [dialog, answer] {
            answer->give(std::nullopt);
            adw_dialog_force_close(dialog);
        };
        ask_dialog<Credentials>(GTK_WIDGET(window_), dialog, "Sign In", question);
        gtk_widget_grab_focus(settings_.username.empty() ? user : password);
    });
}

std::optional<std::string> App::ask_code(const std::string& prompt) {
    return ask<std::string>([this, prompt](std::shared_ptr<Answer<std::string>> answer) {
        AdwDialog* dialog = adw_alert_dialog_new("Verification", nullptr);
        adw_alert_dialog_set_body(ADW_ALERT_DIALOG(dialog), prompt.c_str());  // plain text
        GtkWidget* group = adw_preferences_group_new();
        GtkWidget* code = adw_password_entry_row_new();
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(code), "Code");
        adw_entry_row_set_activates_default(ADW_ENTRY_ROW(code), TRUE);
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), code);
        adw_alert_dialog_set_extra_child(ADW_ALERT_DIALOG(dialog), group);
        auto* question = new Question<std::string>{answer, [code] { return entry_text(code); },
                                                   [this] {
                                                       cancelled_ = true;
                                                       controller_->disconnect();
                                                   }};
        dismiss_ = [dialog, answer] {
            answer->give(std::nullopt);
            adw_dialog_force_close(dialog);
        };
        ask_dialog<std::string>(GTK_WIDGET(window_), dialog, "Verify", question);
        gtk_widget_grab_focus(code);
    });
}

std::optional<size_t> App::ask_gateway(std::vector<protocol::GatewayEntry> gateways,
                                       size_t suggested) {
    return ask<size_t>(
        [this, gateways = std::move(gateways), suggested](std::shared_ptr<Answer<size_t>> answer) {
            AdwDialog* dialog = adw_alert_dialog_new("Choose a Gateway", nullptr);
            GtkWidget* group = adw_preferences_group_new();
            std::vector<GtkWidget*> checks;
            for (size_t i = 0; i < gateways.size(); ++i) {
                const auto& g = gateways[i];
                GtkWidget* row = adw_action_row_new();
                adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
                const std::string name = protocol::sanitize_message(g.name, {});
                adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row),
                                              name.empty() ? g.address.c_str() : name.c_str());
                adw_action_row_set_subtitle(ADW_ACTION_ROW(row), g.address.c_str());
                GtkWidget* check = gtk_check_button_new();
                if (!checks.empty())
                    gtk_check_button_set_group(GTK_CHECK_BUTTON(check),
                                               GTK_CHECK_BUTTON(checks.front()));
                gtk_check_button_set_active(GTK_CHECK_BUTTON(check), i == suggested);
                adw_action_row_add_prefix(ADW_ACTION_ROW(row), check);
                adw_action_row_set_activatable_widget(ADW_ACTION_ROW(row), check);
                adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), row);
                checks.push_back(check);
            }
            adw_alert_dialog_set_extra_child(ADW_ALERT_DIALOG(dialog), group);  // scrolls if long

            auto* question = new Question<size_t>{
                answer,
                [checks, suggested] {
                    for (size_t i = 0; i < checks.size(); ++i) {
                        if (gtk_check_button_get_active(GTK_CHECK_BUTTON(checks[i])))
                            return i;
                    }
                    return suggested;
                },
                [this] {
                    cancelled_ = true;
                    controller_->disconnect();
                }};
            dismiss_ = [dialog, answer] {
                answer->give(std::nullopt);
                adw_dialog_force_close(dialog);
            };
            ask_dialog<size_t>(GTK_WIDGET(window_), dialog, "Connect", question);
        });
}

std::optional<std::string> App::take_link() {
    std::lock_guard<std::mutex> lk(link_mu_);
    std::optional<std::string> out = std::move(link_);
    link_.reset();
    return out;
}

// ---- sign-in -----------------------------------------------------------------

void App::give_link(const std::string& link) {
    std::lock_guard<std::mutex> lk(link_mu_);
    link_ = link;
}

void App::show_sign_in(const ClientFlow::SignInPage& page) {
    if (cancelled_)
        return;
    close_questions();
    if (browser_sign_in_) {
        GtkUriLauncher* launcher = gtk_uri_launcher_new(page.auth_page_url.c_str());
        gtk_uri_launcher_launch(launcher, window_, nullptr, nullptr, nullptr);
        g_object_unref(launcher);
        show_link_dialog();
        return;
    }

    sign_in_window_ = adw_window_new();
    gtk_window_set_modal(GTK_WINDOW(sign_in_window_), TRUE);
    gtk_window_set_transient_for(GTK_WINDOW(sign_in_window_), window_);
    gtk_window_set_default_size(GTK_WINDOW(sign_in_window_), 900, 720);
    gtk_window_set_title(GTK_WINDOW(sign_in_window_), "Sign in");
    gtk_application_add_window(GTK_APPLICATION(app_), GTK_WINDOW(sign_in_window_));

    // The host of the page is always visible, to be checked before typing.
    GtkWidget* title = adw_window_title_new("Sign in", "");
    GtkWidget* header = adw_header_bar_new();
    adw_header_bar_set_title_widget(ADW_HEADER_BAR(header), title);
    GtkWidget* toolbar = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(toolbar), header);

    SignInRequest request{page.auth_page_url, page.server_url, SecurityOptions{},
                          settings_.remember_sign_in};
    view_ = std::make_unique<LoginView>(
        std::move(request), [this](std::optional<std::string> link, const std::string& error) {
            if (link) {
                give_link(*link);
            } else {
                sign_in_problem_ = "sign-in failed: " + error;
                cancelled_ = true;
                controller_->disconnect();
            }
            // Not from inside the view's own signal.
            on_main([this] { close_questions(); });
        });
    view_->on_host = [title](const std::string& host) {
        adw_window_title_set_subtitle(ADW_WINDOW_TITLE(title), host.c_str());
    };
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(toolbar), view_->widget());
    adw_window_set_content(ADW_WINDOW(sign_in_window_), toolbar);
    g_signal_connect(sign_in_window_, "close-request",
                     G_CALLBACK(+[](GtkWindow*, gpointer self) -> gboolean {
                         auto* app = static_cast<App*>(self);
                         app->sign_in_window_ = nullptr;  // destroyed after this
                         app->cancel();
                         return FALSE;
                     }),
                     this);
    gtk_window_present(GTK_WINDOW(sign_in_window_));
    gtk_widget_grab_focus(view_->widget());
    view_->start();
}

void App::show_link_dialog() {
    AdwDialog* dialog = adw_alert_dialog_new(
        "Sign In with Your Browser",
        "The browser ends with a link that GPC receives. If it does not arrive, copy the link "
        "(it starts with globalprotectcallback:) and paste it here.");
    GtkWidget* group = adw_preferences_group_new();
    GtkWidget* link = adw_password_entry_row_new();  // it holds a secret
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(link), "Link");
    adw_entry_row_set_activates_default(ADW_ENTRY_ROW(link), TRUE);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), link);
    adw_alert_dialog_set_extra_child(ADW_ALERT_DIALOG(dialog), group);

    auto answer = std::make_shared<Answer<std::string>>();
    auto* question = new Question<std::string>{answer,
                                               [this, link] {
                                                   give_link(entry_text(link));
                                                   return std::string();
                                               },
                                               [this] {
                                                   cancelled_ = true;
                                                   controller_->disconnect();
                                               }};
    dismiss_ = [dialog, answer] {
        answer->give(std::nullopt);
        adw_dialog_force_close(dialog);
    };
    ask_dialog<std::string>(GTK_WIDGET(window_), dialog, "Continue", question);
    adw_alert_dialog_set_response_enabled(ADW_ALERT_DIALOG(dialog), "ok", FALSE);
    g_signal_connect(link, "changed", G_CALLBACK(+[](GtkEditable* entry, gpointer alert) {
                         const char* text = gtk_editable_get_text(entry);
                         adw_alert_dialog_set_response_enabled(
                             ADW_ALERT_DIALOG(alert), "ok",
                             g_str_has_prefix(text, kCallbackScheme));
                     }),
                     dialog);
}

void App::close_questions() {
    if (dismiss_) {
        auto dismiss = std::move(dismiss_);
        dismiss_ = nullptr;
        dismiss();
    }
    view_.reset();
    if (sign_in_window_) {
        GtkWidget* window = sign_in_window_;
        sign_in_window_ = nullptr;
        gtk_window_destroy(GTK_WINDOW(window));
    }
}

// ---- application -------------------------------------------------------------

int App::run(int argc, char** argv) {
    if (geteuid() == 0) {
        std::fprintf(stderr, "gpc: the app does not run as root; start it as your user\n");
        return 1;
    }
    if (g_getenv("GPC_VERBOSE")) {
        static std::mutex trace_mu;
        trace::set_sink([](const std::string& line) {
            std::lock_guard<std::mutex> lk(trace_mu);
            std::fprintf(stderr, "[trace] %s\n", line.c_str());
        });
    }
    settings_ = load_settings(settings_path());
    controller_ = std::make_unique<SessionController>(
        [this](const SessionStatus& status) { on_main([this, status] { show(status); }); });

    app_ = adw_application_new(kAppId, G_APPLICATION_HANDLES_OPEN);
    g_signal_connect(
        app_, "startup", G_CALLBACK((+[](GApplication* app, gpointer self) {
            const GActionEntry actions[] = {
                {"show",
                 [](GSimpleAction*, GVariant*, gpointer self) {
                     auto* a = static_cast<App*>(self);
                     a->ensure_window();
                     gtk_window_present(a->window_);
                 },
                 nullptr,
                 nullptr,
                 nullptr,
                 {0}},
                {"disconnect",
                 [](GSimpleAction*, GVariant*, gpointer self) {
                     static_cast<App*>(self)->cancel();
                 },
                 nullptr,
                 nullptr,
                 nullptr,
                 {0}},
                {"quit",
                 [](GSimpleAction*, GVariant*, gpointer self) { static_cast<App*>(self)->quit(); },
                 nullptr,
                 nullptr,
                 nullptr,
                 {0}},
                {"about",
                 [](GSimpleAction*, GVariant*, gpointer self) { static_cast<App*>(self)->about(); },
                 nullptr,
                 nullptr,
                 nullptr,
                 {0}},
            };
            g_action_map_add_action_entries(G_ACTION_MAP(app), actions, G_N_ELEMENTS(actions),
                                            self);
            const char* quit_keys[] = {"<Control>q", nullptr};
            gtk_application_set_accels_for_action(GTK_APPLICATION(app), "app.quit", quit_keys);
            const char* close_keys[] = {"<Control>w", nullptr};
            gtk_application_set_accels_for_action(GTK_APPLICATION(app), "window.close", close_keys);
        })),
        this);
    g_signal_connect(app_, "activate", G_CALLBACK(+[](GApplication*, gpointer self) {
                         auto* a = static_cast<App*>(self);
                         a->ensure_window();
                         gtk_window_present(a->window_);
                     }),
                     this);
    g_signal_connect(
        app_, "open",
        G_CALLBACK(+[](GApplication*, GFile** files, int count, const char*, gpointer self) {
            auto* a = static_cast<App*>(self);
            a->ensure_window();
            gtk_window_present(a->window_);
            for (int i = 0; i < count; ++i) {
                char* uri = g_file_get_uri(files[i]);
                if (uri && g_str_has_prefix(uri, kCallbackScheme)) {
                    if (a->controller_->busy() && a->browser_sign_in_) {
                        a->give_link(uri);
                    } else {
                        a->show_problem("No sign-in is waiting for that link");
                    }
                }
                g_free(uri);
            }
        }),
        this);

    // Session logout and Ctrl-C disconnect before quitting.
    for (const int signal : {SIGINT, SIGTERM, SIGHUP}) {
        g_unix_signal_add(
            signal,
            [](gpointer self) -> gboolean {
                static_cast<App*>(self)->quit();
                return G_SOURCE_CONTINUE;
            },
            this);
    }

    const int status = g_application_run(G_APPLICATION(app_), argc, argv);
    close_questions();
    controller_.reset();  // Idle by now: quit waits for the session to end
    g_object_unref(app_);
    return status;
}

}  // namespace

int run_app(int argc, char** argv) {
    App app;
    return app.run(argc, argv);
}

}  // namespace gp::desktop
