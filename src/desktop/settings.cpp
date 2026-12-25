// Desktop app settings — see settings.h.
#include "settings.h"

#include <glib.h>

namespace gp::desktop {

namespace {

constexpr const char* kGroup = "connection";

std::string get_string(GKeyFile* file, const char* key) {
    char* value = g_key_file_get_string(file, kGroup, key, nullptr);
    std::string out = value ? value : "";
    g_free(value);
    return out;
}

bool get_bool(GKeyFile* file, const char* key, bool fallback) {
    GError* error = nullptr;
    const gboolean value = g_key_file_get_boolean(file, kGroup, key, &error);
    if (error) {
        g_error_free(error);
        return fallback;
    }
    return value;
}

}  // namespace

std::string settings_path() {
    return std::string(g_get_user_config_dir()) + "/gpc/settings.ini";
}

Settings load_settings(const std::string& path) {
    Settings s;
    GKeyFile* file = g_key_file_new();
    if (g_key_file_load_from_file(file, path.c_str(), G_KEY_FILE_NONE, nullptr)) {
        s.server = get_string(file, "server");
        s.portal = get_bool(file, "portal", s.portal);
        s.username = get_string(file, "username");
        s.use_browser = get_bool(file, "use-browser", s.use_browser);
        s.remember_sign_in = get_bool(file, "remember-sign-in", s.remember_sign_in);
    }
    g_key_file_free(file);
    return s;
}

bool save_settings(const std::string& path, const Settings& s) {
    const std::string dir = path.substr(0, path.rfind('/'));
    if (g_mkdir_with_parents(dir.c_str(), 0700) != 0)
        return false;
    GKeyFile* file = g_key_file_new();
    g_key_file_set_string(file, kGroup, "server", s.server.c_str());
    g_key_file_set_boolean(file, kGroup, "portal", s.portal);
    g_key_file_set_string(file, kGroup, "username", s.username.c_str());
    g_key_file_set_boolean(file, kGroup, "use-browser", s.use_browser);
    g_key_file_set_boolean(file, kGroup, "remember-sign-in", s.remember_sign_in);
    gsize length = 0;
    char* data = g_key_file_to_data(file, &length, nullptr);
    const bool ok = g_file_set_contents_full(path.c_str(), data, static_cast<gssize>(length),
                                             G_FILE_SET_CONTENTS_CONSISTENT, 0600, nullptr);
    g_free(data);
    g_key_file_free(file);
    return ok;
}

}  // namespace gp::desktop
