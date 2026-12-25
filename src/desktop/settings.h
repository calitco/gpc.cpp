// What the desktop app remembers between runs, in ~/.config/gpc/settings.ini.
// Never a password or a cookie.
#pragma once

#include <string>

namespace gp::desktop {

struct Settings {
    std::string server;    // last portal or gateway connected to
    bool portal = true;    // it is a portal
    std::string username;  // to prefill the password dialog
    bool use_browser = false;
    bool remember_sign_in = false;
};

std::string settings_path();
Settings load_settings(const std::string& path);
bool save_settings(const std::string& path, const Settings& settings);

}  // namespace gp::desktop
