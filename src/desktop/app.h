// GPC, the GNOME app: connect to a GlobalProtect VPN without a terminal. The
// session logic is gp::client::SessionController; this is its GTK face.
//
// Questions from the session thread (password, second factor, gateway) become
// dialogs, and SAML sign-ins are shown in a LoginView window, or in the user's
// browser with the link handed back through the globalprotectcallback: handler.
//
// Closing the window while connected keeps the VPN up in the background (no
// system tray needed); opening the app again shows it. The app never runs as
// root: NetworkManager brings up the VPN.
#pragma once

namespace gp::desktop {

int run_app(int argc, char** argv);

}  // namespace gp::desktop
