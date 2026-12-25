// Wire formats of the GlobalProtect protocol: what a portal
// ("global-protect/*.esp") and a gateway ("ssl-vpn/*.esp") send and expect.
// Pure functions only; the HTTP exchanges are in gp::gateway.
//
// Palo Alto Networks does not publish the protocol. These formats follow what
// OpenConnect and GlobalProtect-openconnect send and accept.
#pragma once

#include <cstddef>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "gp/xml.h"

namespace gp::protocol {

using Fields = std::vector<std::pair<std::string, std::string>>;

enum class Interface { Portal, Gateway };
// The path prefix of the interface: "global-protect" or "ssl-vpn".
const char* interface_path(Interface i);
// "portal" or "gateway", for messages.
const char* interface_name(Interface i);

// application/x-www-form-urlencoded.
std::string form_encode(const std::string& s);
std::string form_encode(const Fields& fields);
// Decode %XX escapes; with `plus_is_space`, as in a form body.
std::string percent_decode(const std::string& s, bool plus_is_space);
// Standard or URL-safe alphabet, padding optional, whitespace ignored.
bool base64_decode(const std::string& in, std::string* out);

// ---- Replies ---------------------------------------------------------------

struct Reply {
    enum class Kind {
        Document,   // XML for the request's own parser
        Challenge,  // a second factor is wanted
        Error,      // the server reported a failure
        Malformed,  // none of the above
    };
    Kind kind = Kind::Malformed;
    xml::Element root;      // Document
    std::string message;    // Challenge prompt or error text, as the server sent it
    std::string input_str;  // Challenge: to be returned with the answer
};

// Classify a response body. Servers report challenges and errors as XML, as
// JavaScript, or as JavaScript inside HTML.
Reply parse_reply(const std::string& body, size_t max_bytes);

// Server text made safe to show: control characters replaced, length capped,
// and any of `secrets` that it repeats masked.
std::string sanitize_message(const std::string& text, const std::vector<std::string>& secrets);

// ---- prelogin.esp ----------------------------------------------------------

struct Prelogin {
    std::string region;
    std::string saml_method;   // "REDIRECT", "POST", or empty for a password login
    std::string saml_request;  // decoded: a URL (REDIRECT) or an HTML page (POST)
    // The server says its sign-in can finish in the default browser.
    bool saml_default_browser = false;
    bool saml() const { return !saml_method.empty(); }
};
bool parse_prelogin(const xml::Element& root, Prelogin* out, std::string* err);

// ---- ssl-vpn/login.esp -----------------------------------------------------

// The result of a gateway login: what later requests and the tunnel present.
struct AuthCookie {
    std::string authcookie;  // secret
    std::string portal;
    std::string user;
    std::string domain;
    std::string computer;
    std::string preferred_ip;
    std::string preferred_ipv6;
    // The values that are set, in OpenConnect's order.
    Fields fields() const;
    // "authcookie=...&portal=...&...", the form libopenconnect accepts.
    std::string to_string() const;
};
bool parse_login(const xml::Element& root, const std::string& computer, AuthCookie* out,
                 std::string* err);

// ---- global-protect/getconfig.esp ------------------------------------------

struct GatewayEntry {
    std::string address;  // host or host:port
    std::string name;     // the portal's description, untrusted text
    std::vector<std::pair<std::string, int>> priorities;  // region -> priority
};

struct PortalConfig {
    std::vector<GatewayEntry> gateways;
    std::string userauthcookie;           // secret; empty if none
    std::string prelogon_userauthcookie;  // secret; empty if none
    std::string app_version;              // to be echoed to the gateway
};
bool parse_portal_config(const xml::Element& root, PortalConfig* out, std::string* err);

// `wanted` names an entry by address or description. When empty, the entry
// with the best priority for `region` is chosen. nullptr if there is none.
const GatewayEntry* choose_gateway(const PortalConfig& cfg, const std::string& region,
                                   const std::string& wanted);

// "host" or "host:port" and nothing else (no scheme, path or user info).
bool valid_gateway_address(const std::string& s);

// ---- ssl-vpn/getconfig.esp -------------------------------------------------

// The part of the tunnel configuration this client uses. The IPsec keys in the
// document are not kept: nothing here consumes them.
struct TunnelSettings {
    std::string tunnel_path;  // e.g. "/ssl-tunnel-connect.sslvpn"
    std::string ip_address;
    std::string ip_address_v6;
    long lifetime_s = 0;  // 0 if not given
};
bool parse_tunnel_settings(const xml::Element& root, TunnelSettings* out, std::string* err);

// ---- ssl-vpn/hipreportcheck.esp --------------------------------------------

bool parse_hip_check(const xml::Element& root, bool* report_needed, std::string* err);
// Identifies this user and machine across logins.
std::string hip_check_md5(const AuthCookie& cookie);

// ---- SAML sign-in ----------------------------------------------------------

struct SamlResult {
    std::string username;
    std::string field;  // "prelogin-cookie", "portal-userauthcookie" or "token"
    std::string value;  // secret
};
// The "globalprotectcallback:..." link that a browser sign-in ends with. Errors
// never quote the link.
bool parse_saml_callback(const std::string& link, SamlResult* out, std::string* err);

// A sign-in window sees the result on the server's response to the identity
// provider instead: in headers (names lowercased), or in tags in the page.
bool saml_result_from_headers(const std::map<std::string, std::string>& headers, SamlResult* out,
                              std::string* err);
bool saml_result_from_page(const std::string& page, SamlResult* out, std::string* err);
// The result as a sign-in link, the form the client accepts.
std::string saml_callback_link(const SamlResult& result);
// True if `url` is an https URL on the same host and port as `server_url`.
bool same_server(const std::string& url, const std::string& server_url);

}  // namespace gp::protocol
