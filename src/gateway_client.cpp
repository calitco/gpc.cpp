// GlobalProtect portal and gateway requests — see include/gp/gateway_client.h.
#include "gp/gateway_client.h"

#include <arpa/inet.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <utility>
#include <vector>

#include "gp/trace.h"

namespace gp::gateway {

namespace {

// What the official clients send; some servers refuse anything else.
constexpr const char* kUserAgent = "PAN GlobalProtect";
constexpr const char* kClientOs = "Linux";
constexpr const char* kOsVersion = "linux-64";
constexpr const char* kDefaultAppVersion = "6.3.0-33";
// Logging out happens while shutting down, so it does not wait long.
constexpr std::chrono::seconds kLogoutTimeout{10};

std::string to_lower(std::string s) {
    for (auto& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool has_control_chars(const std::string& s) {
    return std::any_of(s.begin(), s.end(), [](unsigned char c) { return c < 0x20 || c == 0x7f; });
}

// Last occurrence wins (duplicate headers are appended in order).
std::string header_lookup(const http::HttpResponse& res, const std::string& name) {
    std::string found;
    for (const auto& h : res.headers)
        if (h.first == name)
            found = h.second;
    return found;
}

// Root-relative path + query of an absolute URL ("/" when absent).
std::string url_path(const std::string& url) {
    auto scheme_end = url.find("://");
    size_t start = (scheme_end == std::string::npos) ? 0 : scheme_end + 3;
    auto slash = url.find('/', start);
    return (slash == std::string::npos) ? "/" : url.substr(slash);
}

// Path only, query stripped: what traces and error messages may show.
std::string trace_path(const std::string& url) {
    return trace::redact_url(url_path(url));
}

// Hostname (without port) of a base_url like "https://gw.example.com:8443".
std::string host_of(const std::string& base_url) {
    auto scheme_end = base_url.find("://");
    size_t start = (scheme_end == std::string::npos) ? 0 : scheme_end + 3;
    auto slash = base_url.find('/', start);
    std::string hostport = (slash == std::string::npos) ? base_url.substr(start)
                                                        : base_url.substr(start, slash - start);
    if (!hostport.empty() && hostport.front() == '[') {  // IPv6 literal
        const auto close = hostport.find(']');
        return (close == std::string::npos) ? hostport : hostport.substr(0, close + 1);
    }
    auto colon = hostport.rfind(':');
    return (colon == std::string::npos) ? hostport : hostport.substr(0, colon);
}

bool is_loopback_host(const std::string& host) {
    if (to_lower(host) == "localhost" || host == "[::1]")
        return true;
    in_addr a{};
    return inet_pton(AF_INET, host.c_str(), &a) == 1 && (ntohl(a.s_addr) >> 24) == 127;
}

std::string machine_name() {
    char name[256] = {};
    if (::gethostname(name, sizeof name - 1) != 0 || name[0] == '\0' || has_control_chars(name))
        return "localhost";
    return name;
}

bool fail(std::string* err, const std::string& msg) {
    if (err)
        *err = msg;
    return false;
}

// What the server said went wrong, fit to print.
std::string server_error(const std::string& message, const std::vector<std::string>& secrets) {
    const std::string text = protocol::sanitize_message(message, secrets);
    return text.empty() ? "the server reported an error" : text;
}

}  // namespace

GatewayClient::GatewayClient(SecurityOptions opts, GatewayConfig cfg, cookies::Store store)
    : opts_(std::move(opts)), cfg_(std::move(cfg)), http_(opts_), store_(std::move(store)) {}

std::unique_ptr<GatewayClient> GatewayClient::create(const SecurityOptions& opts,
                                                     const GatewayConfig& cfg,
                                                     const std::string& cookie_dir,
                                                     std::string* err) {
    auto refuse = [&](const std::string& msg) {
        fail(err, msg);
        return std::unique_ptr<GatewayClient>();
    };
    if (cfg.gateway_host.empty())
        return refuse("gateway_host is empty");
    const bool https = cfg.base_url.rfind("https://", 0) == 0;
    const bool plain_http = cfg.base_url.rfind("http://", 0) == 0;
    if (!https && !plain_http)
        return refuse("base_url must start with http:// or https://");
    if (cfg.base_url.back() == '/')
        return refuse("base_url must not have a trailing slash");
    if (host_of(cfg.base_url).empty())
        return refuse("base_url has no host");
    // Userinfo would make the host check below look at the wrong host.
    if (cfg.base_url.find('@') != std::string::npos)
        return refuse("base_url must not contain '@' (no embedded credentials)");
    if (plain_http && !is_loopback_host(host_of(cfg.base_url))) {
        return refuse(
            "base_url must use https: the password and session cookies would be sent in "
            "cleartext (http is allowed for loopback test servers only)");
    }

    std::string serr;
    cookies::Store store = cookies::Store::open(cookie_dir, &serr);
    if (!store.ok())
        return refuse("cookie store: " + serr);

    GatewayConfig config = cfg;
    if (config.computer.empty())
        config.computer = machine_name();
    return std::unique_ptr<GatewayClient>(
        new GatewayClient(opts, std::move(config), std::move(store)));
}

bool GatewayClient::resolve_location(const std::string& location, std::string* out,
                                     std::string* err) const {
    // Trim.
    const size_t b = location.find_first_not_of(" \t\r\n");
    if (b == std::string::npos)
        return fail(err, "empty Location header");
    const size_t e = location.find_last_not_of(" \t\r\n");
    const std::string loc = location.substr(b, e - b + 1);
    if (has_control_chars(loc))
        return fail(err, "Location contains control characters");

    if (loc.rfind("https://", 0) == 0 || loc.rfind("http://", 0) == 0) {
        // Absolute: must be exactly our origin (scheme + host[:port]).
        std::string origin = cfg_.base_url;
        auto slash = origin.find('/', origin.find("://") + 3);
        if (slash != std::string::npos)
            origin.resize(slash);
        std::string loc_origin = loc;
        auto lslash = loc.find('/', loc.find("://") + 3);
        if (lslash != std::string::npos)
            loc_origin.resize(lslash);
        if (to_lower(loc_origin) != to_lower(origin)) {
            return fail(err, "redirect to another origin (" + trace::redact_url(loc_origin) +
                                 ") refused; point the client at that server if it is right");
        }
        *out = loc;
        return true;
    }
    if (!loc.empty() && loc[0] == '/' && loc.rfind("//", 0) != 0) {
        *out = cfg_.base_url + loc;
        return true;
    }
    // Protocol-relative ("//host/...") and any scheme: refused.
    return fail(err, "Location is not root-relative or same-origin; refusing");
}

http::HttpResponse GatewayClient::post(http::HttpClient& http, const std::string& url,
                                       const protocol::Fields& fields) {
    http::RequestOptions ropts;
    ropts.follow_redirects = false;
    ropts.headers.emplace_back("User-Agent", kUserAgent);
    // Cookie values were control-character checked when parsed, so this cannot
    // inject headers.
    std::string jar;
    for (const auto& c : store_.for_request(
             host_of(cfg_.base_url), cfg_.base_url.rfind("https://", 0) == 0, url_path(url))) {
        jar += (jar.empty() ? "" : "; ") + c.name + "=" + c.value;
    }
    if (!jar.empty())
        ropts.headers.emplace_back("Cookie", jar);

    http::HttpResponse res =
        http.post(url, protocol::form_encode(fields), "application/x-www-form-urlencoded", ropts);
    if (res.ok) {
        GP_TRACE("http: POST ", trace_path(url), " (", fields.size(), " fields) -> HTTP ",
                 res.status_code, " (", res.body.size(), " bytes)");
    } else {
        GP_TRACE("http: POST ", trace_path(url), " failed: ", res.error);
    }
    for (const auto& sc : res.set_cookie_headers) {
        if (auto c = cookies::parse_set_cookie(sc, host_of(cfg_.base_url))) {
            store_.set(*c);  // malformed values are skipped, never fatal
            GP_TRACE("cookies: stored '", c->name, "'");  // name only, never the value
        }
    }
    return res;
}

bool GatewayClient::prelogin(protocol::Interface which, SignInStyle style, protocol::Prelogin* out,
                             std::string* err) {
    std::string url = cfg_.base_url + "/" + protocol::interface_path(which) +
                      "/prelogin.esp?tmp=tmp&clientVer=4100&clientos=" + kClientOs;
    protocol::Fields fields;
    if (style == SignInStyle::Browser) {
        // 4 is what the Linux client sends to sign in with the default browser.
        fields = {{"default-browser", "4"}, {"cas-support", "yes"}};
    } else if (style == SignInStyle::Window) {
        fields = {{"cas-support", "yes"}};
    }
    http::HttpResponse res;
    for (int hop = 0;; ++hop) {
        res = post(http_, url, fields);
        if (!res.ok)
            return fail(err, "POST " + trace_path(url) + ": " + res.error);
        if (res.status_code < 300 || res.status_code >= 400)
            break;
        if (hop >= cfg_.max_redirects)
            return fail(err, "too many redirects");
        if (!resolve_location(header_lookup(res, "location"), &url, err))
            return false;
    }
    const std::string not_one =
        std::string("not a GlobalProtect ") + protocol::interface_name(which);
    if (res.status_code == 404)
        return fail(err, not_one + " (HTTP 404)");
    if (res.status_code != 200)
        return fail(err, "HTTP " + std::to_string(res.status_code));

    const protocol::Reply reply = protocol::parse_reply(res.body, opts_.max_http_response_bytes);
    if (reply.kind == protocol::Reply::Kind::Error)
        return fail(err, server_error(reply.message, {}));
    if (reply.kind != protocol::Reply::Kind::Document)
        return fail(err, not_one + " (unexpected response)");
    std::string perr;
    if (!protocol::parse_prelogin(reply.root, out, &perr))
        return fail(err, perr);
    GP_TRACE("prelogin: ", protocol::interface_name(which), " asks for ",
             out->saml() ? "a SAML " + out->saml_method + " sign-in" : std::string("a password"));
    return true;
}

LoginStatus GatewayClient::sign_in(const char* what, const std::string& path,
                                   const Credential& cred, protocol::Reply* reply,
                                   Challenge* challenge, std::string* err) {
    auto status = [&](LoginStatus s, const std::string& msg) {
        fail(err, msg);
        return s;
    };
    protocol::Fields fields = {
        {"jnlpReady", "jnlpReady"},  {"ok", "Login"},
        {"direct", "yes"},           {"clientVer", "4100"},
        {"prot", "https:"},          {"internal", "no"},
        {"ipv6-support", "yes"},     {"clientos", kClientOs},
        {"os-version", kOsVersion},  {"server", host_of(cfg_.base_url)},
        {"computer", cfg_.computer},
    };
    auto add = [&fields](const std::string& name, const std::string& value) {
        if (!value.empty())
            fields.emplace_back(name, value);
    };
    if (cred.secret_field != "portal-userauthcookie")
        add("portal-userauthcookie", cred.portal_userauthcookie);
    add("portal-prelogonuserauthcookie", cred.portal_prelogonuserauthcookie);
    add("inputStr", cred.input_str);
    fields.emplace_back("user", cred.username);
    fields.emplace_back(cred.secret_field, cred.secret);
    if (cred.secret_field == "token")
        fields.emplace_back("passwd", "SAMLPASS");  // placeholder the Linux client sends

    const http::HttpResponse res = post(http_, cfg_.base_url + path, fields);
    const std::string prefix = std::string(what) + ": ";
    if (!res.ok)
        return status(LoginStatus::Failed, prefix + res.error);
    switch (res.status_code) {
        case 200:
            break;
        case 512:  // GlobalProtect's own status for a refused login
            return status(LoginStatus::Rejected, prefix + "invalid username or password");
        case 513:
            return status(LoginStatus::Failed,
                          prefix + "the server requires a client certificate (not supported)");
        case 401:
        case 403:
            return status(LoginStatus::Rejected,
                          prefix + "rejected (HTTP " + std::to_string(res.status_code) + ")");
        default:
            return status(LoginStatus::Failed, prefix + "HTTP " + std::to_string(res.status_code));
    }

    *reply = protocol::parse_reply(res.body, opts_.max_http_response_bytes);
    const std::vector<std::string> secrets = {
        cred.secret, cred.username, cred.portal_userauthcookie, cred.portal_prelogonuserauthcookie};
    switch (reply->kind) {
        case protocol::Reply::Kind::Document:
            return LoginStatus::Accepted;
        case protocol::Reply::Kind::Challenge:
            challenge->prompt = protocol::sanitize_message(reply->message, secrets);
            challenge->input_str = reply->input_str;
            GP_TRACE(what, ": the server asks for a second factor");
            return LoginStatus::Challenge;
        case protocol::Reply::Kind::Error:
            return status(reply->message == "Invalid username or password" ? LoginStatus::Rejected
                                                                           : LoginStatus::Failed,
                          prefix + server_error(reply->message, secrets));
        case protocol::Reply::Kind::Malformed:
            break;
    }
    return status(LoginStatus::Failed, prefix + "unexpected response");
}

LoginStatus GatewayClient::portal_config(const Credential& cred, protocol::PortalConfig* out,
                                         Challenge* challenge, std::string* err) {
    protocol::Reply reply;
    const LoginStatus status =
        sign_in("portal login", "/global-protect/getconfig.esp", cred, &reply, challenge, err);
    if (status != LoginStatus::Accepted)
        return status;
    std::string perr;
    if (!protocol::parse_portal_config(reply.root, out, &perr)) {
        fail(err, "portal login: " + perr);
        return LoginStatus::Failed;
    }
    GP_TRACE("portal: ", out->gateways.size(), " gateway(s) listed");
    return LoginStatus::Accepted;
}

LoginStatus GatewayClient::login(const Credential& cred, Challenge* challenge, std::string* err) {
    cookie_ = {};
    tunnel_endpoint_.clear();
    session_expired_ = false;
    hip_report_needed_ = false;

    protocol::Reply reply;
    const LoginStatus status = sign_in("login", "/ssl-vpn/login.esp", cred, &reply, challenge, err);
    if (status != LoginStatus::Accepted)
        return status;
    std::string perr;
    if (!protocol::parse_login(reply.root, cfg_.computer, &cookie_, &perr)) {
        fail(err, "login: " + perr);
        return LoginStatus::Failed;
    }
    GP_TRACE("login: accepted");
    return LoginStatus::Accepted;
}

bool GatewayClient::authenticated_request(const char* what, const std::string& path,
                                          const protocol::Fields& fields, protocol::Reply* reply,
                                          std::string* err) {
    const std::string prefix = std::string(what) + ": ";
    const http::HttpResponse res = post(http_, cfg_.base_url + path, fields);
    if (!res.ok)
        return fail(err, prefix + res.error);

    bool refused = res.status_code == 401 || res.status_code == 403 || res.status_code == 512;
    if (!refused && res.status_code == 200) {
        *reply = protocol::parse_reply(res.body, opts_.max_http_response_bytes);
        if (reply->kind == protocol::Reply::Kind::Error) {
            refused = reply->message == "Invalid authentication cookie" ||
                      reply->message == "errors getting SSL/VPN config";
            if (!refused) {
                return fail(err, prefix + server_error(reply->message, {cookie_.authcookie}));
            }
        }
    }
    if (refused) {
        session_expired_ = true;
        return fail(err, prefix +
                             "the session has expired (the gateway rejected the "
                             "authentication cookie)");
    }
    if (res.status_code != 200)
        return fail(err, prefix + "HTTP " + std::to_string(res.status_code));
    if (reply->kind != protocol::Reply::Kind::Document)
        return fail(err, prefix + "unexpected response");
    return true;
}

bool GatewayClient::connect(const std::string& app_version, std::string* err) {
    tunnel_endpoint_.clear();
    if (!logged_in())
        return fail(err, "connect: login() must succeed first");
    protocol::Fields fields = {
        {"client-type", "1"},
        {"protocol-version", "p1"},
        {"internal", "no"},
        {"app-version", app_version.empty() ? kDefaultAppVersion : app_version},
        {"ipv6-support", "yes"},
        {"clientos", kClientOs},
        {"os-version", kOsVersion},
        {"hmac-algo", "sha1,md5,sha256"},
        {"enc-algo", "aes-128-cbc,aes-256-cbc"},
    };
    for (auto& f : cookie_.fields())
        fields.push_back(std::move(f));

    protocol::Reply reply;
    if (!authenticated_request("connect", "/ssl-vpn/getconfig.esp", fields, &reply, err))
        return false;
    std::string perr;
    if (!protocol::parse_tunnel_settings(reply.root, &tunnel_, &perr))
        return fail(err, "connect: " + perr);
    tunnel_endpoint_ = cfg_.base_url + tunnel_.tunnel_path;
    GP_TRACE("connect: tunnel endpoint = ", trace::redact_url(tunnel_endpoint_));
    return true;
}

bool GatewayClient::check_session(std::string* err) {
    if (tunnel_endpoint_.empty())
        return fail(err, "session check: connect() must succeed first");
    protocol::Fields fields = {{"client-role", "global-protect-full"}};
    for (auto& f : cookie_.fields())
        fields.push_back(std::move(f));
    if (!tunnel_.ip_address.empty())
        fields.emplace_back("client-ip", tunnel_.ip_address);
    if (!tunnel_.ip_address_v6.empty())
        fields.emplace_back("client-ipv6", tunnel_.ip_address_v6);
    fields.emplace_back("md5", protocol::hip_check_md5(cookie_));

    protocol::Reply reply;
    if (!authenticated_request("session check", "/ssl-vpn/hipreportcheck.esp", fields, &reply, err))
        return false;
    std::string perr;
    if (!protocol::parse_hip_check(reply.root, &hip_report_needed_, &perr))
        return fail(err, "session check: " + perr);
    GP_TRACE("session check: ok");
    return true;
}

bool GatewayClient::logout(std::string* err) {
    if (!logged_in())
        return true;
    SecurityOptions quick = opts_;
    quick.http_connect_timeout = std::min(quick.http_connect_timeout, kLogoutTimeout);
    quick.http_total_timeout = std::min(quick.http_total_timeout, kLogoutTimeout);
    http::HttpClient http(quick);
    const http::HttpResponse res =
        post(http, cfg_.base_url + "/ssl-vpn/logout.esp", cookie_.fields());
    cookie_ = {};  // one attempt: the cookie is not used again either way
    tunnel_endpoint_.clear();
    forget_cookies();
    if (!res.ok)
        return fail(err, "logout: " + res.error);
    const protocol::Reply reply = protocol::parse_reply(res.body, opts_.max_http_response_bytes);
    if (res.status_code != 200 || reply.kind != protocol::Reply::Kind::Document)
        return fail(err, "logout failed (HTTP " + std::to_string(res.status_code) + ")");
    GP_TRACE("logout: done");
    return true;
}

}  // namespace gp::gateway
