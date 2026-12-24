// A fake GlobalProtect portal and gateway on a loopback port, for tests. It
// speaks the same endpoints and formats as the real protocol (see
// gp/gp_protocol.h), and records what the client sent.
#pragma once

#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "gp/gp_protocol.h"
#include "net_common.h"

namespace gp::test {

inline std::string base64_encode(const std::string& in) {
    static const char* abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    unsigned buffer = 0;
    int bits = 0;
    for (const unsigned char c : in) {
        buffer = ((buffer << 8) | c) & 0xffffff;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out += abc[(buffer >> bits) & 63];
        }
    }
    if (bits > 0)
        out += abc[(buffer << (6 - bits)) & 63];
    while (out.size() % 4)
        out += '=';
    return out;
}

// The link a default-browser sign-in ends with.
inline std::string callback_link(const std::string& user, const std::string& field,
                                 const std::string& value) {
    return "globalprotectcallback:" +
           base64_encode(
               "<html><body>Login Successful!</body><!-- <saml-auth-status>1"
               "</saml-auth-status><saml-username>" +
               user + "</saml-username><" + field + ">" + value + "</" + field + "> --></html>");
}

struct Request {
    std::string method;
    std::string path;                            // with query
    std::map<std::string, std::string> headers;  // names lowercased
    std::map<std::string, std::string> form;     // decoded body fields

    std::string field(const std::string& name) const {
        const auto it = form.find(name);
        return it == form.end() ? "" : it->second;
    }
    bool has(const std::string& name) const { return form.count(name) != 0; }
};

class FakeGlobalProtect {
   public:
    struct Response {
        int status = 200;
        std::string body;
        std::string extra_headers;  // complete lines, each ending in CRLF
    };
    // ---- configuration: set before start() -----------------------------
    std::string password = "secret123";
    std::string otp = "246810";
    // "", "xml", "js" or "html": the form of the second-factor challenge.
    std::string portal_challenge;
    std::string gateway_challenge;
    // "", "REDIRECT" or "POST".
    std::string portal_saml;
    std::string gateway_saml;
    bool portal_hands_out_cookie = false;
    bool gateway_refuses_portal_cookie = false;
    bool default_browser = true;
    std::vector<std::string> gateway_names = {"Main gateway"};
    // Answers a request instead of the fake, when it returns a value.
    std::function<std::optional<Response>(const Request&)> intercept;
    // ---- may change while running ------------------------------------
    std::atomic<bool> expire_session{false};
    std::atomic<bool> fail_checks{false};
    std::atomic<bool> hip_needed{false};
    std::atomic<bool> fail_getconfig{false};

    static constexpr const char* kAuthCookie = "AUTHCOOKIE-7f3a9c";
    static constexpr const char* kPortalCookie = "PORTALCOOKIE-5d21";
    static constexpr const char* kPreloginCookie = "PRELOGINCOOKIE-91be";
    static constexpr const char* kSessionCookie = "HTTPSESSION-44c0";

    FakeGlobalProtect() = default;
    FakeGlobalProtect(const FakeGlobalProtect&) = delete;
    FakeGlobalProtect& operator=(const FakeGlobalProtect&) = delete;
    ~FakeGlobalProtect() {
        stopping_.store(true);
        if (thread_.joinable())
            thread_.join();  // the thread uses the listener until it returns
    }

    bool start() {
        if (!listener_.bind_to("127.0.0.1", 0))
            return false;
        port_ = listener_.port();
        thread_ = std::thread([this] { serve(); });
        return true;
    }

    std::string address() const { return "127.0.0.1:" + std::to_string(port_); }
    std::string base_url() const { return "http://" + address(); }

    // ---- what arrived -------------------------------------------------
    std::vector<Request> requests() {
        std::lock_guard<std::mutex> lk(mu_);
        return log_;
    }
    int total() { return static_cast<int>(requests().size()); }
    // Requests whose path (without query) is `path`.
    std::vector<Request> to(const std::string& path) {
        std::vector<Request> out;
        for (auto& r : requests()) {
            if (r.path.substr(0, r.path.find('?')) == path)
                out.push_back(r);
        }
        return out;
    }
    int count(const std::string& path) { return static_cast<int>(to(path).size()); }
    Request last(const std::string& path) {
        auto all = to(path);
        return all.empty() ? Request{} : all.back();
    }

   private:
    static Response ok(std::string body) { return {200, std::move(body), ""}; }
    static Response refused() { return {512, "Invalid username or password", ""}; }

    static Response challenge(const std::string& kind, const std::string& input_str) {
        if (kind == "xml") {
            // With the bare ampersand that real servers send.
            return ok("<challenge><respmsg>Enter the code & press OK</respmsg><inputstr>" +
                      input_str + "</inputstr></challenge>");
        }
        const std::string script =
            "var respStatus = \"Challenge\";\nvar respMsg = \"Enter the \\\"code\\\"\";\n"
            "thisForm.inputStr.value = \"" +
            input_str + "\";\n";
        if (kind == "js")
            return ok(script);
        std::string escaped;
        for (const char c : script)
            escaped += c == '"' ? std::string("&quot;") : std::string(1, c);
        return ok("<html><head></head><body>" + escaped + "</body></html>");
    }

    Response prelogin(const std::string& method) const {
        std::string saml;
        if (!method.empty()) {
            const std::string request =
                method == "REDIRECT"
                    ? "https://idp.example.com/sso?SAMLRequest=abc"
                    : "<html><body onload=\"document.forms[0].submit()\"><form method=\"POST\" "
                      "action=\"https://idp.example.com/sso/post\"><input type=\"hidden\" "
                      "name=\"SAMLRequest\" value=\"PHNhbWw+\"><input type=\"hidden\" "
                      "name=\"RelayState\" value=\"r&amp;1\"></form></body></html>";
            saml = "<saml-auth-method>" + method + "</saml-auth-method><saml-request>" +
                   base64_encode(request) + "</saml-request>";
            if (default_browser)
                saml += "<saml-default-browser>yes</saml-default-browser>";
        }
        return ok(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<prelogin-response>"
            "<status>Success</status><ccusername></ccusername><msg></msg>"
            "<username-label>Username</username-label>"
            "<password-label>Password</password-label>" +
            saml + "<region>US</region></prelogin-response>");
    }

    // True if `r` presents a valid secret for an interface with these settings.
    bool accepts_secret(const Request& r, bool saml) const {
        if (saml)
            return r.field("prelogin-cookie") == kPreloginCookie;
        return r.field("passwd") == password;
    }

    Response portal_config(const Request& r) {
        const bool answered = r.has("inputStr") && r.field("inputStr") == "portal-step";
        if (!portal_challenge.empty()) {
            if (!answered) {
                if (r.field("passwd") != password)
                    return refused();
                return challenge(portal_challenge, "portal-step");
            }
            if (r.field("passwd") != otp)
                return refused();
        } else if (!accepts_secret(r, !portal_saml.empty())) {
            return refused();
        }
        std::string entries;
        int priority = static_cast<int>(gateway_names.size());
        for (const auto& name : gateway_names) {
            // Listed worst first, so that choosing by priority matters.
            entries += "<entry name=\"" + address() + "\"><description>" + name +
                       "</description><priority-rule><entry name=\"US\"><priority>" +
                       std::to_string(priority--) + "</priority></entry></priority-rule></entry>";
        }
        const std::string cookie = portal_hands_out_cookie ? kPortalCookie : "empty";
        return ok(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<policy><version> 6.2.1-9 </version>"
            "<portal-userauthcookie>" +
            cookie +
            "</portal-userauthcookie><portal-prelogonuserauthcookie>empty"
            "</portal-prelogonuserauthcookie><gateways><external><list>" +
            entries + "</list></external></gateways></policy>");
    }

    Response gateway_login(const Request& r) {
        const bool answered = r.has("inputStr") && r.field("inputStr") == "gateway-step";
        const bool cookie =
            r.field("portal-userauthcookie") == kPortalCookie && !gateway_refuses_portal_cookie;
        if (!cookie) {
            if (!gateway_challenge.empty()) {
                if (!answered) {
                    if (r.field("passwd") != password)
                        return refused();
                    return challenge(gateway_challenge, "gateway-step");
                }
                if (r.field("passwd") != otp)
                    return refused();
            } else if (!accepts_secret(r, !gateway_saml.empty())) {
                return refused();
            }
        }
        for (const char* required : {"clientos", "os-version", "server", "computer", "user"}) {
            if (r.field(required).empty())
                return {500, "missing field", ""};
        }
        std::string args;
        for (const std::string& a :
             {std::string("(null)"), std::string(kAuthCookie), std::string("persistent"),
              std::string("Portal-1"), r.field("user"), std::string("LDAP-auth"),
              std::string("vsys1"), std::string("%28empty_domain%29"), std::string("(null)"),
              std::string(), std::string(), std::string(), std::string("tunnel"), std::string("-1"),
              std::string("4100"), std::string("10.9.8.7"), std::string(), std::string(),
              std::string()}) {
            args += "<argument>" + a + "</argument>";
        }
        return ok("<?xml version=\"1.0\" encoding=\"utf-8\"?> <jnlp> <application-desc>" + args +
                  "</application-desc></jnlp>");
    }

    bool valid_cookie(const Request& r) const {
        return !expire_session.load() && r.field("authcookie") == kAuthCookie &&
               r.field("portal") == "Portal-1" && !r.field("user").empty() &&
               r.field("domain") == "(empty_domain)" && !r.field("computer").empty();
    }

    Response handle(const Request& r) {
        const std::string path = r.path.substr(0, r.path.find('?'));
        if (r.method != "POST")
            return {405, "POST only", ""};
        if (path == "/global-protect/prelogin.esp") {
            Response res = prelogin(portal_saml);
            res.extra_headers =
                std::string("Set-Cookie: PHPSESSID=") + kSessionCookie + "; Path=/; HttpOnly\r\n";
            return res;
        }
        if (path == "/ssl-vpn/prelogin.esp")
            return prelogin(gateway_saml);
        if (path == "/global-protect/getconfig.esp")
            return portal_config(r);
        if (path == "/ssl-vpn/login.esp")
            return gateway_login(r);
        if (path == "/ssl-vpn/getconfig.esp") {
            if (fail_getconfig.load())
                return ok("<response status=\"error\"><error>No IP pool left</error></response>");
            if (!valid_cookie(r))
                return ok("errors getting SSL/VPN config");
            // The mismatched </hmac-alog> is what OpenConnect's fake server sends.
            return ok(
                "<response status=\"success\"><ip-address>10.9.8.7</ip-address>"
                "<lifetime>86400</lifetime><ipsec><udp-port>4501</udp-port>"
                "<hmac-algo>sha1</hmac-alog></ipsec>"
                "<ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url></response>");
        }
        if (path == "/ssl-vpn/hipreportcheck.esp") {
            if (fail_checks.load())
                return {500, "try again", ""};
            if (!valid_cookie(r))
                return {512, "Invalid authentication cookie", ""};
            return ok(std::string("<response><hip-report-needed>") +
                      (hip_needed.load() ? "yes" : "no") + "</hip-report-needed></response>");
        }
        if (path == "/ssl-vpn/logout.esp") {
            if (r.field("authcookie") != kAuthCookie || r.field("computer").empty())
                return {512, "Invalid authentication cookie", ""};
            return ok("<response status=\"success\"/>");
        }
        return {404, "not found", ""};
    }

    static Request read_request(int fd) {
        std::string buf;
        char tmp[4096];
        size_t head_end = std::string::npos;
        size_t length = 0;
        for (;;) {
            if (head_end == std::string::npos) {
                head_end = buf.find("\r\n\r\n");
                if (head_end != std::string::npos) {
                    std::string head = buf.substr(0, head_end);
                    for (auto& c : head)
                        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                    const size_t at = head.find("content-length:");
                    if (at != std::string::npos)
                        length = static_cast<size_t>(std::atol(head.c_str() + at + 15));
                }
            }
            if (head_end != std::string::npos && buf.size() >= head_end + 4 + length)
                break;
            const ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
            if (n <= 0)
                break;
            buf.append(tmp, static_cast<size_t>(n));
        }
        Request r;
        if (head_end == std::string::npos)
            return r;
        size_t line_start = 0;
        while (line_start < head_end) {
            const size_t line_end = buf.find("\r\n", line_start);
            const std::string line = buf.substr(line_start, line_end - line_start);
            if (line_start == 0) {
                const size_t a = line.find(' ');
                const size_t b = line.rfind(' ');
                r.method = line.substr(0, a);
                r.path = line.substr(a + 1, b - a - 1);
            } else if (const size_t colon = line.find(':'); colon != std::string::npos) {
                std::string name = line.substr(0, colon);
                for (auto& c : name)
                    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                const size_t value = line.find_first_not_of(' ', colon + 1);
                r.headers[name] = value == std::string::npos ? "" : line.substr(value);
            }
            line_start = line_end + 2;
        }
        const std::string body = buf.substr(head_end + 4);
        for (size_t pos = 0; pos < body.size();) {
            const size_t end = std::min(body.find('&', pos), body.size());
            const std::string pair = body.substr(pos, end - pos);
            const size_t eq = std::min(pair.find('='), pair.size());
            r.form[protocol::percent_decode(pair.substr(0, eq), true)] =
                eq < pair.size() ? protocol::percent_decode(pair.substr(eq + 1), true) : "";
            pos = end + 1;
        }
        return r;
    }

    void serve() {
        while (!stopping_.load()) {
            const int fd = listener_.accept_with_timeout(50);
            if (fd < 0)
                continue;
            const Request r = read_request(fd);
            {
                std::lock_guard<std::mutex> lk(mu_);
                log_.push_back(r);
            }
            std::optional<Response> special = intercept ? intercept(r) : std::nullopt;
            const Response res = special ? *special : handle(r);
            const std::string out = "HTTP/1.1 " + std::to_string(res.status) + " X\r\n" +
                                    res.extra_headers +
                                    "Content-Length: " + std::to_string(res.body.size()) +
                                    "\r\nConnection: close\r\n\r\n" + res.body;
            net::send_all(fd, out.data(), out.size());
            ::close(fd);
        }
    }

    net::TcpListener listener_;
    std::thread thread_;
    std::uint16_t port_ = 0;
    std::atomic<bool> stopping_{false};
    std::mutex mu_;
    std::vector<Request> log_;
};

}  // namespace gp::test
