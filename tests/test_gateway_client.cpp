// Tests for the portal/gateway client (gp::gateway::GatewayClient) against a
// fake GlobalProtect server on loopback, and for the Set-Cookie parser.
#include <gp/cookie_store.h>
#include <gp/gateway_client.h>
#include <gp/security_options.h>
#include <gp/trace.h>

#include <cstdlib>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "gp_test_server.h"
#include "test_framework.h"

using gp::SecurityOptions;
using gp::gateway::Challenge;
using gp::gateway::Credential;
using gp::gateway::GatewayClient;
using gp::gateway::GatewayConfig;
using gp::gateway::LoginStatus;
using gp::gateway::SignInStyle;
using gp::protocol::Interface;
using gp::test::FakeGlobalProtect;

namespace {

// A directory for one cookie jar, removed afterwards.
struct TempDir {
    std::string path;
    TempDir() {
        char tmpl[] = "/tmp/gp_gateway_test_XXXXXX";
        const char* made = mkdtemp(tmpl);
        path = made ? made : "";
    }
    ~TempDir() {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

std::unique_ptr<GatewayClient> client_for(const FakeGlobalProtect& server, const TempDir& dir) {
    GatewayConfig cfg;
    cfg.gateway_host = server.address();
    cfg.base_url = server.base_url();
    cfg.computer = "testbox";
    std::string err;
    auto c = GatewayClient::create(SecurityOptions{}, cfg, dir.path + "/jar", &err);
    REQUIRE(c != nullptr);
    return c;
}

Credential password(const std::string& user = "alice", const std::string& secret = "secret123") {
    Credential c;
    c.username = user;
    c.secret = secret;
    return c;
}

// Log in and fetch the tunnel configuration.
void open_session(GatewayClient& c) {
    Challenge challenge;
    std::string err;
    REQUIRE(c.login(password(), &challenge, &err) == LoginStatus::Accepted);
    REQUIRE(c.connect("", &err));
}

}  // namespace

// ---- parse_set_cookie ------------------------------------------------------

TEST(gateway_cookie, parses_basic_pair_host_only_default) {
    auto c = gp::cookies::parse_set_cookie("IKEY=abc123", "gw.example.com");
    REQUIRE(c.has_value());
    CHECK_EQ(c->name, std::string("IKEY"));
    CHECK_EQ(c->value, std::string("abc123"));
    CHECK_EQ(c->domain, std::string("gw.example.com"));
    CHECK(c->host_only);
    CHECK_EQ(c->path, std::string("/"));
    CHECK(!c->secure);
    CHECK(!c->http_only);
    CHECK(!c->expires.has_value());
}

TEST(gateway_cookie, parses_attributes) {
    auto c = gp::cookies::parse_set_cookie(
        "SESSION=xyz; Domain=.Example.COM; Path=/portal/; Secure; HttpOnly", "gw.example.com");
    REQUIRE(c.has_value());
    CHECK_EQ(c->domain, std::string("example.com"));  // lowercased, dot stripped
    CHECK(!c->host_only);
    CHECK_EQ(c->path, std::string("/portal/"));
    CHECK(c->secure);
    CHECK(c->http_only);

    // Quoted value is unquoted.
    auto q = gp::cookies::parse_set_cookie("A=\"b c\"", "h");
    REQUIRE(q.has_value());
    CHECK_EQ(q->value, std::string("b c"));
}

TEST(gateway_cookie, max_age_overrides_expires_and_zero_is_expired) {
    // Max-Age wins over Expires.
    auto c = gp::cookies::parse_set_cookie("A=1; Expires=Thu, 31 Dec 2099 23:59:59 GMT; Max-Age=60",
                                           "h");
    REQUIRE(c.has_value());
    REQUIRE(c->expires.has_value());
    auto now = std::chrono::system_clock::now();
    CHECK(*c->expires > now);
    CHECK(*c->expires < now + std::chrono::seconds(120));

    // Max-Age=0 => already expired (epoch).
    auto e = gp::cookies::parse_set_cookie("A=1; Max-Age=0", "h");
    REQUIRE(e.has_value());
    REQUIRE(e->expires.has_value());
    CHECK(*e->expires <= now);

    // Unparseable Expires is ignored => session cookie.
    auto u = gp::cookies::parse_set_cookie("A=1; Expires=not-a-date", "h");
    REQUIRE(u.has_value());
    CHECK(!u->expires.has_value());
}

TEST(gateway_cookie, rejects_malformed_pairs) {
    // Empty name / no '=' / control chars in value / bad name characters.
    CHECK(!gp::cookies::parse_set_cookie("=v", "h").has_value());
    CHECK(!gp::cookies::parse_set_cookie("noequals", "h").has_value());
    CHECK(!gp::cookies::parse_set_cookie("A=v\r\nX: 1", "h").has_value());
    CHECK(!gp::cookies::parse_set_cookie("A B=v", "h").has_value());
    CHECK(!gp::cookies::parse_set_cookie("", "h").has_value());
    // Embedded quote in a quoted value.
    CHECK(!gp::cookies::parse_set_cookie("A=\"b\"c\"", "h").has_value());
}

// ---- Flows ------------------------------------------------------------------

TEST(gateway_flow, prelogin_login_connect_check_logout) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    auto c = client_for(server, dir);
    std::string err;

    gp::protocol::Prelogin prelogin;
    REQUIRE(c->prelogin(Interface::Gateway, SignInStyle::Password, &prelogin, &err));
    CHECK(!prelogin.saml());
    CHECK_EQ(prelogin.region, std::string("US"));
    const auto pre = server.last("/ssl-vpn/prelogin.esp");
    CHECK_EQ(pre.path, std::string("/ssl-vpn/prelogin.esp?tmp=tmp&clientVer=4100&clientos=Linux"));
    CHECK_EQ(pre.headers.at("user-agent"), std::string("PAN GlobalProtect"));
    CHECK(pre.form.empty());

    Challenge challenge;
    REQUIRE(c->login(password(), &challenge, &err) == LoginStatus::Accepted);
    CHECK(c->logged_in());
    const auto login = server.last("/ssl-vpn/login.esp");
    for (const auto& [name, value] :
         std::vector<std::pair<std::string, std::string>>{{"jnlpReady", "jnlpReady"},
                                                          {"ok", "Login"},
                                                          {"direct", "yes"},
                                                          {"clientVer", "4100"},
                                                          {"prot", "https:"},
                                                          {"ipv6-support", "yes"},
                                                          {"clientos", "Linux"},
                                                          {"os-version", "linux-64"},
                                                          {"server", "127.0.0.1"},
                                                          {"computer", "testbox"},
                                                          {"user", "alice"},
                                                          {"passwd", "secret123"}}) {
        CHECK_EQ(login.field(name), value);
    }
    CHECK(!login.has("inputStr"));
    CHECK(!login.has("portal-userauthcookie"));
    CHECK_EQ(c->auth_cookie().user, std::string("alice"));
    CHECK_EQ(c->auth_cookie().authcookie, std::string(FakeGlobalProtect::kAuthCookie));

    REQUIRE(c->connect("", &err));
    const auto config = server.last("/ssl-vpn/getconfig.esp");
    CHECK_EQ(config.field("authcookie"), std::string(FakeGlobalProtect::kAuthCookie));
    CHECK_EQ(config.field("domain"), std::string("(empty_domain)"));
    CHECK_EQ(config.field("preferred-ip"), std::string("10.9.8.7"));
    CHECK_EQ(config.field("app-version"), std::string("6.3.0-33"));
    CHECK_EQ(config.field("client-type"), std::string("1"));
    CHECK_EQ(config.field("enc-algo"), std::string("aes-128-cbc,aes-256-cbc"));
    CHECK_EQ(c->tunnel_endpoint(), server.base_url() + "/ssl-tunnel-connect.sslvpn");
    CHECK_EQ(c->tunnel_settings().ip_address, std::string("10.9.8.7"));
    CHECK_EQ(c->tunnel_settings().lifetime_s, 86400L);

    CHECK(c->check_session(&err));
    CHECK(!c->hip_report_needed());
    const auto check = server.last("/ssl-vpn/hipreportcheck.esp");
    CHECK_EQ(check.field("client-role"), std::string("global-protect-full"));
    CHECK_EQ(check.field("client-ip"), std::string("10.9.8.7"));
    CHECK_EQ(check.field("md5").size(), size_t{32});
    server.hip_needed = true;
    CHECK(c->check_session(&err));
    CHECK(c->hip_report_needed());

    CHECK(c->logout(&err));
    CHECK(!c->logged_in());
    const auto logout = server.last("/ssl-vpn/logout.esp");
    for (const char* field : {"authcookie", "portal", "user", "domain", "computer"})
        CHECK(!logout.field(field).empty());
    CHECK(c->logout(&err));  // nothing left to invalidate
    CHECK_EQ(server.count("/ssl-vpn/logout.esp"), 1);
    CHECK(!c->connect("", &err));  // the cookie is gone
}

TEST(gateway_flow, portal_lists_gateways_and_sets_the_app_version) {
    FakeGlobalProtect server;
    server.gateway_names = {"Slow", "Fast"};
    server.portal_hands_out_cookie = true;
    REQUIRE(server.start());
    TempDir dir;
    auto c = client_for(server, dir);
    std::string err;

    gp::protocol::Prelogin prelogin;
    REQUIRE(c->prelogin(Interface::Portal, SignInStyle::Password, &prelogin, &err));
    CHECK_EQ(server.count("/global-protect/prelogin.esp"), 1);
    gp::protocol::PortalConfig portal;
    Challenge challenge;
    REQUIRE(c->portal_config(password(), &portal, &challenge, &err) == LoginStatus::Accepted);
    CHECK_EQ(portal.gateways.size(), size_t{2});
    CHECK_EQ(portal.userauthcookie, std::string(FakeGlobalProtect::kPortalCookie));
    CHECK_EQ(portal.app_version, std::string("6.2.1-9"));
    CHECK_EQ(gp::protocol::choose_gateway(portal, "US", "")->name, std::string("Fast"));
    // The HTTP session cookie from prelogin comes back.
    CHECK(server.last("/global-protect/getconfig.esp")
              .headers.at("cookie")
              .find(FakeGlobalProtect::kSessionCookie) != std::string::npos);
    CHECK(!c->logged_in());  // a portal login opens no gateway session
}

TEST(gateway_flow, second_factor_challenges_in_every_format) {
    for (const char* kind : {"xml", "js", "html"}) {
        FakeGlobalProtect server;
        server.gateway_challenge = kind;
        server.portal_challenge = kind;
        REQUIRE(server.start());
        TempDir dir;
        auto c = client_for(server, dir);
        std::string err;

        Challenge challenge;
        CHECK(c->login(password(), &challenge, &err) == LoginStatus::Challenge);
        CHECK(!challenge.prompt.empty());
        CHECK_EQ(challenge.input_str, std::string("gateway-step"));
        CHECK(!c->logged_in());
        Credential answer = password("alice", server.otp);
        answer.input_str = challenge.input_str;
        CHECK(c->login(answer, &challenge, &err) == LoginStatus::Accepted);
        CHECK_EQ(server.last("/ssl-vpn/login.esp").field("inputStr"), std::string("gateway-step"));

        gp::protocol::PortalConfig portal;
        CHECK(c->portal_config(password(), &portal, &challenge, &err) == LoginStatus::Challenge);
        CHECK_EQ(challenge.input_str, std::string("portal-step"));
    }
}

TEST(gateway_flow, saml_prelogin_and_token_login_fields) {
    FakeGlobalProtect server;
    server.gateway_saml = "REDIRECT";
    REQUIRE(server.start());
    TempDir dir;
    auto c = client_for(server, dir);
    std::string err;
    gp::protocol::Prelogin prelogin;
    REQUIRE(c->prelogin(Interface::Gateway, SignInStyle::Browser, &prelogin, &err));
    CHECK(prelogin.saml());
    CHECK(prelogin.saml_default_browser);
    const auto pre = server.last("/ssl-vpn/prelogin.esp");
    CHECK_EQ(pre.field("default-browser"), std::string("4"));
    CHECK_EQ(pre.field("cas-support"), std::string("yes"));

    Credential token = password("alice", "cas-token");
    token.secret_field = "token";
    Challenge challenge;
    CHECK(c->login(token, &challenge, &err) == LoginStatus::Rejected);
    CHECK_EQ(server.last("/ssl-vpn/login.esp").field("token"), std::string("cas-token"));
    CHECK_EQ(server.last("/ssl-vpn/login.esp").field("passwd"), std::string("SAMLPASS"));

    Credential cookie = password("alice", FakeGlobalProtect::kPreloginCookie);
    cookie.secret_field = "prelogin-cookie";
    CHECK(c->login(cookie, &challenge, &err) == LoginStatus::Accepted);
    CHECK(!server.last("/ssl-vpn/login.esp").has("passwd"));
}

// ---- Failures ---------------------------------------------------------------

TEST(gateway_fail, wrong_password_is_rejected_without_repeating_it) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    auto c = client_for(server, dir);
    Challenge challenge;
    std::string err;
    CHECK(c->login(password("mallory", "wrong-pass"), &challenge, &err) == LoginStatus::Rejected);
    CHECK(err.find("invalid username or password") != std::string::npos);
    CHECK(err.find("wrong-pass") == std::string::npos);
    CHECK(err.find("mallory") == std::string::npos);
    CHECK(!c->logged_in());
    CHECK(!c->connect("", &err));
}

TEST(gateway_fail, server_messages_are_quoted_safely) {
    FakeGlobalProtect server;
    server.intercept = [](const gp::test::Request&) {
        return std::optional<FakeGlobalProtect::Response>(FakeGlobalProtect::Response{
            200,
            "<response status=\"error\"><error>No account for mallory / wrong-pass\x1b[2J"
            "</error></response>",
            ""});
    };
    REQUIRE(server.start());
    TempDir dir;
    auto c = client_for(server, dir);
    Challenge challenge;
    std::string err;
    CHECK(c->login(password("mallory", "wrong-pass"), &challenge, &err) == LoginStatus::Failed);
    CHECK_EQ(err, std::string("login: No account for *** / *** [2J"));
}

TEST(gateway_fail, login_statuses) {
    for (const auto& [status, expected, text] :
         std::vector<std::tuple<int, LoginStatus, std::string>>{
             {401, LoginStatus::Rejected, "rejected (HTTP 401)"},
             {513, LoginStatus::Failed, "client certificate"},
             {500, LoginStatus::Failed, "HTTP 500"},
             {200, LoginStatus::Failed, "unexpected response"}}) {
        FakeGlobalProtect server;
        server.intercept = [status](const gp::test::Request&) {
            return std::optional<FakeGlobalProtect::Response>(
                FakeGlobalProtect::Response{status, "<html><body>portal page</body></html>", ""});
        };
        REQUIRE(server.start());
        TempDir dir;
        auto c = client_for(server, dir);
        Challenge challenge;
        std::string err;
        CHECK(c->login(password(), &challenge, &err) == expected);
        CHECK(err.find(text) != std::string::npos);
    }
}

TEST(gateway_fail, requests_with_secrets_never_follow_redirects) {
    for (const char* status : {"302", "307"}) {
        FakeGlobalProtect server;
        server.intercept = [status](const gp::test::Request& r) {
            std::optional<FakeGlobalProtect::Response> res;
            if (r.path == "/ssl-vpn/login.esp") {
                res =
                    FakeGlobalProtect::Response{std::atoi(status), "", "Location: /elsewhere\r\n"};
            }
            return res;
        };
        REQUIRE(server.start());
        TempDir dir;
        auto c = client_for(server, dir);
        Challenge challenge;
        std::string err;
        CHECK(c->login(password(), &challenge, &err) == LoginStatus::Failed);
        CHECK_EQ(server.total(), 1);  // the password went out once, to one place
    }
}

TEST(gateway_fail, prelogin_follows_same_origin_redirects_only) {
    FakeGlobalProtect server;
    std::string location = "/moved/prelogin.esp";
    server.intercept = [&location](const gp::test::Request& r) {
        std::optional<FakeGlobalProtect::Response> res;
        if (r.path.rfind("/ssl-vpn/prelogin.esp", 0) == 0) {
            res = FakeGlobalProtect::Response{302, "", "Location: " + location + "\r\n"};
        } else if (r.path == "/moved/prelogin.esp") {
            res = FakeGlobalProtect::Response{
                200, "<prelogin-response><status>Success</status></prelogin-response>", ""};
        }
        return res;
    };
    REQUIRE(server.start());
    TempDir dir;
    auto c = client_for(server, dir);
    gp::protocol::Prelogin prelogin;
    std::string err;
    CHECK(c->prelogin(Interface::Gateway, SignInStyle::Password, &prelogin, &err));

    for (const char* bad : {"https://evil.example.com/ssl-vpn/prelogin.esp", "//evil.example.com/x",
                            "javascript:alert(1)"}) {
        location = bad;
        err.clear();
        CHECK(!c->prelogin(Interface::Gateway, SignInStyle::Password, &prelogin, &err));
        CHECK(!err.empty());
    }
}

TEST(gateway_fail, prelogin_explains_what_is_wrong) {
    for (const auto& [status, body, text] : std::vector<std::tuple<int, std::string, std::string>>{
             {404, "", "not a GlobalProtect portal"},
             {503, "", "HTTP 503"},
             {200, "<html><body>Hotel Wi-Fi</body></html>", "not a GlobalProtect portal"},
             {200,
              "<prelogin-response><status>Error</status><msg>GlobalProtect portal does not exist"
              "</msg></prelogin-response>",
              "GlobalProtect portal does not exist"},
             {200, "<!DOCTYPE x [<!ENTITY a \"b\">]><prelogin-response/>",
              "not a GlobalProtect"}}) {
        FakeGlobalProtect server;
        server.intercept = [status, body](const gp::test::Request&) {
            return std::optional<FakeGlobalProtect::Response>(
                FakeGlobalProtect::Response{status, body, ""});
        };
        REQUIRE(server.start());
        TempDir dir;
        auto c = client_for(server, dir);
        gp::protocol::Prelogin prelogin;
        std::string err;
        CHECK(!c->prelogin(Interface::Portal, SignInStyle::Password, &prelogin, &err));
        CHECK(err.find(text) != std::string::npos);
    }
}

TEST(gateway_fail, a_refused_cookie_means_the_session_expired) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    auto c = client_for(server, dir);
    open_session(*c);
    std::string err;

    server.fail_checks = true;  // the gateway is unwell, not the session
    CHECK(!c->check_session(&err));
    CHECK(!c->session_expired());
    CHECK(err.find("HTTP 500") != std::string::npos);
    server.fail_checks = false;
    CHECK(c->check_session(&err));

    server.expire_session = true;
    CHECK(!c->check_session(&err));
    CHECK(c->session_expired());
    CHECK(err.find("expired") != std::string::npos);

    // getconfig says it in words rather than with a status.
    Challenge challenge;
    REQUIRE(c->login(password(), &challenge, &err) == LoginStatus::Accepted);
    CHECK(!c->session_expired());
    CHECK(!c->connect("", &err));
    CHECK(c->session_expired());
}

TEST(gateway_fail, calls_out_of_order_are_refused) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    auto c = client_for(server, dir);
    std::string err;
    CHECK(!c->connect("", &err));
    CHECK(!c->check_session(&err));
    CHECK(c->logout(&err));
    CHECK_EQ(server.total(), 0);
}

TEST(gateway_fail, create_validates_config) {
    SecurityOptions o;
    TempDir dir;
    GatewayConfig cfg;
    cfg.gateway_host = "gw.local";
    cfg.base_url = "https://gw.local/";  // trailing slash
    std::string err;
    CHECK(GatewayClient::create(o, cfg, dir.path + "/a", &err) == nullptr);
    CHECK(!err.empty());

    cfg.base_url = "ftp://gw.local";
    CHECK(GatewayClient::create(o, cfg, dir.path + "/b", &err) == nullptr);

    cfg.base_url = "";
    CHECK(GatewayClient::create(o, cfg, dir.path + "/c", &err) == nullptr);

    GatewayConfig empty_host;
    empty_host.base_url = "https://gw.local";
    CHECK(GatewayClient::create(o, empty_host, dir.path + "/d", &err) == nullptr);
}

TEST(gateway, traces_carry_no_secrets) {
    FakeGlobalProtect server;
    server.portal_hands_out_cookie = true;
    REQUIRE(server.start());
    TempDir dir;
    std::mutex mu;
    std::string trace;
    gp::trace::set_sink([&](const std::string& line) {
        std::lock_guard<std::mutex> lk(mu);
        trace += line + "\n";
    });
    {
        auto c = client_for(server, dir);
        std::string err;
        gp::protocol::Prelogin prelogin;
        CHECK(c->prelogin(Interface::Portal, SignInStyle::Password, &prelogin, &err));
        gp::protocol::PortalConfig portal;
        Challenge challenge;
        CHECK(c->portal_config(password(), &portal, &challenge, &err) == LoginStatus::Accepted);
        open_session(*c);
        CHECK(c->check_session(&err));
        CHECK(c->logout(&err));
    }
    gp::trace::set_sink(nullptr);
    for (const char* secret :
         {"secret123", "passwd", FakeGlobalProtect::kAuthCookie, FakeGlobalProtect::kPortalCookie,
          FakeGlobalProtect::kSessionCookie, "deadbeef"}) {
        CHECK(trace.find(secret) == std::string::npos);
    }
    CHECK(trace.find("http: POST /ssl-vpn/login.esp") != std::string::npos);
    CHECK(trace.find("cookies: stored 'PHPSESSID'") != std::string::npos);
}

TEST(gateway, cleartext_http_is_only_allowed_for_loopback) {
    TempDir tmp;
    const std::string dir = tmp.path + "/jar";
    gp::SecurityOptions opts;
    gp::gateway::GatewayConfig cfg;
    cfg.gateway_host = "gw.example.com";
    for (const char* url : {"http://gw.example.com", "http://127.0.0.1.example.com",
                            "http://127.0.0.1:80@gw.example.com", "https://user@gw.example.com"}) {
        cfg.base_url = url;
        std::string err;
        CHECK(!gp::gateway::GatewayClient::create(opts, cfg, dir, &err));
        CHECK(!err.empty());
    }
    for (const char* url : {"http://127.0.0.1:8080", "http://localhost", "http://[::1]:80",
                            "https://gw.example.com:8443"}) {
        cfg.base_url = url;
        CHECK(gp::gateway::GatewayClient::create(opts, cfg, dir) != nullptr);
    }
}

int main() {
    return gp::test::Registry::instance().run_all();
}
