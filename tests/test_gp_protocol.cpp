// Tests for the GlobalProtect wire formats (gp::protocol). The documents here
// have the shapes OpenConnect and GlobalProtect-openconnect expect.
#include <gp/gp_protocol.h>

#include <string>
#include <vector>

#include "gp_test_server.h"
#include "test_framework.h"

using namespace gp::protocol;

namespace {

constexpr size_t kMax = 1 << 20;

Reply reply_to(const std::string& body) {
    return parse_reply(body, kMax);
}

std::string login_reply(const std::vector<std::string>& args) {
    std::string xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?> <jnlp> <application-desc>";
    for (const auto& a : args)
        xml += "<argument>" + a + "</argument>";
    return xml + "</application-desc></jnlp>";
}

std::vector<std::string> login_args() {
    return {"(null)",
            "COOKIE%2b1",
            "persist",
            "Portal+One",
            "alice%40corp",
            "LDAP",
            "vsys1",
            "%28empty_domain%29",
            "",
            "",
            "",
            "",
            "tunnel",
            "-1",
            "4100",
            "10.1.2.3",
            "portal-c",
            "prelogon-c",
            "fd00::1",
            "4",
            "unknown"};
}

bool login_of(const std::vector<std::string>& args, AuthCookie* out, std::string* err) {
    const Reply r = reply_to(login_reply(args));
    return r.kind == Reply::Kind::Document && parse_login(r.root, "box", out, err);
}

}  // namespace

TEST(protocol, form_encoding_and_decoding) {
    CHECK_EQ(form_encode(std::string("a b&c=d+e%/")), std::string("a+b%26c%3Dd%2Be%25%2F"));
    CHECK_EQ(form_encode(Fields{{"user", "a@b"}, {"passwd", ""}}),
             std::string("user=a%40b&passwd="));
    CHECK_EQ(percent_decode("a+b%26%2B%zz%4", true), std::string("a b&+%zz%4"));
    CHECK_EQ(percent_decode("a+b%3d", false), std::string("a+b="));
}

TEST(protocol, base64_decoding) {
    std::string out;
    CHECK(base64_decode("aGVsbG8=", &out));
    CHECK_EQ(out, std::string("hello"));
    CHECK(base64_decode("aGVs\nbG8", &out));  // no padding, wrapped
    CHECK_EQ(out, std::string("hello"));
    CHECK(base64_decode("--__", &out));  // URL-safe alphabet
    CHECK_EQ(out, std::string("\xfb\xef\xff"));
    CHECK(!base64_decode("a", &out));
    CHECK(!base64_decode("ab=c", &out));
    CHECK(!base64_decode("ab*c", &out));
}

TEST(protocol, recognizes_errors_in_every_format) {
    for (const char* body :
         {"<response status=\"error\"><error>Nope</error></response>",
          "<prelogin-response><status>Error</status><msg>Nope</msg></prelogin-response>",
          "var respStatus = \"Error\";\nvar respMsg = \"Nope\";\nthisForm.inputStr.value = \"\";",
          "<html><head></head><body>var respStatus = &quot;Error&quot;; var respMsg = "
          "&quot;Nope&quot;;</body></html>"}) {
        const Reply r = reply_to(body);
        CHECK(r.kind == Reply::Kind::Error);
        CHECK_EQ(r.message, std::string("Nope"));
    }
    const Reply r = reply_to("errors getting SSL/VPN config");
    CHECK(r.kind == Reply::Kind::Error);
}

TEST(protocol, recognizes_challenges_in_every_format) {
    const std::vector<std::string> bodies = {
        // The server sends a bare '&', so the parser must not be strict.
        "<challenge><user>a</user><inputstr>5ef3</inputstr><respmsg>PIN & token</respmsg>"
        "</challenge>",
        "var respStatus = \"Challenge\";\nvar respMsg = \"PIN & token\";\n"
        "thisForm.inputStr.value = \"5ef3\";\n",
        "<html>\n<head></head>\n<body>\nvar respStatus = &quot;Challenge&quot;;\n"
        "var respMsg = &quot;PIN &amp; token&quot;;\n"
        "thisForm.inputStr.value = &quot;5ef3&quot;;\n</body>\n</html>",
        // A wrapper the XML parser refuses (DOCTYPE).
        "<!DOCTYPE html><html><body>var respStatus = \"Challenge\"; var respMsg = "
        "\"PIN &amp; token\"; thisForm.inputStr.value = \"5ef3\";</body></html>"};
    for (const auto& body : bodies) {
        const Reply r = reply_to(body);
        CHECK(r.kind == Reply::Kind::Challenge);
        CHECK_EQ(r.message, std::string("PIN & token"));
        CHECK_EQ(r.input_str, std::string("5ef3"));
    }
    // JavaScript escapes, and a literal newline inside the string.
    const Reply r = reply_to(
        "var respStatus = \"Challenge\";\nvar respMsg = \"a \\\"b\\\"\\nc \\'d'\ne\";\n"
        "thisForm.inputStr.value = \"1\";");
    CHECK_EQ(r.message, std::string("a \"b\"\nc 'd'\ne"));
}

TEST(protocol, a_byte_order_mark_does_not_hide_the_document) {
    CHECK(reply_to("\xEF\xBB\xBF<?xml version=\"1.0\"?><policy/>").kind == Reply::Kind::Document);
}

TEST(protocol, other_bodies_are_not_replies) {
    for (const char* body :
         {"", "   ", "Invalid username or password",
          "<html><body>Sign in to the Wi-Fi</body></html>", "<!DOCTYPE html><html></html>",
          "<unterminated>", "var respStatus = \"Maybe\"; var respMsg = \"x\";"}) {
        CHECK(reply_to(body).kind == Reply::Kind::Malformed);
    }
    CHECK(parse_reply("<a/>", 2).kind == Reply::Kind::Malformed);  // size cap
}

TEST(protocol, sanitizes_server_messages) {
    CHECK_EQ(sanitize_message("bad\x1b[2Jthing\r\n\tnow", {}), std::string("bad [2Jthing now"));
    CHECK_EQ(sanitize_message("c1\xC2\x9B"
                              "31m",
                              {}),
             std::string("c1 31m"));
    CHECK_EQ(sanitize_message("User ALICE has password hunter22!", {"hunter22", "alice", ""}),
             std::string("User *** has password ***!"));
    CHECK_EQ(sanitize_message("pin 42 refused (42)", {"42"}), std::string("pin *** refused (***)"));
    // A short user name is not blanked out of the middle of other words.
    CHECK_EQ(sanitize_message("Invalid login for al.", {"al"}),
             std::string("Invalid login for ***."));
    CHECK_EQ(sanitize_message("aaaa", {"a"}), std::string("aaaa"));
    const std::string longer = sanitize_message(std::string(300, 'x'), {});
    CHECK_EQ(longer.size(), size_t{203});
    // Masked before truncation: no partial secret survives the cut.
    const std::string cut =
        sanitize_message(std::string(195, 'x') + "SECRETVALUE", {"SECRETVALUE"});
    CHECK(cut.find("SECR") == std::string::npos);
}

TEST(protocol, parses_password_and_saml_prelogin) {
    std::string err;
    Prelogin p;
    Reply r = reply_to(
        "<prelogin-response><status>Success</status><region>DE</region>"
        "<username-label>U</username-label></prelogin-response>");
    REQUIRE(r.kind == Reply::Kind::Document);
    CHECK(parse_prelogin(r.root, &p, &err));
    CHECK_EQ(p.region, std::string("DE"));
    CHECK(!p.saml());

    r = reply_to(
        "<prelogin-response><status>Success</status><saml-auth-method>REDIRECT"
        "</saml-auth-method><saml-request>aHR0cHM6Ly9pZHAvc3Nv</saml-request>"
        "<saml-default-browser>yes</saml-default-browser></prelogin-response>");
    CHECK(parse_prelogin(r.root, &p, &err));
    CHECK(p.saml());
    CHECK_EQ(p.saml_method, std::string("REDIRECT"));
    CHECK_EQ(p.saml_request, std::string("https://idp/sso"));
    CHECK(p.saml_default_browser);

    for (const char* bad :
         {"<prelogin-response><saml-auth-method>GET</saml-auth-method><saml-request>YQ=="
          "</saml-request></prelogin-response>",
          "<prelogin-response><saml-auth-method>POST</saml-auth-method></prelogin-response>",
          "<prelogin-response><saml-request>YQ==</saml-request></prelogin-response>",
          "<prelogin><session_id>x</session_id></prelogin>"}) {
        r = reply_to(bad);
        CHECK(!parse_prelogin(r.root, &p, &err));
    }
}

TEST(protocol, parses_the_positional_login_reply) {
    AuthCookie c;
    std::string err;
    REQUIRE(login_of(login_args(), &c, &err));
    CHECK_EQ(c.authcookie, std::string("COOKIE+1"));
    CHECK_EQ(c.portal, std::string("Portal One"));
    CHECK_EQ(c.user, std::string("alice@corp"));
    CHECK_EQ(c.domain, std::string("(empty_domain)"));
    CHECK_EQ(c.preferred_ip, std::string("10.1.2.3"));
    CHECK_EQ(c.preferred_ipv6, std::string("fd00::1"));
    CHECK_EQ(c.to_string(), std::string("authcookie=COOKIE%2B1&portal=Portal+One&user=alice%40corp&"
                                        "domain=%28empty_domain%29&preferred-ip=10.1.2.3&"
                                        "preferred-ipv6=fd00%3A%3A1&computer=box"));

    // Unset values are left out.
    auto args = login_args();
    args[7] = "(null)";
    args[15] = "-1";
    args[18] = "";
    REQUIRE(login_of(args, &c, &err));
    CHECK_EQ(c.to_string(), std::string("authcookie=COOKIE%2B1&portal=Portal+One&"
                                        "user=alice%40corp&computer=box"));
}

TEST(protocol, refuses_incomplete_login_replies) {
    AuthCookie c;
    std::string err;
    for (const auto& [index, value] : std::vector<std::pair<size_t, std::string>>{
             {1, ""}, {4, "(null)"}, {12, "clientless"}, {14, "1"}, {1, "a%0d%0ab"}}) {
        auto args = login_args();
        args[index] = value;
        CHECK(!login_of(args, &c, &err));
    }
    CHECK(!login_of({"(null)", "cookie"}, &c, &err));  // far too short
    CHECK(!parse_login(reply_to("<jnlp/>").root, "box", &c, &err));
    CHECK(c.authcookie.empty());  // nothing is filled in on failure
}

TEST(protocol, parses_the_portal_gateway_list) {
    const Reply r = reply_to(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><policy><version> 6.7.8-9 </version>"
        "<portal-userauthcookie>uc</portal-userauthcookie>"
        "<portal-prelogonuserauthcookie>empty</portal-prelogonuserauthcookie>"
        "<gateways><external><list>"
        "<entry name=\"a.example.com\"><description>Alpha</description><priority-rule>"
        "<entry name=\"US\"><priority>3</priority></entry>"
        "<entry name=\"DE\"><priority>1</priority></entry></priority-rule></entry>"
        "<entry name=\"https://evil.example.com/x\"><description>bad</description></entry>"
        "<entry name=\"b.example.com:8443\"><description>Beta</description><priority-rule>"
        "<entry name=\"Any\"><priority>2</priority></entry></priority-rule></entry>"
        "<entry name=\"c.example.com\"><description>Gamma</description></entry>"
        "</list></external></gateways></policy>");
    PortalConfig cfg;
    std::string err;
    REQUIRE(parse_portal_config(r.root, &cfg, &err));
    CHECK_EQ(cfg.gateways.size(), size_t{3});  // the URL is not a gateway
    CHECK_EQ(cfg.userauthcookie, std::string("uc"));
    CHECK(cfg.prelogon_userauthcookie.empty());
    CHECK_EQ(cfg.app_version, std::string("6.7.8-9"));

    CHECK_EQ(choose_gateway(cfg, "US", "")->address, std::string("b.example.com:8443"));
    CHECK_EQ(choose_gateway(cfg, "DE", "")->address, std::string("a.example.com"));
    CHECK_EQ(choose_gateway(cfg, "US", "gamma")->address, std::string("c.example.com"));
    CHECK_EQ(choose_gateway(cfg, "US", "A.EXAMPLE.COM")->name, std::string("Alpha"));
    CHECK(choose_gateway(cfg, "US", "delta") == nullptr);

    CHECK(!parse_portal_config(reply_to("<policy/>").root, &cfg, &err));
    CHECK(!parse_portal_config(reply_to("<response/>").root, &cfg, &err));
}

TEST(protocol, gateway_addresses_are_hosts_only) {
    for (const char* good :
         {"gw.example.com", "gw_1:443", "10.0.0.1:65535", "[::1]", "[fd00::2]:8"})
        CHECK(valid_gateway_address(good));
    for (const char* bad :
         {"", "https://gw", "gw/path", "user@gw", "gw:0", "gw:65536", "gw:", ":443", "-gw", ".gw",
          "gw?x", "gw#x", "g w", "[::1", "[]", "[::1]x", "gw\r\n"})
        CHECK(!valid_gateway_address(bad));
}

TEST(protocol, parses_tunnel_settings) {
    TunnelSettings t;
    std::string err;
    Reply r = reply_to(
        "<response status=\"success\"><ip-address>10.0.0.2</ip-address>"
        "<lifetime>600</lifetime></response>");
    REQUIRE(parse_tunnel_settings(r.root, &t, &err));
    CHECK_EQ(t.tunnel_path, std::string("/ssl-tunnel-connect.sslvpn"));
    CHECK_EQ(t.ip_address, std::string("10.0.0.2"));
    CHECK_EQ(t.lifetime_s, 600L);

    for (const char* path : {"https://evil/x", "//evil/x", "x", "/a b", "/a?b=1", "/a#b"}) {
        r = reply_to(std::string("<response><ip-address>1</ip-address><ssl-tunnel-url>") + path +
                     "</ssl-tunnel-url></response>");
        CHECK(!parse_tunnel_settings(r.root, &t, &err));
    }
    CHECK(!parse_tunnel_settings(reply_to("<response/>").root, &t, &err));  // no address
}

TEST(protocol, parses_hip_check_and_hashes_the_stable_cookie_fields) {
    bool needed = false;
    std::string err;
    CHECK(parse_hip_check(
        reply_to("<response><hip-report-needed>yes</hip-report-needed></response>").root, &needed,
        &err));
    CHECK(needed);
    CHECK(!parse_hip_check(reply_to("<response/>").root, &needed, &err));

    AuthCookie a;
    a.authcookie = "one";
    a.user = "alice";
    a.computer = "box";
    a.preferred_ip = "10.0.0.2";
    AuthCookie b = a;
    b.authcookie = "two";
    b.preferred_ip = "10.0.0.3";
    CHECK_EQ(hip_check_md5(a), hip_check_md5(b));
    CHECK_EQ(hip_check_md5(a).size(), size_t{32});
    b.user = "bob";
    CHECK(hip_check_md5(a) != hip_check_md5(b));
}

TEST(protocol, parses_sign_in_links) {
    using gp::test::base64_encode;
    using gp::test::callback_link;
    SamlResult r;
    std::string err;
    REQUIRE(parse_saml_callback(callback_link("al@x", "prelogin-cookie", "C1+/="), &r, &err));
    CHECK_EQ(r.username, std::string("al@x"));
    CHECK_EQ(r.field, std::string("prelogin-cookie"));
    CHECK_EQ(r.value, std::string("C1+/="));
    REQUIRE(parse_saml_callback("  " + callback_link("u", "portal-userauthcookie", "C2") + "\r\n",
                                &r, &err));
    CHECK_EQ(r.field, std::string("portal-userauthcookie"));
    // Cloud Authentication Service.
    REQUIRE(
        parse_saml_callback("globalprotectcallback:cas-as=1&un=al%40x&token=ey.J0-_", &r, &err));
    CHECK_EQ(r.username, std::string("al@x"));
    CHECK_EQ(r.field, std::string("token"));
    CHECK_EQ(r.value, std::string("ey.J0-_"));
    REQUIRE(
        parse_saml_callback("globalprotectcallback:/cas-as%3D1%26un%3Du%26token%3Dt", &r, &err));
    CHECK_EQ(r.value, std::string("t"));

    const std::vector<std::string> bad = {
        "https://example.com/",
        "globalprotectcallback:",
        "globalprotectcallback:!!!",
        "globalprotectcallback:cas-as=1&un=only",
        "globalprotectcallback:" + base64_encode("<saml-auth-status>-1</saml-auth-status>"),
        "globalprotectcallback:" + base64_encode("<saml-auth-status>1</saml-auth-status>"),
        callback_link("u", "prelogin-cookie", "empty"),
        callback_link("u\r\nX: y", "prelogin-cookie", "c")};
    for (const auto& link : bad) {
        err.clear();
        CHECK(!parse_saml_callback(link, &r, &err));
        CHECK(!err.empty());
        CHECK(err.find(link) == std::string::npos);  // the link is not quoted back
    }
}

TEST(protocol, reads_a_sign_in_result_from_headers_or_page) {
    SamlResult r;
    std::string err;
    REQUIRE(saml_result_from_headers({{"saml-auth-status", "1"},
                                      {"saml-username", "al@x"},
                                      {"prelogin-cookie", "C<1>&"},
                                      {"portal-userauthcookie", "empty"}},
                                     &r, &err));
    CHECK_EQ(r.field, std::string("prelogin-cookie"));
    CHECK_EQ(r.value, std::string("C<1>&"));
    // Round trip through the link the client takes.
    SamlResult again;
    REQUIRE(parse_saml_callback(saml_callback_link(r), &again, &err));
    CHECK_EQ(again.username, r.username);
    CHECK_EQ(again.field, r.field);
    CHECK_EQ(again.value, r.value);

    REQUIRE(saml_result_from_page(
        "<html><!-- <saml-auth-status>1</saml-auth-status><saml-username>u</saml-username>"
        "<prelogin-cookie>empty</prelogin-cookie><portal-userauthcookie>p</portal-userauthcookie>"
        " --></html>",
        &r, &err));
    CHECK_EQ(r.field, std::string("portal-userauthcookie"));
    CHECK(!saml_result_from_page("<html>Please sign in</html>", &r, &err));
    CHECK(!saml_result_from_headers(
        {{"saml-auth-status", "-1"}, {"saml-username", "u"}, {"prelogin-cookie", "c"}}, &r, &err));
    CHECK(!saml_result_from_headers({{"saml-auth-status", "1"}, {"saml-username", "u"}}, &r, &err));
}

TEST(protocol, same_server_means_the_same_https_host_and_port) {
    CHECK(same_server("https://vpn.example.com/SAML20/SP/ACS", "https://VPN.example.com"));
    CHECK(same_server("https://vpn.example.com:443/x", "https://vpn.example.com"));
    CHECK(same_server("https://[fd00::1]:8443/", "https://[fd00::1]:8443"));
    for (const char* other :
         {"http://vpn.example.com/", "https://vpn.example.com:444/", "https://evil.example.com/",
          "https://vpn.example.com.evil.example/", "https://vpn.example.com@evil.example/",
          "https://evil.example/?u=https://vpn.example.com/", "data:text/html,x", ""}) {
        CHECK(!same_server(other, "https://vpn.example.com"));
    }
}

int main() {
    return gp::test::Registry::instance().run_all();
}
