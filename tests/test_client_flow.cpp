// Tests for Wave H: the end-to-end client orchestrator (ClientFlow), the
// credential readers, and gpclient CLI parsing. Portal and gateway traffic goes
// to a fake GlobalProtect server on loopback; the tunnel step uses a fake
// transport.
#include <gp/client_flow.h>
#include <gp/trace.h>
#include <gp/tunnel_client.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <thread>
#include <vector>

#include "gp_test_server.h"
#include "net_test_util.h"
#include "test_framework.h"

using gp::SecurityOptions;
using namespace gp::client;
using gp::test::callback_link;
using gp::test::FakeGlobalProtect;
namespace tunnel = gp::tunnel;

namespace {

// What the fake backend saw; outlives the flow that owns the transport.
struct TunnelRecord {
    std::string endpoint;
    std::string cookie;
    std::string metadata_xml;
    bool refuse = false;
    std::atomic<bool> up{true};  // cleared to drop the tunnel
    int connects = 0;
    int disconnects = 0;
};

class FakeTransport : public tunnel::TunnelTransport {
   public:
    explicit FakeTransport(std::shared_ptr<TunnelRecord> record) : record_(std::move(record)) {}
    bool connect(const tunnel::TunnelConfig& cfg, const std::string& session_cookie, CertCallback,
                 std::string* err) override {
        ++record_->connects;
        record_->endpoint = cfg.endpoint_url;
        record_->cookie = session_cookie;
        if (record_->refuse && err)
            *err = "handshake failed";
        connected_ = !record_->refuse;
        return connected_;
    }
    void disconnect() override {
        ++record_->disconnects;
        connected_ = false;
    }
    bool connected() const override { return connected_ && record_->up; }
    std::string session_metadata_xml() const override { return record_->metadata_xml; }

   private:
    std::shared_ptr<TunnelRecord> record_;
    bool connected_ = false;
};

ClientFlow::TransportFactory backend(std::shared_ptr<TunnelRecord> record) {
    return [record]() -> std::unique_ptr<tunnel::TunnelTransport> {
        return std::make_unique<FakeTransport>(record);
    };
}

// A directory for one cookie jar, removed afterwards.
struct TempDir {
    std::string path;
    TempDir() {
        char tmpl[] = "/tmp/gp_flow_XXXXXX";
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

ClientConfig make_cfg(const FakeGlobalProtect& server, const TempDir& dir) {
    ClientConfig cfg;
    cfg.gateway.gateway_host = server.address();
    cfg.gateway.base_url = server.base_url();
    cfg.cookie_dir = dir.path + "/jar";
    cfg.check_interval_s = 1;
    cfg.want_tunnel = false;
    cfg.security.callback_timeout = std::chrono::seconds(5);
    return cfg;
}

std::unique_ptr<ClientFlow> flow_for(const ClientConfig& cfg) {
    std::string err;
    auto flow = ClientFlow::create(cfg, &err);
    REQUIRE(flow != nullptr);
    return flow;
}

bool parse_args(const std::vector<std::string>& args, ClientConfig& out,
                std::string* err = nullptr) {
    std::vector<char*> ptrs;
    for (const auto& a : args)
        ptrs.push_back(const_cast<char*>(a.c_str()));
    return parse_gpclient_args(static_cast<int>(ptrs.size()), ptrs.data(), out, err);
}

// POST `payload` to the callback URL, as a sign-in link handler would.
bool post_to_callback(const std::string& url, const std::string& payload) {
    const size_t colon = url.rfind(':');
    const size_t slash = url.find('/', colon);
    const auto port = static_cast<uint16_t>(std::atoi(url.c_str() + colon + 1));
    const std::string reply =
        gp::testnet::http_roundtrip("127.0.0.1", port, "POST", url.substr(slash), payload);
    return gp::testnet::status_of(reply).find("200") != std::string::npos;
}

// A browser that signs in at once and delivers `link`.
ClientFlow::SignInHook browser(const std::string& link, int* sign_ins = nullptr) {
    return [link, sign_ins](const ClientFlow::SignInPage& page) {
        if (sign_ins)
            ++*sign_ins;
        CHECK(post_to_callback(page.callback_url, link));
    };
}

std::string good_link() {
    return callback_link("alice", "prelogin-cookie", FakeGlobalProtect::kPreloginCookie);
}

bool wait_until(const std::function<bool()>& done) {
    for (int i = 0; i < 100 && !done(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    return done();
}

// Installs a collecting trace sink; clears it on destruction (RAII, so a
// failing REQUIRE cannot leak the sink into later tests).
struct TraceCapture {
    std::mutex mu;
    std::vector<std::string> lines;

    TraceCapture() {
        gp::trace::set_sink([this](const std::string& l) {
            std::lock_guard lk(mu);
            lines.push_back(l);
        });
    }
    ~TraceCapture() { gp::trace::set_sink(nullptr); }
    TraceCapture(const TraceCapture&) = delete;
    TraceCapture& operator=(const TraceCapture&) = delete;

    bool any_contains(const std::string& needle) {
        std::lock_guard lk(mu);
        for (const auto& l : lines)
            if (l.find(needle) != std::string::npos)
                return true;
        return false;
    }
};

}  // namespace

// ---------------------------------------------------------------------------
// Credential readers (H-3: secrets from streams/files, never argv)
// ---------------------------------------------------------------------------

TEST(clientflow, read_credentials_valid) {
    std::istringstream iss("alice\nsecret123\n");
    Credentials c;
    std::string err;
    CHECK(read_credentials(iss, &c, &err));
    CHECK_EQ(c.username, std::string("alice"));
    CHECK_EQ(c.password, std::string("secret123"));
}

TEST(clientflow, read_credentials_missing_password_line) {
    std::istringstream iss("alice\n");
    Credentials c;
    std::string err;
    CHECK(!read_credentials(iss, &c, &err));
    CHECK(err.find("password") != std::string::npos);
}

TEST(clientflow, read_credentials_empty_username) {
    std::istringstream iss("\nsecret\n");
    Credentials c;
    std::string err;
    CHECK(!read_credentials(iss, &c, &err));
    CHECK(err.find("username") != std::string::npos);
}

TEST(clientflow, read_credentials_rejects_control_chars) {
    std::istringstream iss("al\x01ice\nsecret\n");
    Credentials c;
    std::string err;
    CHECK(!read_credentials(iss, &c, &err));
    CHECK(err.find("control") != std::string::npos);
}

TEST(clientflow, password_keeps_surrounding_whitespace) {
    std::istringstream iss("alice\r\n \tpass word \r\n");
    Credentials c;
    std::string err;
    CHECK(read_credentials(iss, &c, &err));
    CHECK_EQ(c.username, std::string("alice"));
    CHECK_EQ(c.password, std::string(" \tpass word "));
}

TEST(clientflow, credentials_file_must_be_owner_only) {
    const std::string path = "/tmp/gp_flow_creds." + std::to_string(::getpid());
    FILE* f = std::fopen(path.c_str(), "w");
    REQUIRE(f != nullptr);
    std::fputs("alice\nsecret\n", f);
    std::fclose(f);
    ClientConfig cfg;
    cfg.credentials_file = path;
    Credentials c;
    std::string err;
    for (mode_t mode : {0640, 0604, 0660, 0620}) {
        REQUIRE(::chmod(path.c_str(), mode) == 0);
        CHECK(!read_direct_credentials(cfg, &c, &err));
        CHECK(err.find("permissions") != std::string::npos);
    }
    REQUIRE(::chmod(path.c_str(), 0600) == 0);
    CHECK(read_direct_credentials(cfg, &c, &err));
    CHECK_EQ(c.password, std::string("secret"));
    ::unlink(path.c_str());
}

// ---------------------------------------------------------------------------
// gpclient CLI parsing
// ---------------------------------------------------------------------------

TEST(clientflow, args_valid_direct) {
    ClientConfig cfg;
    std::string err;
    CHECK(parse_args(
        {"gpclient", "--gateway", "gw.example.com", "--user", "alice", "--password-on-stdin"}, cfg,
        &err));
    CHECK_EQ(cfg.gateway.gateway_host, std::string("gw.example.com"));
    CHECK_EQ(cfg.gateway.base_url, std::string("https://gw.example.com"));
    CHECK_EQ(cfg.username, std::string("alice"));
    CHECK(cfg.password_on_stdin);
    CHECK(!cfg.browser_auth);
}

TEST(clientflow, args_valid_browser) {
    ClientConfig cfg;
    CHECK(parse_args({"gpclient", "--gateway", "h.example.com", "--browser-auth"}, cfg));
    CHECK(cfg.browser_auth);
}

TEST(clientflow, args_missing_gateway) {
    ClientConfig cfg;
    std::string err;
    CHECK(!parse_args({"gpclient", "--user", "a", "--password-on-stdin"}, cfg, &err));
    CHECK(err.find("--gateway") != std::string::npos);
    CHECK(err.find("--portal") != std::string::npos);
}

TEST(clientflow, args_mutually_exclusive_password_sources) {
    ClientConfig cfg;
    std::string err;
    CHECK(!parse_args({"gpclient", "--gateway", "h", "--user", "a", "--password-on-stdin",
                       "--credentials-file", "/tmp/x"},
                      cfg, &err));
    CHECK(err.find("mutually exclusive") != std::string::npos);
}

TEST(clientflow, args_direct_requires_password_source) {
    ClientConfig cfg;
    std::string err;
    CHECK(!parse_args({"gpclient", "--gateway", "h", "--user", "a"}, cfg, &err));
    CHECK(err.find("password") != std::string::npos);
}

TEST(clientflow, args_stdin_requires_user) {
    ClientConfig cfg;
    std::string err;
    CHECK(!parse_args({"gpclient", "--gateway", "h", "--password-on-stdin"}, cfg, &err));
    CHECK(err.find("--user") != std::string::npos);
}

TEST(clientflow, args_credentials_file_needs_no_user) {
    ClientConfig cfg;
    CHECK(parse_args({"gpclient", "--gateway", "h", "--credentials-file", "/tmp/creds"}, cfg));
    CHECK_EQ(cfg.credentials_file, std::string("/tmp/creds"));
}

TEST(clientflow, args_security_switches_passthrough) {
    ClientConfig cfg;
    CHECK(parse_args(
        {"gpclient", "--gateway", "h", "--browser-auth", "--pin-cert", "aa:bb", "--check-crl"},
        cfg));
    REQUIRE(cfg.security.pinned_gateway_cert_sha256.has_value());
    CHECK_EQ(*cfg.security.pinned_gateway_cert_sha256, std::string("aa:bb"));
    CHECK(cfg.security.check_crl);
}

TEST(clientflow, args_numbers_are_not_truncated) {
    for (const char* bad : {"4294967296", "2147483648", "99999999999999999999", "-1", " 5", "5x"}) {
        for (const char* flag : {"--check-interval-s", "--posture-timeout-ms"}) {
            ClientConfig cfg;
            std::string err;
            CHECK(!parse_args({"gpclient", "--gateway", "h", "--browser-auth", flag, bad}, cfg,
                              &err));
        }
    }
}

TEST(clientflow, args_unknown_arguments_are_rejected_without_echoing_values) {
    for (const char* bad : {"--check-clr", "--pin-cer", "--no-tunel", "-x"}) {
        ClientConfig cfg;
        std::string err;
        CHECK(!parse_args({"gpclient", "--gateway", "h", "--browser-auth", bad}, cfg, &err));
        CHECK(err.find(bad) != std::string::npos);
    }
    for (const char* secret : {"--password=hunter22", "hunter22"}) {
        ClientConfig cfg;
        std::string err;
        CHECK(!parse_args({"gpclient", "--gateway", "h", "--browser-auth", secret}, cfg, &err));
        CHECK(err.find("hunter22") == std::string::npos);
    }
    ClientConfig cfg;
    std::string err;
    CHECK(parse_args({"gpclient", "--gateway", "h", "--browser-auth", "--verbose",
                      "--max-http-response", "10", "--ignore-tls-errors"},
                     cfg, &err));
}

TEST(clientflow, args_invalid_interval) {
    ClientConfig cfg;
    std::string err;
    CHECK(!parse_args({"gpclient", "--gateway", "h", "--browser-auth", "--check-interval-s", "0"},
                      cfg, &err));
    CHECK(!err.empty());
}

TEST(clientflow, args_portal) {
    ClientConfig cfg;
    std::string err;
    CHECK(parse_args({"gpclient", "--portal", "vpn.example.com", "--portal-gateway", "East",
                      "--browser-auth", "--extend-interval-s", "60"},
                     cfg, &err));
    CHECK(cfg.use_portal);
    CHECK_EQ(cfg.gateway.gateway_host, std::string("vpn.example.com"));
    CHECK_EQ(cfg.gateway.base_url, std::string("https://vpn.example.com"));
    CHECK_EQ(cfg.portal_gateway, std::string("East"));
    CHECK_EQ(cfg.check_interval_s, 60);  // the old option name still works

    ClientConfig both;
    CHECK(
        !parse_args({"gpclient", "--portal", "a", "--gateway", "b", "--browser-auth"}, both, &err));
    CHECK(err.find("exactly one") != std::string::npos);
    ClientConfig stray;
    CHECK(!parse_args({"gpclient", "--gateway", "b", "--portal-gateway", "x", "--browser-auth"},
                      stray, &err));
    CHECK(err.find("--portal-gateway") != std::string::npos);
}

TEST(clientflow, args_default_origin_follows_the_server_finally_named) {
    ClientConfig cfg;
    CHECK(parse_args({"gpclient", "--gateway", "a", "--gateway", "b", "--browser-auth"}, cfg));
    CHECK_EQ(cfg.gateway.base_url, std::string("https://b"));
    ClientConfig first;
    CHECK(parse_args({"gpclient", "--base-url", "https://x", "--gateway", "b", "--browser-auth"},
                     first));
    CHECK_EQ(first.gateway.base_url, std::string("https://x"));
}

TEST(clientflow, args_tunnel_backend) {
    ClientConfig cfg;
    std::string err;
    CHECK(parse_args({"gpclient", "--gateway", "h", "--browser-auth", "--tunnel", "nm",
                      "--tunnel-proto", "ssl", "--vpnc-script", "/s", "--interface", "vpn0"},
                     cfg, &err));
    CHECK(cfg.tunnel_backend == gp::tunnel::Backend::NetworkManager);
    CHECK_EQ(cfg.tunnel_cfg.proto, std::string("ssl"));
    CHECK_EQ(cfg.backend_options.vpnc_script, std::string("/s"));
    CHECK_EQ(cfg.backend_options.interface_name, std::string("vpn0"));
    for (const auto& [flag, value] : std::vector<std::pair<std::string, std::string>>{
             {"--tunnel", "wireguard"}, {"--tunnel-proto", "dtls"}}) {
        ClientConfig bad;
        CHECK(
            !parse_args({"gpclient", "--gateway", "h", "--browser-auth", flag, value}, bad, &err));
        CHECK(err.find(flag) != std::string::npos);
    }
}

TEST(clientflow, args_login_window) {
    ClientConfig cfg;
    std::string err;
    CHECK(parse_args({"gpclient", "--portal", "p", "--embedded-login", "--remember-login"}, cfg,
                     &err));
    CHECK(cfg.browser_auth);
    CHECK_EQ(cfg.login_window, std::string("gpc-login"));
    CHECK(cfg.remember_login);
    ClientConfig other;
    CHECK(parse_args({"gpclient", "--portal", "p", "--login-window", "/x/y"}, other, &err));
    CHECK_EQ(other.login_window, std::string("/x/y"));
    ClientConfig stray;
    CHECK(!parse_args({"gpclient", "--portal", "p", "--browser-auth", "--remember-login"}, stray,
                      &err));
    CHECK(err.find("--remember-login") != std::string::npos);
}

TEST(clientflow, args_of_the_old_protocol_are_refused) {
    for (const char* gone : {"--callback-return-path", "--callback-field"}) {
        ClientConfig cfg;
        std::string err;
        CHECK(!parse_args({"gpclient", "--gateway", "h", "--browser-auth", gone, "x"}, cfg, &err));
        CHECK(err.find(gone) != std::string::npos);
    }
}

// ---------------------------------------------------------------------------
// Password sign-in
// ---------------------------------------------------------------------------

TEST(clientflow, gateway_flow_end_to_end) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.want_tunnel = true;
    auto record = std::make_shared<TunnelRecord>();
    record->metadata_xml =
        "<tunnel-info><user user-expires=\"2030-01-01T00:00:00Z\">alice</user></tunnel-info>";

    auto flow = flow_for(cfg);
    std::string err;
    REQUIRE(flow->run_direct({"alice", "secret123"}, backend(record), &err));
    CHECK_EQ(server.count("/ssl-vpn/prelogin.esp"), 1);
    CHECK_EQ(server.count("/global-protect/prelogin.esp"), 0);
    CHECK_EQ(server.count("/ssl-vpn/login.esp"), 1);

    // The tunnel gets the endpoint and the cookie libopenconnect understands.
    CHECK_EQ(flow->tunnel_endpoint(), server.base_url() + "/ssl-tunnel-connect.sslvpn");
    CHECK_EQ(record->endpoint, flow->tunnel_endpoint());
    CHECK(record->cookie.find("authcookie=" + std::string(FakeGlobalProtect::kAuthCookie) +
                              "&portal=Portal-1&user=alice&") == 0);
    CHECK_EQ(flow->gateway_name(), server.address());
    CHECK_EQ(flow->tunnel_settings().ip_address, std::string("10.9.8.7"));
    REQUIRE(flow->metadata() != nullptr);
    CHECK_EQ(flow->metadata()->user, std::string("alice"));

    // The session is checked on its interval.
    std::this_thread::sleep_for(std::chrono::milliseconds(2300));
    CHECK(flow->session_checks() >= 2);
    CHECK_EQ(flow->check_failures(), 0);

    CHECK_EQ(server.count("/ssl-vpn/logout.esp"), 0);
    flow->stop();  // joins the check thread, disconnects, logs out
    CHECK_EQ(record->disconnects, 1);
    CHECK_EQ(server.count("/ssl-vpn/logout.esp"), 1);
    flow->stop();
    flow.reset();
    CHECK_EQ(server.count("/ssl-vpn/logout.esp"), 1);
}

TEST(clientflow, portal_flow_picks_the_best_gateway_and_hands_over_the_cookie) {
    FakeGlobalProtect server;
    server.gateway_names = {"Slow", "Fast"};
    server.portal_hands_out_cookie = true;
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.use_portal = true;
    auto flow = flow_for(cfg);
    std::string err;
    REQUIRE(flow->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK_EQ(server.count("/global-protect/prelogin.esp"), 1);
    CHECK_EQ(server.count("/global-protect/getconfig.esp"), 1);
    CHECK_EQ(server.count("/ssl-vpn/prelogin.esp"), 0);  // the cookie goes straight in
    const auto login = server.last("/ssl-vpn/login.esp");
    CHECK_EQ(login.field("portal-userauthcookie"), std::string(FakeGlobalProtect::kPortalCookie));
    CHECK_EQ(login.field("passwd"), std::string("secret123"));
    CHECK_EQ(server.last("/ssl-vpn/getconfig.esp").field("app-version"), std::string("6.2.1-9"));
    CHECK_EQ(flow->gateway_name(), server.address());
    flow->stop();
    CHECK_EQ(server.count("/ssl-vpn/logout.esp"), 1);
}

TEST(clientflow, portal_flow_unknown_gateway_name_lists_the_choices) {
    FakeGlobalProtect server;
    server.gateway_names = {"East", "West"};
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.use_portal = true;
    cfg.portal_gateway = "North";
    auto flow = flow_for(cfg);
    std::string err;
    CHECK(!flow->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK(err.find("North") != std::string::npos);
    CHECK(err.find("East") != std::string::npos);
    CHECK(err.find("West") != std::string::npos);
    CHECK_EQ(server.count("/ssl-vpn/login.esp"), 0);

    cfg.portal_gateway = "west";
    auto named = flow_for(cfg);
    CHECK(named->run_direct({"alice", "secret123"}, nullptr, &err));
}

TEST(clientflow, second_factor_is_asked_for_and_answered) {
    FakeGlobalProtect server;
    server.gateway_challenge = "js";
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    std::vector<std::string> prompts;
    cfg.ask = [&](const std::string& prompt) {
        prompts.push_back(prompt);
        return std::optional<std::string>(server.otp);
    };
    auto flow = flow_for(cfg);
    std::string err;
    REQUIRE(flow->run_direct({"alice", "secret123"}, nullptr, &err));
    REQUIRE(prompts.size() == 1);
    CHECK_EQ(prompts[0], std::string("Enter the \"code\""));
    CHECK_EQ(server.count("/ssl-vpn/login.esp"), 2);
    CHECK_EQ(server.last("/ssl-vpn/login.esp").field("inputStr"), std::string("gateway-step"));
    CHECK_EQ(server.last("/ssl-vpn/login.esp").field("passwd"), server.otp);
}

TEST(clientflow, second_factor_failures_are_explained) {
    FakeGlobalProtect server;
    server.gateway_challenge = "xml";
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    std::string err;

    CHECK(!flow_for(cfg)->run_direct({"alice", "secret123"}, nullptr, &err));  // nobody to ask
    CHECK(err.find("Enter the code & press OK") != std::string::npos);

    cfg.ask = [](const std::string&) { return std::optional<std::string>(); };
    CHECK(!flow_for(cfg)->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK(err.find("no answer") != std::string::npos);

    cfg.ask = [](const std::string&) { return std::optional<std::string>("000000"); };
    CHECK(!flow_for(cfg)->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK(err.find("invalid username or password") != std::string::npos);
    CHECK(err.find("000000") == std::string::npos);
}

TEST(clientflow, portal_one_time_code_is_not_replayed_to_the_gateway) {
    FakeGlobalProtect server;
    server.portal_challenge = "html";
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.use_portal = true;
    cfg.ask = [&](const std::string&) { return std::optional<std::string>(server.otp); };
    auto flow = flow_for(cfg);
    std::string err;
    REQUIRE(flow->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK_EQ(server.count("/ssl-vpn/prelogin.esp"), 1);  // asked how to sign in
    const auto login = server.last("/ssl-vpn/login.esp");
    CHECK_EQ(login.field("passwd"), std::string("secret123"));
    CHECK(!login.has("inputStr"));
}

TEST(clientflow, a_new_run_does_not_carry_on_an_old_http_session) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.use_portal = true;
    std::string err;
    // Fails after the portal has set its session cookie.
    CHECK(!flow_for(cfg)->run_direct({"alice", "wrong-pass"}, nullptr, &err));
    CHECK(server.last("/global-protect/getconfig.esp").headers.count("cookie") == 1);
    auto flow = flow_for(cfg);
    CHECK(flow->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK(server.last("/global-protect/prelogin.esp").headers.count("cookie") == 0);
    flow->stop();  // logging out leaves no cookies on disk
    FILE* jar = std::fopen((cfg.cookie_dir + "/cookies.txt").c_str(), "r");
    REQUIRE(jar != nullptr);
    CHECK(std::fgetc(jar) == EOF);
    std::fclose(jar);
}

TEST(clientflow, wrong_password_is_reported_without_leaking_it) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    auto flow = flow_for(make_cfg(server, dir));
    std::string err;
    CHECK(!flow->run_direct({"alice", "wrong-pass"}, nullptr, &err));
    CHECK(err.find("invalid username or password") != std::string::npos);
    CHECK(err.find("wrong-pass") == std::string::npos);
    CHECK_EQ(server.count("/ssl-vpn/login.esp"), 1);  // no automatic retry
    CHECK_EQ(server.count("/ssl-vpn/getconfig.esp"), 0);
}

TEST(clientflow, saml_server_needs_browser_auth) {
    FakeGlobalProtect server;
    server.gateway_saml = "REDIRECT";
    REQUIRE(server.start());
    TempDir dir;
    auto flow = flow_for(make_cfg(server, dir));
    std::string err;
    CHECK(!flow->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK(err.find("--browser-auth") != std::string::npos);
    CHECK_EQ(server.count("/ssl-vpn/login.esp"), 0);  // the password stayed here
}

// ---------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------

TEST(clientflow, expired_session_stops_checks_and_is_reported) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    auto flow = flow_for(make_cfg(server, dir));
    std::string err;
    REQUIRE(flow->run_direct({"alice", "secret123"}, nullptr, &err));
    server.expire_session = true;
    CHECK(wait_until([&] { return flow->session_expired(); }));
    CHECK_EQ(flow->check_failures(), 1);
    CHECK(flow->last_check_error().find("expired") != std::string::npos);
    flow->stop();
    CHECK_EQ(server.count("/ssl-vpn/logout.esp"), 0);  // nothing left to log out of
}

TEST(clientflow, failed_checks_are_reported_and_retried) {
    FakeGlobalProtect server;
    server.hip_needed = true;
    REQUIRE(server.start());
    TempDir dir;
    server.fail_checks = true;
    auto flow = flow_for(make_cfg(server, dir));
    std::string err;
    REQUIRE(flow->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK(wait_until([&] { return flow->check_failures() >= 1; }));
    CHECK(!flow->session_expired());
    CHECK(!flow->hip_report_needed());
    server.fail_checks = false;
    CHECK(wait_until([&] { return flow->session_checks() >= 1; }));
    CHECK(flow->hip_report_needed());
}

TEST(clientflow, a_tunnel_that_goes_down_is_reported) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.want_tunnel = true;
    cfg.check_interval_s = 300;  // noticed long before the next session check
    auto record = std::make_shared<TunnelRecord>();
    auto flow = flow_for(cfg);
    std::string err;
    REQUIRE(flow->run_direct({"alice", "secret123"}, backend(record), &err));
    std::this_thread::sleep_for(std::chrono::milliseconds(1200));
    CHECK(!flow->tunnel_lost());
    record->up = false;
    CHECK(wait_until([&] { return flow->tunnel_lost(); }));
    CHECK(!flow->session_expired());
    flow->stop();
    CHECK_EQ(server.count("/ssl-vpn/logout.esp"), 1);
    // A lost tunnel does not stand in the way of connecting again.
    record->up = true;
    CHECK(flow->run_direct({"alice", "secret123"}, backend(record), &err));
    CHECK(!flow->tunnel_lost());
}

TEST(clientflow, a_session_that_cannot_be_used_is_logged_out) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    std::string err;

    server.fail_getconfig = true;
    CHECK(!flow_for(cfg)->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK(err.find("No IP pool left") != std::string::npos);
    CHECK_EQ(server.count("/ssl-vpn/logout.esp"), 1);

    server.fail_getconfig = false;
    cfg.want_tunnel = true;
    auto record = std::make_shared<TunnelRecord>();
    record->refuse = true;
    auto flow = flow_for(cfg);
    CHECK(!flow->run_direct({"alice", "secret123"}, backend(record), &err));
    CHECK(err.find("handshake failed") != std::string::npos);
    CHECK_EQ(server.count("/ssl-vpn/logout.esp"), 2);
    flow.reset();
    CHECK_EQ(server.count("/ssl-vpn/logout.esp"), 2);
}

TEST(clientflow, posture_failure_aborts_before_any_gateway_traffic) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.posture_check.program = "/bin/false";  // always exits 1
    std::string err;
    CHECK(!flow_for(cfg)->run_direct({"alice", "x"}, nullptr, &err));
    CHECK(err.find("posture") != std::string::npos);
    CHECK_EQ(server.total(), 0);  // fail closed: nothing reached the gateway
}

TEST(clientflow, missing_tunnel_backend_reports_clearly) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.want_tunnel = true;
    std::string err;
    CHECK(!flow_for(cfg)->run_direct(
        {"alice", "x"}, [] { return std::unique_ptr<tunnel::TunnelTransport>(nullptr); }, &err));
    CHECK(err.find("--no-tunnel") != std::string::npos);
    CHECK_EQ(server.total(), 0);  // no credentials for a session that cannot start
}

TEST(clientflow, can_reconnect_after_stop_and_refuses_a_second_session) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.check_interval_s = 300;
    auto flow = flow_for(cfg);
    std::string err;
    CHECK(flow->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK(!flow->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK(err.find("already active") != std::string::npos);
    CHECK(flow->metadata() == nullptr);  // no tunnel client was created
    const auto t0 = std::chrono::steady_clock::now();
    flow->stop();  // must not sleep out the check interval
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5));
    CHECK(flow->run_direct({"alice", "secret123"}, nullptr, &err));
    flow.reset();  // destroying a reconnected flow must not abort
    CHECK_EQ(server.count("/ssl-vpn/logout.esp"), 2);
}

TEST(clientflow, metadata_stays_readable_after_stop) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.want_tunnel = true;
    auto record = std::make_shared<TunnelRecord>();
    record->metadata_xml = "<tunnel-info><user>alice</user></tunnel-info>";
    auto flow = flow_for(cfg);
    std::string err;
    CHECK(flow->run_direct({"alice", "secret123"}, backend(record), &err));
    flow->stop();
    REQUIRE(flow->metadata() != nullptr);
    CHECK_EQ(flow->metadata()->user, std::string("alice"));
    CHECK(!flow->tunnel_endpoint().empty());
}

// ---------------------------------------------------------------------------
// Browser (SAML) sign-in
// ---------------------------------------------------------------------------

TEST(clientflow, browser_sign_in_delivered_to_the_callback_listener) {
    FakeGlobalProtect server;
    server.gateway_saml = "REDIRECT";
    REQUIRE(server.start());
    TempDir dir;
    auto flow = flow_for(make_cfg(server, dir));
    std::string err;
    std::string location;
    REQUIRE(flow->run_browser_auth(
        nullptr,
        [&](const ClientFlow::SignInPage& page) {
            CHECK(page.default_browser);
            CHECK(page.callback_url.rfind("http://127.0.0.1:", 0) == 0);
            // The one-shot page sends the browser to the identity provider.
            const size_t colon = page.auth_page_url.rfind(':');
            const size_t slash = page.auth_page_url.find('/', colon);
            location = gp::testnet::http_roundtrip(
                "127.0.0.1",
                static_cast<uint16_t>(std::atoi(page.auth_page_url.c_str() + colon + 1)), "GET",
                page.auth_page_url.substr(slash));
            CHECK(post_to_callback(page.callback_url, good_link()));
        },
        &err));
    CHECK(location.find("Location: https://idp.example.com/sso?SAMLRequest=abc") !=
          std::string::npos);
    const auto login = server.last("/ssl-vpn/login.esp");
    CHECK_EQ(login.field("user"), std::string("alice"));
    CHECK_EQ(login.field("prelogin-cookie"), std::string(FakeGlobalProtect::kPreloginCookie));
    CHECK(!login.has("passwd"));
    CHECK_EQ(server.last("/ssl-vpn/prelogin.esp").field("default-browser"), std::string("4"));
}

TEST(clientflow, browser_sign_in_pasted_by_the_user) {
    FakeGlobalProtect server;
    server.gateway_saml = "POST";
    server.default_browser = false;
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    std::optional<std::string> pasted;
    cfg.poll_sign_in_link = [&pasted] {
        auto link = pasted;
        pasted.reset();
        return link;
    };
    auto flow = flow_for(cfg);
    std::string err;
    std::string served;
    bool default_browser = true;
    REQUIRE(flow->run_browser_auth(
        nullptr,
        [&](const ClientFlow::SignInPage& page) {
            default_browser = page.default_browser;
            const size_t colon = page.auth_page_url.rfind(':');
            const size_t slash = page.auth_page_url.find('/', colon);
            served = gp::testnet::http_roundtrip(
                "127.0.0.1",
                static_cast<uint16_t>(std::atoi(page.auth_page_url.c_str() + colon + 1)), "GET",
                page.auth_page_url.substr(slash));
            pasted = good_link();
        },
        &err));
    CHECK(!default_browser);
    // The POST binding: our own page, submitting the gateway's fields.
    CHECK(served.find("action=\"https://idp.example.com/sso/post\"") != std::string::npos);
    CHECK(served.find("name=\"RelayState\" value=\"r&amp;1\"") != std::string::npos);
}

TEST(clientflow, browser_portal_cookie_spares_a_second_sign_in) {
    FakeGlobalProtect server;
    server.portal_saml = "REDIRECT";
    server.gateway_saml = "REDIRECT";
    server.portal_hands_out_cookie = true;
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.use_portal = true;
    auto flow = flow_for(cfg);
    std::string err;
    int sign_ins = 0;
    REQUIRE(flow->run_browser_auth(nullptr, browser(good_link(), &sign_ins), &err));
    CHECK_EQ(sign_ins, 1);
    CHECK_EQ(server.count("/ssl-vpn/prelogin.esp"), 0);
    const auto login = server.last("/ssl-vpn/login.esp");
    CHECK_EQ(login.field("portal-userauthcookie"), std::string(FakeGlobalProtect::kPortalCookie));
    CHECK(!login.has("passwd"));
}

TEST(clientflow, browser_gateway_sign_in_when_the_portal_cookie_is_not_enough) {
    for (const bool hands_out : {false, true}) {
        FakeGlobalProtect server;
        server.portal_saml = "REDIRECT";
        server.gateway_saml = "REDIRECT";
        server.portal_hands_out_cookie = hands_out;
        server.gateway_refuses_portal_cookie = true;
        REQUIRE(server.start());
        TempDir dir;
        ClientConfig cfg = make_cfg(server, dir);
        cfg.use_portal = true;
        auto flow = flow_for(cfg);
        std::string err;
        int sign_ins = 0;
        REQUIRE(flow->run_browser_auth(nullptr, browser(good_link(), &sign_ins), &err));
        CHECK_EQ(sign_ins, 2);
        CHECK_EQ(server.count("/ssl-vpn/prelogin.esp"), 1);
        CHECK_EQ(server.count("/ssl-vpn/login.esp"), hands_out ? 2 : 1);
    }
}

TEST(clientflow, browser_auth_against_a_password_server_is_explained) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    auto flow = flow_for(make_cfg(server, dir));
    std::string err;
    CHECK(!flow->run_browser_auth(nullptr, nullptr, &err));
    CHECK(err.find("--password-on-stdin") != std::string::npos);
}

TEST(clientflow, browser_auth_rejects_payload_without_marker) {
    FakeGlobalProtect server;
    server.gateway_saml = "REDIRECT";
    REQUIRE(server.start());
    TempDir dir;
    auto flow = flow_for(make_cfg(server, dir));
    std::string err;
    CHECK(!flow->run_browser_auth(nullptr, browser("attacker-injected-junk"), &err));
    CHECK(err.find("globalprotectcallback") != std::string::npos);
    CHECK(err.find("attacker-injected-junk") == std::string::npos);
    // No login traffic happened at all.
    CHECK_EQ(server.count("/ssl-vpn/login.esp"), 0);
}

TEST(clientflow, browser_auth_honours_the_redirect_allowlist) {
    for (const char* method : {"REDIRECT", "POST"}) {
        FakeGlobalProtect server;
        server.gateway_saml = method;
        REQUIRE(server.start());
        TempDir dir;
        ClientConfig cfg = make_cfg(server, dir);
        cfg.security.allowed_redirect_hosts = {"login.example.org"};
        auto flow = flow_for(cfg);
        std::string err;
        bool shown = false;
        CHECK(!flow->run_browser_auth(
            nullptr, [&](const ClientFlow::SignInPage&) { shown = true; }, &err));
        CHECK(!shown);
        CHECK(err.find("--allow-redirect-host") != std::string::npos);
        CHECK(err.find("SAMLRequest=abc") == std::string::npos);
    }
}

// A login window standing in for gpc-login: records its arguments and URL, then
// does what `script` says.
std::string fake_window(const TempDir& dir, const std::string& script) {
    const std::string path = dir.path + "/window.sh";
    FILE* f = std::fopen(path.c_str(), "w");
    REQUIRE(f != nullptr);
    std::fprintf(f, "#!/bin/sh\necho \"$@\" > %s/args\nread url\necho \"$url\" > %s/url\n%s\n",
                 dir.path.c_str(), dir.path.c_str(), script.c_str());
    std::fclose(f);
    REQUIRE(::chmod(path.c_str(), 0700) == 0);
    return path;
}

std::string read_file(const std::string& path) {
    std::string out;
    if (FILE* f = std::fopen(path.c_str(), "r")) {
        char buf[4096];
        size_t n = 0;
        while ((n = std::fread(buf, 1, sizeof buf, f)) > 0)
            out.append(buf, n);
        std::fclose(f);
    }
    return out;
}

TEST(clientflow, login_window_delivers_the_link) {
    FakeGlobalProtect server;
    server.gateway_saml = "REDIRECT";
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.security.ca_bundle_path = "/nonexistent-ca.pem";
    cfg.remember_login = true;
    // It may print other things first; the link is taken when it appears.
    cfg.login_window =
        fake_window(dir, "echo warming up\nsleep 0.3\necho '" + good_link() + "'\nexec sleep 30");
    auto flow = flow_for(cfg);
    std::string err;
    ClientFlow::SignInPage shown;
    const auto t0 = std::chrono::steady_clock::now();
    REQUIRE(flow->run_browser_auth(
        nullptr, [&](const ClientFlow::SignInPage& page) { shown = page; }, &err));
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(8));
    CHECK(shown.window);
    CHECK_EQ(shown.server_url, server.base_url());
    CHECK_EQ(read_file(dir.path + "/url"), shown.auth_page_url + "\n");
    CHECK_EQ(read_file(dir.path + "/args"),
             "--server " + server.base_url() + " --ca-bundle /nonexistent-ca.pem --remember\n");
    CHECK_EQ(server.last("/ssl-vpn/login.esp").field("prelogin-cookie"),
             std::string(FakeGlobalProtect::kPreloginCookie));
}

TEST(clientflow, closing_or_losing_the_login_window_cancels) {
    for (const auto& [script, message] :
         std::vector<std::pair<std::string, std::string>>{{"exit 2", "window was closed"},
                                                          {"exit 1", "window failed (exit 1)"},
                                                          {"kill -9 $$", "window failed"},
                                                          {"echo hello; exit 0", "exit 0"}}) {
        FakeGlobalProtect server;
        server.gateway_saml = "REDIRECT";
        REQUIRE(server.start());
        TempDir dir;
        ClientConfig cfg = make_cfg(server, dir);
        cfg.login_window = fake_window(dir, script);
        std::string err;
        CHECK(!flow_for(cfg)->run_browser_auth(nullptr, nullptr, &err));
        CHECK(err.find(message) != std::string::npos);
        CHECK_EQ(server.count("/ssl-vpn/login.esp"), 0);
    }
    FakeGlobalProtect server;
    server.gateway_saml = "REDIRECT";
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.login_window = "/nonexistent/gpc-login";
    std::string err;
    CHECK(!flow_for(cfg)->run_browser_auth(nullptr, nullptr, &err));
    CHECK(err.find("cannot run the sign-in window") != std::string::npos);
}

// A password prompt that counts how often it is shown.
std::function<std::optional<Credentials>(const std::string&)> ask_for(const std::string& password,
                                                                      int* asked) {
    return [password, asked](const std::string&) {
        ++*asked;
        return std::optional<Credentials>(Credentials{"alice", password});
    };
}

TEST(clientflow, run_asks_the_server_then_the_user) {
    for (const bool saml : {false, true}) {
        FakeGlobalProtect server;
        server.gateway_saml = saml ? "REDIRECT" : "";
        REQUIRE(server.start());
        TempDir dir;
        ClientConfig cfg = make_cfg(server, dir);
        int asked = 0;
        cfg.ask_password = ask_for("secret123", &asked);
        cfg.embedded_view = true;
        auto flow = flow_for(cfg);
        std::string err;
        REQUIRE(flow->run(nullptr, browser(good_link()), &err));
        CHECK_EQ(asked, saml ? 0 : 1);
        CHECK_EQ(flow->user(), std::string("alice"));
        REQUIRE(flow->session_expires().has_value());
        const auto left = *flow->session_expires() - std::chrono::system_clock::now();
        CHECK(left > std::chrono::hours(23) && left <= std::chrono::hours(24));
        // A web view of its own does not ask for a default-browser sign-in.
        const auto prelogin = server.last("/ssl-vpn/prelogin.esp");
        CHECK(!prelogin.has("default-browser"));
        CHECK_EQ(prelogin.field("cas-support"), std::string("yes"));
    }
}

TEST(clientflow, run_cancels_when_the_password_is_not_given) {
    FakeGlobalProtect server;
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.ask_password = [](const std::string&) { return std::optional<Credentials>(); };
    std::string err;
    CHECK(!flow_for(cfg)->run(nullptr, nullptr, &err));
    CHECK(err.find("cancelled") != std::string::npos);
    CHECK_EQ(server.count("/ssl-vpn/login.esp"), 0);
}

TEST(clientflow, run_turns_to_saml_when_the_gateway_refuses_the_portal_password) {
    FakeGlobalProtect server;
    server.gateway_saml = "REDIRECT";
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.use_portal = true;
    int asked = 0, sign_ins = 0;
    cfg.ask_password = ask_for("secret123", &asked);
    auto flow = flow_for(cfg);
    std::string err;
    REQUIRE(flow->run(nullptr, browser(good_link(), &sign_ins), &err));
    CHECK_EQ(asked, 1);
    CHECK_EQ(sign_ins, 1);
    const auto logins = server.to("/ssl-vpn/login.esp");
    REQUIRE(logins.size() == 2);
    CHECK(logins[1].field("passwd").empty());  // not sent a second time
}

TEST(clientflow, gateway_can_be_chosen) {
    FakeGlobalProtect server;
    server.gateway_names = {"East", "West"};
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.use_portal = true;
    std::vector<std::string> offered;
    size_t suggestion = 99;
    std::optional<size_t> answer = 0;
    cfg.choose_gateway = [&](const std::vector<gp::protocol::GatewayEntry>& gateways,
                             size_t suggested) {
        offered.clear();
        for (const auto& g : gateways)
            offered.push_back(g.name);
        suggestion = suggested;
        return answer;
    };
    std::string err;
    auto flow = flow_for(cfg);
    REQUIRE(flow->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK(offered == (std::vector<std::string>{"East", "West"}));
    CHECK_EQ(suggestion, size_t{1});  // the portal ranks West best

    answer.reset();
    CHECK(!flow_for(cfg)->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK(err.find("no gateway chosen") != std::string::npos);
    CHECK_EQ(server.count("/ssl-vpn/login.esp"), 1);

    offered.clear();
    cfg.portal_gateway = "East";  // named: not asked
    CHECK(flow_for(cfg)->run_direct({"alice", "secret123"}, nullptr, &err));
    CHECK(offered.empty());
}

TEST(clientflow, interrupted_cancels_the_browser_wait) {
    FakeGlobalProtect server;
    server.gateway_saml = "REDIRECT";
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.security.callback_timeout = std::chrono::seconds(60);
    auto interrupt = std::make_shared<std::atomic<bool>>(false);
    cfg.interrupted = [interrupt] { return interrupt->load(); };
    auto flow = flow_for(cfg);
    std::string err;
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(!flow->run_browser_auth(
        nullptr, [&](const ClientFlow::SignInPage&) { interrupt->store(true); }, &err));
    CHECK(err.find("interrupted") != std::string::npos);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5));
}

TEST(clientflow, gui_program_runs_alongside_the_callback_wait) {
    FakeGlobalProtect server;
    server.gateway_saml = "REDIRECT";
    REQUIRE(server.start());
    TempDir dir;
    const std::string script = dir.path + "/gui.sh", pid_file = dir.path + "/gui.pid";
    FILE* f = std::fopen(script.c_str(), "w");
    REQUIRE(f != nullptr);
    std::fprintf(f, "#!/bin/sh\nread url\necho $$ > %s\nexec sleep 60\n", pid_file.c_str());
    std::fclose(f);
    REQUIRE(::chmod(script.c_str(), 0700) == 0);

    ClientConfig cfg = make_cfg(server, dir);
    cfg.gui_program = script;
    cfg.security.callback_timeout = std::chrono::seconds(10);
    auto flow = flow_for(cfg);
    std::string err;
    int pid = 0;
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(flow->run_browser_auth(
        nullptr,
        [&](const ClientFlow::SignInPage& page) {
            // Ready while the GUI still runs: deliver once it has started.
            for (int i = 0; i < 100 && pid == 0; ++i) {
                if (FILE* p = std::fopen(pid_file.c_str(), "r")) {
                    if (std::fscanf(p, "%d", &pid) != 1)
                        pid = 0;
                    std::fclose(p);
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            CHECK(post_to_callback(page.callback_url, good_link()));
        },
        &err));
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(8));
    REQUIRE(pid > 0);
    CHECK(::kill(pid, 0) != 0);  // the GUI was stopped once authentication ended
}

// ---------------------------------------------------------------------------
// Debug tracing (gp::trace): coverage of the process and M-3 redaction
// ---------------------------------------------------------------------------

TEST(clientflow, trace_off_by_default_and_format_joins) {
    CHECK(!gp::trace::enabled());
    gp::trace::emit("nothing goes anywhere");  // no sink: must be a safe no-op
    CHECK_EQ(gp::trace::format(std::string("one")), std::string("one"));
    CHECK_EQ(gp::trace::format("http: GET ", "/x", " -> HTTP ", 200),
             std::string("http: GET /x -> HTTP 200"));
}

TEST(clientflow, trace_covers_full_process_without_secrets) {
    FakeGlobalProtect server;
    server.portal_hands_out_cookie = true;
    REQUIRE(server.start());
    TempDir dir;
    ClientConfig cfg = make_cfg(server, dir);
    cfg.use_portal = true;
    cfg.want_tunnel = true;
    auto record = std::make_shared<TunnelRecord>();
    record->metadata_xml = "<tunnel-info><user>alice</user></tunnel-info>";
    TraceCapture tr;
    auto flow = flow_for(cfg);
    std::string err;
    REQUIRE(flow->run_direct({"traceuser", "secret123"}, backend(record), &err));
    CHECK(wait_until([&] { return flow->session_checks() >= 1; }));
    flow->stop();

    const char* needles[] = {
        "flow: direct auth for user 'traceuser'",
        "flow: prelogin",
        "http: POST /global-protect/prelogin.esp",
        "prelogin: portal asks for a password",
        "cookies: stored 'PHPSESSID'",
        "portal: 1 gateway(s) listed",
        "flow: using gateway 127.0.0.1:",
        "flow: login",
        "login: accepted",
        "flow: connect",
        "connect: tunnel endpoint = ",
        "flow: tunnel connect: ",
        "tunnel: connecting to ",
        "flow: session check loop started (every 1s)",
        "session check: ok",
        "logout: done",
        "flow: stopped after",
    };
    for (const char* n : needles)
        CHECK(tr.any_contains(n));
    // M-3: no password, credential field, or cookie value in any line.
    for (const char* secret : {"secret123", "passwd", "authcookie=", FakeGlobalProtect::kAuthCookie,
                               FakeGlobalProtect::kPortalCookie, FakeGlobalProtect::kSessionCookie})
        CHECK(!tr.any_contains(secret));
}

TEST(clientflow, trace_never_contains_the_sign_in_link) {
    FakeGlobalProtect server;
    server.gateway_saml = "REDIRECT";
    REQUIRE(server.start());
    TempDir dir;
    TraceCapture tr;
    auto flow = flow_for(make_cfg(server, dir));
    std::string err;
    const std::string link = good_link();
    REQUIRE(flow->run_browser_auth(nullptr, browser(link), &err));
    flow->stop();

    // The browser-auth stages are traced...
    CHECK(tr.any_contains("flow: browser auth: callback listener on 127.0.0.1:"));
    CHECK(tr.any_contains("flow: browser auth: sign-in page on 127.0.0.1:"));
    CHECK(tr.any_contains("callback: delivered ("));
    CHECK(tr.any_contains("flow: browser auth: signed in ("));
    // ...but neither the link nor what it carries (M-3).
    CHECK(!tr.any_contains(link.substr(22, 40)));
    CHECK(!tr.any_contains(FakeGlobalProtect::kPreloginCookie));
    CHECK(!tr.any_contains("SAMLRequest=abc"));
}

int main() {
    return gp::test::Registry::instance().run_all();
}
