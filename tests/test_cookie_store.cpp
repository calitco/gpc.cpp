// Tests for gp::cookies — cookie persistence with 0700/0600 enforcement,
// RFC 6265-style matching, and fail-closed behavior.
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>

#include "gp/cookie_store.h"
#include "test_framework.h"

using gp::cookies::Cookie;
using gp::cookies::Store;

namespace {

std::string tmp_dir() {
    char tmpl[] = "/tmp/gp_cookie_test_XXXXXX";
    char* d = mkdtemp(tmpl);
    REQUIRE(d != nullptr);
    return d;
}

void rm_rf(const std::string& dir) {
    ::system(("rm -rf " + dir).c_str());
}

mode_t mode_of(const std::string& p) {
    struct stat st{};
    REQUIRE(stat(p.c_str(), &st) == 0);
    return st.st_mode & 0777;
}

Cookie make_cookie(const std::string& name, const std::string& domain,
                   const std::string& value = "v") {
    Cookie c;
    c.name = name;
    c.domain = domain;
    c.value = value;
    return c;
}

}  // namespace

TEST(cookie_store, open_creates_0700_dir_and_0600_file_under_umask_0) {
    mode_t old = umask(0);  // worst case: everything created world-readable
    std::string dir = tmp_dir();
    rm_rf(dir + "/sub");
    Store s = Store::open(dir + "/sub", nullptr);
    CHECK(s.ok());
    CHECK_EQ(mode_of(dir + "/sub"), (mode_t)0700);
    Cookie c = make_cookie("a", "example.com");
    CHECK(s.set(c, nullptr));
    CHECK_EQ(mode_of(dir + "/sub/cookies.txt"), (mode_t)0600);
    umask(old);
    rm_rf(dir);
}

TEST(cookie_store, set_find_roundtrip_and_upsert) {
    std::string dir = tmp_dir();
    Store s = Store::open(dir, nullptr);
    CHECK(s.ok());
    Cookie c = make_cookie("sid", "portal.example.com", "abc123");
    c.path = "/portal";
    CHECK(s.set(c, nullptr));
    auto got = s.find("portal.example.com", "/portal", "sid");
    REQUIRE(got.has_value());
    CHECK_EQ(got->value, std::string("abc123"));
    CHECK_EQ(s.size(), (size_t)1);

    // Upsert: same (domain, path, name) replaces the value, size unchanged.
    Cookie c2 = c;
    c2.value = "rotated";
    CHECK(s.set(c2, nullptr));
    CHECK_EQ(s.size(), (size_t)1);
    auto got2 = s.find("portal.example.com", "/portal", "sid");
    REQUIRE(got2.has_value());
    CHECK_EQ(got2->value, std::string("rotated"));
    rm_rf(dir);
}

TEST(cookie_store, for_request_domain_matching) {
    std::string dir = tmp_dir();
    Store s = Store::open(dir, nullptr);
    CHECK(s.ok());

    Cookie domain_cookie = make_cookie("dc", "example.com", "dv");
    domain_cookie.host_only = false;  // explicit Domain= example.com
    CHECK(s.set(domain_cookie, nullptr));

    Cookie host_only = make_cookie("ho", "api.example.com", "hv");
    host_only.host_only = true;  // derived from request host
    CHECK(s.set(host_only, nullptr));

    // Domain cookie: exact + subdomain match, no suffix-attack match.
    auto v = s.for_request("example.com", true);
    CHECK_EQ(v.size(), (size_t)1);
    CHECK_EQ(v[0].name, std::string("dc"));
    v = s.for_request("api.example.com", true);
    CHECK_EQ(v.size(), (size_t)2);  // dc + ho
    v = s.for_request("notexample.com", true);
    CHECK_EQ(v.size(), (size_t)0);
    v = s.for_request("example.com.evil.com", true);
    CHECK_EQ(v.size(), (size_t)0);

    // Host-only cookie: exact host only, NOT sibling subdomains.
    v = s.for_request("other.example.com", true);
    CHECK_EQ(v.size(), (size_t)1);
    CHECK_EQ(v[0].name, std::string("dc"));
    rm_rf(dir);
}
TEST(cookie_store, for_request_path_matching) {
    std::string dir = tmp_dir();
    Store s = Store::open(dir, nullptr);
    CHECK(s.ok());
    Cookie c = make_cookie("p", "example.com");
    c.path = "/portal";
    CHECK(s.set(c, nullptr));

    auto v = s.for_request("example.com", true, "/portal");
    CHECK_EQ(v.size(), (size_t)1);
    v = s.for_request("example.com", true, "/portal/login");
    CHECK_EQ(v.size(), (size_t)1);
    v = s.for_request("example.com", true, "/application");  // prefix trap
    CHECK_EQ(v.size(), (size_t)0);
    rm_rf(dir);
}

TEST(cookie_store, for_request_secure_and_expiry) {
    std::string dir = tmp_dir();
    Store s = Store::open(dir, nullptr);
    CHECK(s.ok());

    Cookie sec = make_cookie("sec", "example.com");
    sec.secure = true;
    CHECK(s.set(sec, nullptr));

    Cookie expired = make_cookie("old", "example.com");
    expired.expires = gp::cookies::epoch() + std::chrono::hours(-1);
    CHECK(s.set(expired, nullptr));

    Cookie session = make_cookie("sess", "example.com");  // no expiry
    CHECK(s.set(session, nullptr));

    auto v = s.for_request("example.com", false);
    CHECK_EQ(v.size(), (size_t)1);
    CHECK_EQ(v[0].name, std::string("sess"));  // secure blocked on http, expired pruned
    v = s.for_request("example.com", true);
    CHECK_EQ(v.size(), (size_t)2);  // sec + sess
    rm_rf(dir);
}

TEST(cookie_store, remove_works) {
    std::string dir = tmp_dir();
    Store s = Store::open(dir, nullptr);
    CHECK(s.ok());
    CHECK(s.set(make_cookie("a", "example.com"), nullptr));
    CHECK(s.set(make_cookie("b", "example.com"), nullptr));
    CHECK(s.remove("example.com", "a"));
    CHECK(!s.remove("example.com", "a"));  // already gone
    CHECK_EQ(s.size(), (size_t)1);
    auto v = s.for_request("example.com", true);
    CHECK_EQ(v[0].name, std::string("b"));
    rm_rf(dir);
}

TEST(cookie_store, load_existing_file_skips_malformed) {
    std::string dir = tmp_dir();
    Store s = Store::open(dir, nullptr);
    CHECK(s.ok());
    // Fixture: comment + 2 valid lines + 1 malformed (5 fields).
    FILE* f = fopen((dir + "/cookies.txt").c_str(), "w");
    REQUIRE(f != nullptr);
    fprintf(f, "# comment\n");
    fprintf(f, ".example.com\t1\t/\t0\t0\tsid\ttok123\n");  // domain cookie
    fprintf(f, "badline\t1\t/\t0\n");                       // malformed
    fprintf(f, "api.example.com\t0\t/portal\t1\t9999999999\tsecure_cookie\tv2\n");
    fclose(f);

    Store s2 = Store::open(dir, nullptr);
    CHECK(s2.ok());
    CHECK_EQ(s2.skipped_lines(), (size_t)1);
    CHECK_EQ(s2.size(), (size_t)2);
    auto c = s2.find("example.com", "/", "sid");
    REQUIRE(c.has_value());
    CHECK(!c->host_only);            // flag "1" => subdomains included
    CHECK(!c->expires.has_value());  // 0 => session cookie
    auto sc = s2.find("api.example.com", "/portal", "secure_cookie");
    REQUIRE(sc.has_value());
    CHECK(sc->secure);
    CHECK(sc->host_only);
    rm_rf(dir);
}

TEST(cookie_store, rejects_tab_or_newline_in_value) {
    std::string dir = tmp_dir();
    Store s = Store::open(dir, nullptr);
    CHECK(s.ok());
    Cookie c = make_cookie("evil", "example.com", "a\tb");
    std::string err;
    CHECK(!s.set(c, &err));
    CHECK_EQ(s.size(), (size_t)0);
    c.value = "x\ny";
    CHECK(!s.set(c, &err));
    c.value = "ok";
    CHECK(s.set(c, nullptr));
    rm_rf(dir);
}

TEST(cookie_store, save_reenforces_0600_after_external_chmod) {
    std::string dir = tmp_dir();
    Store s = Store::open(dir, nullptr);
    CHECK(s.ok());
    CHECK(s.set(make_cookie("a", "example.com"), nullptr));
    // Simulate drift: someone chmods the jar world-readable.
    REQUIRE(chmod((dir + "/cookies.txt").c_str(), 0644) == 0);
    CHECK_EQ(mode_of(dir + "/cookies.txt"), (mode_t)0644);
    // Any subsequent mutation must restore 0600 via the atomic rewrite.
    CHECK(s.set(make_cookie("b", "example.com"), nullptr));
    CHECK_EQ(mode_of(dir + "/cookies.txt"), (mode_t)0600);
    rm_rf(dir);
}

using gp::cookies::parse_set_cookie;

TEST(cookie_store, deleted_cookies_stay_deleted_after_reload) {
    std::string dir = tmp_dir();
    {
        Store s = Store::open(dir, nullptr);
        CHECK(s.set(*parse_set_cookie("SESS=live", "gw.test"), nullptr));
        CHECK(s.set(*parse_set_cookie("SESS=deleted; Max-Age=0", "gw.test"), nullptr));
        CHECK(s.set(*parse_set_cookie("T=1", "gw.test"), nullptr));
        CHECK(s.remove("gw.test", "T"));
    }
    Store s = Store::open(dir, nullptr);
    CHECK_EQ(s.size(), (size_t)0);
    CHECK(s.for_request("gw.test", true).empty());
    rm_rf(dir);
}

TEST(cookie_store, dates_in_any_rfc6265_form) {
    for (const char* date : {"Thu, 01-Jan-1970 00:00:01 GMT", "Thu, 01 Jan 1970 00:00:01 GMT",
                             "Thursday, 01-Jan-70 00:00:01 GMT", "Thu Jan  1 00:00:01 1970"}) {
        auto c = parse_set_cookie(std::string("a=b; Expires=") + date, "h");
        REQUIRE(c && c->expires.has_value());
        CHECK(*c->expires <= std::chrono::system_clock::now());
    }
    CHECK(!parse_set_cookie("a=b; Expires=soon", "h")->expires.has_value());
    // Max-Age wins even when Expires comes after it.
    auto c = parse_set_cookie("a=b; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:01 GMT", "h");
    CHECK(c->expires.has_value() && *c->expires > std::chrono::system_clock::now());
}

TEST(cookie_store, far_future_expiry_does_not_overflow) {
    std::string dir = tmp_dir();
    for (const char* attr : {"Expires=Fri, 31 Dec 9999 23:59:59 GMT",
                             "Max-Age=99999999999999999999", "Max-Age=9223372036854775807"}) {
        {
            Store s = Store::open(dir, nullptr);
            CHECK(s.set(*parse_set_cookie(std::string("F=1; ") + attr, "gw.test"), nullptr));
            CHECK_EQ(s.for_request("gw.test", true).size(), (size_t)1);
        }
        Store s = Store::open(dir, nullptr);  // and after a reload
        CHECK_EQ(s.for_request("gw.test", true).size(), (size_t)1);
    }
    rm_rf(dir);
}

TEST(cookie_store, path_match_ignores_the_query) {
    std::string dir = tmp_dir();
    Store s = Store::open(dir, nullptr);
    CHECK(s.set(*parse_set_cookie("B=1; Path=/portal/index.html", "gw.test"), nullptr));
    CHECK_EQ(s.for_request("gw.test", true, "/portal/index.html?server=x").size(), (size_t)1);
    CHECK_EQ(s.for_request("gw.test", true, "/portal/index.htmlx?a=/").size(), (size_t)0);
    rm_rf(dir);
}

TEST(cookie_store, domain_must_cover_the_setting_host) {
    CHECK(!parse_set_cookie("S=1; Domain=other-gateway.example", "gw.example.com"));
    CHECK(!parse_set_cookie("S=1; Domain=com", "gw.example.com"));
    CHECK(!parse_set_cookie("S=1; Domain=sub.gw.example.com", "gw.example.com"));
    CHECK(!parse_set_cookie("S=1; Domain=0.0.1", "127.0.0.1"));
    CHECK(parse_set_cookie("S=1; Domain=example.com", "gw.example.com"));
    CHECK(parse_set_cookie("S=1; Domain=gw.example.com", "gw.example.com"));
    CHECK(parse_set_cookie("S=1; Domain=localhost", "localhost"));
}

TEST(cookie_store, hosts_compare_case_insensitively) {
    std::string dir = tmp_dir();
    Store s = Store::open(dir, nullptr);
    CHECK(s.set(*parse_set_cookie("C=1; Domain=gw.example.com", "GW.Example.com"), nullptr));
    CHECK(s.set(*parse_set_cookie("D=1", "GW.Example.com"), nullptr));
    CHECK_EQ(s.for_request("GW.Example.com", true).size(), (size_t)2);
    CHECK_EQ(s.for_request("gw.example.com", true).size(), (size_t)2);
    rm_rf(dir);
}

TEST(cookie_store, default_directory_is_per_user) {
    const std::string old_run =
        std::getenv("XDG_RUNTIME_DIR") ? std::getenv("XDG_RUNTIME_DIR") : "";
    std::string dir = tmp_dir();
    ::setenv("XDG_RUNTIME_DIR", dir.c_str(), 1);
    CHECK_EQ(Store::default_dir(), dir + "/gpclient/cookies");
    Store s = Store::open(Store::default_dir(), nullptr);  // creates the parents
    CHECK(s.ok());
    CHECK_EQ(mode_of(dir + "/gpclient"), (mode_t)0700);
    ::unsetenv("XDG_RUNTIME_DIR");
    CHECK(Store::default_dir().find("/tmp/gpclient-cookies") != 0 || !std::getenv("HOME"));
    if (!old_run.empty())
        ::setenv("XDG_RUNTIME_DIR", old_run.c_str(), 1);
    rm_rf(dir);
}

TEST(cookie_store, refuses_a_directory_owned_by_someone_else) {
    if (::geteuid() == 0)
        return;  // root owns /usr; the check is for other users' directories
    std::string err;
    Store s = Store::open("/usr", &err);
    CHECK(!s.ok());
    CHECK(err.find("another user") != std::string::npos);
}

int main() {
    return gp::test::Registry::instance().run_all();
}