// Tests for the SAML POST binding form reader (gp::html::parse_post_form).
#include <gp/html_form.h>

#include <string>
#include <vector>

#include "test_framework.h"

using gp::html::Form;
using gp::html::parse_post_form;

TEST(html_form, parses_post_form_with_hidden_fields_and_entities) {
    const std::string page =
        "<html><body>"
        "<form action=\"https://idp.example.com/sso?a=1&amp;b=2\" method=\"post\">"
        "<input type=\"hidden\" name=\"SAMLRequest\" value=\"abc&amp;def\">"
        "<input type=\"text\" name=\"ignored\" value=\"visible\">"
        "<input type=\"hidden\" name=\"n2\" value=\"A&#65;x\">"
        "</form></body></html>";
    Form f;
    std::string err;
    REQUIRE(parse_post_form(page, 1 << 20, &f, &err));
    CHECK_EQ(f.action, std::string("https://idp.example.com/sso?a=1&b=2"));
    CHECK_EQ(f.fields.size(), size_t{2});
    CHECK_EQ(f.fields[0].first, std::string("SAMLRequest"));
    CHECK_EQ(f.fields[0].second, std::string("abc&def"));
    CHECK_EQ(f.fields[1].second, std::string("AAx"));
}

TEST(html_form, rejects_missing_form_and_get_method) {
    Form f;
    std::string err;
    CHECK(!parse_post_form("<html>no form here</html>", 1 << 20, &f, &err));
    CHECK(!err.empty());
    // HTML default method is GET.
    CHECK(!parse_post_form("<form action=\"https://i/x\"></form>", 1 << 20, &f, &err));
    CHECK(err.find("post") != std::string::npos);
    // <formaction must not match <form.
    CHECK(!parse_post_form("<div formaction=\"/x\"></div>", 1 << 20, &f, &err));
}

TEST(html_form, rejects_unsafe_actions) {
    Form f;
    std::string err;
    const std::vector<std::string> bad = {"javascript:alert(1)",
                                          "data:text/html,x",
                                          "//evil.example/x",
                                          "/relative",
                                          "relative",
                                          "https://",
                                          "https://user@idp.example.com/x",
                                          "https://i/x\r\nX-Injected: 1"};
    for (const auto& a : bad) {
        err.clear();
        CHECK(!parse_post_form("<form action=\"" + a + "\" method=\"post\"></form>", 1 << 20, &f,
                               &err));
        CHECK(err.find("action") != std::string::npos);
    }
}

TEST(html_form, rejects_control_chars_nul_and_oversize) {
    Form f;
    std::string err;
    const std::string open = "<form action=\"https://i/x\" method=\"post\">";
    // A wrapped base64 value is fine; other control characters are not.
    CHECK(parse_post_form(open + "<input type=\"hidden\" name=\"a\" value=\"ab\r\ncd\">", 1 << 20,
                          &f, &err));
    CHECK(!parse_post_form(open + "<input type=\"hidden\" name=\"a\" value=\"a\x1b[1m\">", 1 << 20,
                           &f, &err));
    CHECK(!parse_post_form(open + "<input type=\"hidden\" name=\"a\nb\" value=\"v\">", 1 << 20, &f,
                           &err));
    CHECK(!parse_post_form(std::string(open) + '\0', 1 << 20, &f, &err));
    CHECK(!parse_post_form(open + std::string(4096, 'p'), 1024, &f, &err));
    CHECK(err.find("size cap") != std::string::npos);
    CHECK(!parse_post_form("<form action=\"https://i/x\" method=\"post", 1 << 20, &f, &err));
}

TEST(html_form, only_collects_inputs_inside_the_form) {
    Form f;
    std::string err;
    CHECK(
        parse_post_form("<input type=\"hidden\" name=\"outside\" value=\"1\">"
                        "<form action=\"https://i/x\" method=\"post\">"
                        "<input type=\"hidden\" name=\"inside\" value=\"2\">"
                        "</form>"
                        "<input type=\"hidden\" name=\"after\" value=\"3\">",
                        1 << 20, &f, &err));
    CHECK_EQ(f.fields.size(), size_t{1});
    CHECK_EQ(f.fields[0].first, std::string("inside"));
}

TEST(html_form, matches_tags_case_insensitively) {
    Form f;
    CHECK(parse_post_form(
        "<FORM METHOD=\"POST\" ACTION=\"https://I/Login\"><Input TYPE=\"Hidden\" NAME=\"csrf\" "
        "VALUE=\"T\"></FORM ><input type=hidden name=outside value=1>",
        1 << 20, &f));
    CHECK_EQ(f.action, std::string("https://I/Login"));
    REQUIRE(f.fields.size() == 1);
    CHECK_EQ(f.fields[0].first, std::string("csrf"));
    CHECK_EQ(f.fields[0].second, std::string("T"));
}

TEST(html_form, skips_comments_and_script_text) {
    Form f;
    CHECK(
        parse_post_form("<!-- <form method=post action=https://i/commented></form> -->"
                        "<script>var s = '<form method=post action=https://i/scripted>';</script>"
                        "<p title=it's>text</p>"
                        "<form method=post action=https://i/real data-x=\"<!--\">"
                        "<!-- <input type=hidden name=old value=1> -->"
                        "<input type=hidden name=h value=\"a>b\"></form>",
                        1 << 20, &f));
    CHECK_EQ(f.action, std::string("https://i/real"));
    REQUIRE(f.fields.size() == 1);
    CHECK_EQ(f.fields[0].second, std::string("a>b"));
}

int main() {
    return gp::test::Registry::instance().run_all();
}
