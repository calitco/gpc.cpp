// Tests for gp::xml — strict parsing, XXE rejection, caps.
#include "gp/xml.h"
#include "test_framework.h"

using gp::xml::Element;
using gp::xml::Mode;

namespace {

bool parse(const std::string& doc, Element* root, std::string* err = nullptr) {
    return gp::xml::parse_xml(doc, 1 << 20, root, err);
}

}  // namespace

TEST(xml, parses_nested_document_with_attrs_entities_cdata_comment) {
    const std::string doc =
        "<?xml version=\"1.0\"?>\n"
        "<prelogin-response>\n"
        "  <!-- generated -->\n"
        "  <server id=\"1\" url=\"https://gp.example.com/ssl-vpn\">\n"
        "    <name>GW &amp; Co</name>\n"
        "  </server>\n"
        "  <cookie name=\"GP-SESSION\"/>\n"
        "  <raw><![CDATA[<not xml>&stuff;</not xml>]]></raw>\n"
        "</prelogin-response>";
    Element root;
    std::string err;
    CHECK(parse(doc, &root, &err));
    CHECK_EQ(root.name, std::string("prelogin-response"));
    const Element* server = root.child("server");
    REQUIRE(server != nullptr);
    CHECK(std::string(server->attr("id")) == "1");
    CHECK(std::string(server->attr("url")) == "https://gp.example.com/ssl-vpn");
    const Element* name = server->child("name");
    REQUIRE(name != nullptr);
    CHECK_EQ(name->text_trim(), std::string("GW & Co"));  // entity decoded
    const Element* cookie = root.child("cookie");
    REQUIRE(cookie != nullptr);
    CHECK(cookie->children.empty());  // self-closing
    CHECK(std::string(cookie->attr("name")) == "GP-SESSION");
    const Element* raw = root.child("raw");
    REQUIRE(raw != nullptr);
    CHECK_EQ(raw->text, std::string("<not xml>&stuff;</not xml>"));  // CDATA verbatim
}

TEST(xml, rejects_doctype_and_unknown_entities) {
    Element root;
    std::string err;
    CHECK(
        !parse("<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>"
               "<r>&xxe;</r>",
               &root, &err));
    CHECK(err.find("DOCTYPE") != std::string::npos);

    CHECK(!parse("<r>&bogus;</r>", &root, &err));
    CHECK(err.find("undeclared entity") != std::string::npos);
}

TEST(xml, rejects_mismatched_tags_trailing_content_and_nul) {
    Element root;
    CHECK(!parse("<a><b></a></b>", &root, nullptr));
    CHECK(!parse("<a></a>trailing", &root, nullptr));
    std::string with_nul = "<a>x\0y</a>";
    CHECK(!parse(with_nul, &root, nullptr));
}

TEST(xml, enforces_depth_and_size_caps) {
    Element root;
    std::string deep;
    for (int i = 0; i < 40; ++i)
        deep += "<n>";
    for (int i = 0; i < 40; ++i)
        deep += "</n>";
    CHECK(!parse(deep, &root, nullptr));

    std::string big = "<a>" + std::string(2048, 'x') + "</a>";
    CHECK(!gp::xml::parse_xml(big, 100, &root, nullptr));
}

TEST(xml, decodes_numeric_entities_and_surrogate_rejection) {
    Element root;
    CHECK(parse("<r>&#65;&#x42;&#233;</r>", &root, nullptr));
    // parse_xml fills *root with the document element itself (no wrapper).
    CHECK_EQ(root.text_trim(), std::string("AB\xc3\xa9"));  // é in UTF-8
    CHECK(!parse("<r>&#xD800;</r>", &root, nullptr));       // lone surrogate rejected
}

TEST(xml, comments_and_pis_around_the_root_are_allowed) {
    Element r;
    std::string err;
    CHECK(
        parse_xml("<?xml version=\"1.0\"?>\n<!-- a -->\n<?xml-stylesheet href=\"x\"?>\n"
                  "<prelogin/>\n<!-- b -->\n",
                  1000, &r, &err));
    CHECK_EQ(r.name, std::string("prelogin"));
    CHECK(!parse_xml("<!-- a --><!DOCTYPE x><prelogin/>", 1000, &r, &err));
    CHECK(err.find("DOCTYPE") != std::string::npos);
    CHECK(!parse_xml("<!-- unterminated <prelogin/>", 1000, &r, &err));
    CHECK(!parse_xml("<a/><b/>", 1000, &r, &err));
}

TEST(xml, recover_mode_keeps_bare_ampersands_and_closes_misnamed_tags) {
    Element r;
    std::string err;
    // Seen from real servers, and in OpenConnect's fake one.
    const std::string doc =
        "<response><msg a=\"x & y\">A & B &nbsp; &amp; C</msg>"
        "<ipsec><hmac-algo>sha1</hmac-alog><port>1</port></ipsec>"
        "<head><meta></head><next>n</next></response>";
    CHECK(!parse_xml(doc, 4096, &r, &err));  // strict by default
    REQUIRE(parse_xml(doc, 4096, &r, &err, Mode::Recover));
    CHECK_EQ(r.child("msg")->text, std::string("A & B &nbsp; & C"));
    CHECK_EQ(std::string(r.child("msg")->attr("a")), std::string("x & y"));
    const Element* ipsec = r.child("ipsec");
    REQUIRE(ipsec != nullptr);
    CHECK_EQ(ipsec->child("hmac-algo")->text, std::string("sha1"));
    CHECK_EQ(ipsec->child("port")->text, std::string("1"));
    // </head> names an ancestor of the unclosed <meta>: both end there.
    REQUIRE(r.child("head") != nullptr);
    CHECK(r.child("head")->child("meta") != nullptr);
    CHECK_EQ(r.child("next")->text, std::string("n"));
}

TEST(xml, recover_mode_keeps_the_limits) {
    Element r;
    std::string err;
    CHECK(!parse_xml("<!DOCTYPE a><a/>", 4096, &r, &err, Mode::Recover));
    CHECK(!parse_xml("<a><!ENTITY x></a>", 4096, &r, &err, Mode::Recover));
    CHECK(!parse_xml("<a>truncated", 4096, &r, &err, Mode::Recover));
    CHECK(!parse_xml(std::string("<a>\0</a>", 8), 4096, &r, &err, Mode::Recover));
    CHECK(!parse_xml("<a/><b/>", 4096, &r, &err, Mode::Recover));
    CHECK(!parse_xml("<a>x</a>", 4, &r, &err, Mode::Recover));
    std::string deep;
    for (int i = 0; i < 40; ++i)
        deep += "<a>";
    CHECK(!parse_xml(deep, 4096, &r, &err, Mode::Recover));
}

int main() {
    return gp::test::Registry::instance().run_all();
}