// GlobalProtect wire formats — see include/gp/gp_protocol.h.
#include "gp/gp_protocol.h"

#include <openssl/evp.h>

#include <algorithm>
#include <cctype>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <functional>

#include "gp/html_escape.h"
#include "gp/html_form.h"
#include "gp/random.h"

namespace gp::protocol {

namespace {

bool iequals(const std::string& a, const std::string& b) {
    return a.size() == b.size() &&
           std::equal(a.begin(), a.end(), b.begin(), [](unsigned char x, unsigned char y) {
               return std::tolower(x) == std::tolower(y);
           });
}

bool is_space(char c) {
    return std::isspace(static_cast<unsigned char>(c)) != 0;
}

std::string trim(const std::string& s) {
    const size_t b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos)
        return "";
    return s.substr(b, s.find_last_not_of(" \t\r\n") - b + 1);
}

bool has_control_chars(const std::string& s) {
    return std::any_of(s.begin(), s.end(), [](unsigned char c) { return c < 0x20 || c == 0x7f; });
}

bool fail(std::string* err, const std::string& msg) {
    if (err)
        *err = msg;
    return false;
}

std::string child_text(const xml::Element& e, const std::string& name) {
    const xml::Element* c = e.child(name);
    return c ? c->text_trim() : "";
}

std::string all_text(const xml::Element& e) {
    std::string s = e.text;
    for (const auto& c : e.children)
        s += all_text(c);
    return s;
}

// The value of `lhs = "..."`, searching from *pos, which is moved past it.
bool script_assignment(const std::string& s, const char* lhs, size_t* pos, std::string* out) {
    size_t i = s.find(lhs, *pos);
    if (i == std::string::npos)
        return false;
    i += std::strlen(lhs);
    while (i < s.size() && is_space(s[i]))
        ++i;
    if (i >= s.size() || s[i] != '=')
        return false;
    ++i;
    while (i < s.size() && is_space(s[i]))
        ++i;
    if (i >= s.size() || s[i] != '"')
        return false;
    out->clear();
    for (++i; i < s.size(); ++i) {
        if (s[i] == '"') {
            *pos = i + 1;
            return true;
        }
        if (s[i] != '\\' || i + 1 >= s.size()) {
            out->push_back(s[i]);
            continue;
        }
        const char c = s[++i];
        out->push_back(c == 'n' ? '\n' : c == 't' ? '\t' : c == 'r' ? '\r' : c);
    }
    return false;
}

// var respStatus = "Challenge"; var respMsg = "..."; thisForm.inputStr.value = "...";
bool parse_script_reply(const std::string& s, Reply* r) {
    size_t pos = 0;
    std::string status, message, input;
    if (!script_assignment(s, "var respStatus", &pos, &status) ||
        !script_assignment(s, "var respMsg", &pos, &message))
        return false;
    if (status == "Error") {
        r->kind = Reply::Kind::Error;
        r->message = message;
        return true;
    }
    if (status != "Challenge" || !script_assignment(s, "thisForm.inputStr.value", &pos, &input))
        return false;
    r->kind = Reply::Kind::Challenge;
    r->message = message;
    r->input_str = input;
    return true;
}

std::string base64_encode(const std::string& in) {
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

// The sign-in result, whether it came as headers or as tags in a page.
bool saml_fields(const std::function<std::string(const std::string&)>& value_of, SamlResult* out,
                 std::string* err) {
    if (value_of("saml-auth-status") != "1")
        return fail(err, "the sign-in did not succeed");
    SamlResult r;
    r.username = value_of("saml-username");
    r.field = "prelogin-cookie";
    r.value = value_of(r.field);
    if (r.value.empty() || r.value == "empty") {
        r.field = "portal-userauthcookie";
        r.value = value_of(r.field);
    }
    if (r.value == "empty")
        r.value.clear();
    if (r.username.empty() || r.value.empty())
        return fail(err, "the sign-in result carries no user name or authentication cookie");
    if (has_control_chars(r.username) || has_control_chars(r.value))
        return fail(err, "control character in the sign-in result");
    *out = std::move(r);
    return true;
}

// scheme-independent host and port of an https URL; false for anything else.
bool https_authority(const std::string& url, std::string* host, int* port) {
    if (url.size() < 8 || !iequals(url.substr(0, 8), "https://"))
        return false;
    std::string authority = url.substr(8, url.find_first_of("/?#", 8) - 8);
    if (authority.find('@') != std::string::npos)
        return false;
    size_t colon = authority.rfind(':');
    if (colon != std::string::npos && authority.find(']', colon) != std::string::npos)
        colon = std::string::npos;  // inside an IPv6 literal
    *host = authority.substr(0, colon);
    *port = colon == std::string::npos ? 443 : std::atoi(authority.c_str() + colon + 1);
    return !host->empty() && *port > 0;
}

}  // namespace

const char* interface_path(Interface i) {
    return i == Interface::Portal ? "global-protect" : "ssl-vpn";
}

const char* interface_name(Interface i) {
    return i == Interface::Portal ? "portal" : "gateway";
}

std::string form_encode(const std::string& s) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out += static_cast<char>(c);
        } else if (c == ' ') {
            out += '+';
        } else {
            out += '%';
            out += hex[c >> 4];
            out += hex[c & 15];
        }
    }
    return out;
}

std::string form_encode(const Fields& fields) {
    std::string out;
    for (const auto& [name, value] : fields) {
        if (!out.empty())
            out += '&';
        out += form_encode(name);
        out += '=';
        out += form_encode(value);
    }
    return out;
}

std::string percent_decode(const std::string& s, bool plus_is_space) {
    auto digit = [](char c) {
        return c <= '9' ? c - '0' : (std::tolower(static_cast<unsigned char>(c)) - 'a' + 10);
    };
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size() &&
            std::isxdigit(static_cast<unsigned char>(s[i + 1])) &&
            std::isxdigit(static_cast<unsigned char>(s[i + 2]))) {
            out += static_cast<char>(digit(s[i + 1]) * 16 + digit(s[i + 2]));
            i += 2;
        } else if (s[i] == '+' && plus_is_space) {
            out += ' ';
        } else {
            out += s[i];
        }
    }
    return out;
}

bool base64_decode(const std::string& in, std::string* out) {
    out->clear();
    unsigned buffer = 0;
    int bits = 0;
    bool padding = false;
    for (const char c : in) {
        if (is_space(c))
            continue;
        if (c == '=') {
            padding = true;
            continue;
        }
        unsigned value = 0;
        if (c >= 'A' && c <= 'Z')
            value = static_cast<unsigned>(c - 'A');
        else if (c >= 'a' && c <= 'z')
            value = static_cast<unsigned>(c - 'a') + 26;
        else if (c >= '0' && c <= '9')
            value = static_cast<unsigned>(c - '0') + 52;
        else if (c == '+' || c == '-')
            value = 62;
        else if (c == '/' || c == '_')
            value = 63;
        else
            return false;
        if (padding)
            return false;  // data after the padding
        buffer = ((buffer << 6) | value) & 0xffffff;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out->push_back(static_cast<char>((buffer >> bits) & 0xff));
        }
    }
    return bits != 6;  // a lone trailing character encodes nothing
}

Reply parse_reply(const std::string& body, size_t max_bytes) {
    Reply r;
    if (body.size() > max_bytes)
        return r;
    std::string text = trim(body);
    if (text.rfind("\xEF\xBB\xBF", 0) == 0)
        text = trim(text.substr(3));  // byte order mark
    xml::Element root;
    if (!text.empty() && text[0] == '<' &&
        xml::parse_xml(body, max_bytes, &root, nullptr, xml::Mode::Recover)) {
        const char* status = root.attr("status");
        if (root.name == "response" && status && iequals(status, "error")) {
            r.kind = Reply::Kind::Error;
            r.message = child_text(root, "error");
        } else if (root.name == "prelogin-response" && root.child("status") &&
                   !iequals(child_text(root, "status"), "Success")) {
            r.kind = Reply::Kind::Error;
            r.message = child_text(root, "msg");
        } else if (root.name == "challenge") {
            r.kind = Reply::Kind::Challenge;
            r.message = child_text(root, "respmsg");
            r.input_str = child_text(root, "inputstr");
        } else if (iequals(root.name, "html")) {
            parse_script_reply(all_text(root), &r);  // else: some other web page
        } else {
            r.kind = Reply::Kind::Document;
            r.root = std::move(root);
        }
        return r;
    }
    // Not XML: a script, possibly inside HTML that does not parse.
    if (!text.empty() &&
        parse_script_reply(text[0] == '<' ? html::decode_entities(text) : text, &r))
        return r;
    if (text == "errors getting SSL/VPN config") {
        r.kind = Reply::Kind::Error;
        r.message = text;
    }
    return r;
}

std::string sanitize_message(const std::string& text, const std::vector<std::string>& secrets) {
    constexpr size_t kMax = 200;
    std::string s;
    for (size_t i = 0; i < text.size(); ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        const auto next = i + 1 < text.size() ? static_cast<unsigned char>(text[i + 1]) : 0;
        // Terminal escape sequences start with C0 or (UTF-8 encoded) C1 codes.
        const bool c1 = c == 0xC2 && next >= 0x80 && next <= 0x9F;
        if (c1)
            ++i;
        const char out = (c1 || c < 0x20 || c == 0x7f) ? ' ' : static_cast<char>(c);
        if (out != ' ' || (!s.empty() && s.back() != ' '))
            s += out;
    }
    while (!s.empty() && s.back() == ' ')
        s.pop_back();

    // Mask before truncating, so that a cut cannot leave part of a secret.
    auto lower = [](std::string v) {
        for (auto& c : v)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return v;
    };
    auto letter_or_digit = [&s](size_t i) {
        return i < s.size() && std::isalnum(static_cast<unsigned char>(s[i]));
    };
    for (const auto& secret : secrets) {
        if (secret.empty())
            continue;
        const std::string needle = lower(secret);
        for (size_t at = lower(s).find(needle); at != std::string::npos;) {
            // A very short one counts only as a word of its own, or a user
            // called "al" would blank part of "Invalid".
            const bool inside_a_word =
                (at > 0 && letter_or_digit(at - 1)) || letter_or_digit(at + needle.size());
            if (secret.size() < 4 && inside_a_word) {
                at = lower(s).find(needle, at + 1);
                continue;
            }
            s.replace(at, needle.size(), "***");
            at = lower(s).find(needle, at + 3);
        }
    }
    if (s.size() > kMax) {
        size_t cut = kMax;
        while (cut > 0 && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80)
            --cut;  // not inside a UTF-8 sequence
        s.resize(cut);
        s += "...";
    }
    return s;
}

bool parse_prelogin(const xml::Element& root, Prelogin* out, std::string* err) {
    if (root.name != "prelogin-response")
        return fail(err, "unexpected response <" + root.name + ">");
    Prelogin p;
    p.region = child_text(root, "region");
    const std::string method = child_text(root, "saml-auth-method");
    const std::string request = child_text(root, "saml-request");
    if (!method.empty() || !request.empty()) {
        if (method != "REDIRECT" && method != "POST")
            return fail(err, "unsupported SAML method");
        std::string decoded;
        if (!base64_decode(request, &decoded) || trim(decoded).empty())
            return fail(err, "missing or malformed SAML request");
        p.saml_method = method;
        p.saml_request = method == "REDIRECT" ? trim(decoded) : decoded;
    }
    p.saml_default_browser = iequals(child_text(root, "saml-default-browser"), "yes");
    *out = std::move(p);
    return true;
}

Fields AuthCookie::fields() const {
    Fields f;
    auto add = [&f](const char* name, const std::string& value) {
        if (!value.empty())
            f.emplace_back(name, value);
    };
    add("authcookie", authcookie);
    add("portal", portal);
    add("user", user);
    add("domain", domain);
    add("preferred-ip", preferred_ip);
    add("preferred-ipv6", preferred_ipv6);
    add("computer", computer);
    return f;
}

std::string AuthCookie::to_string() const {
    return form_encode(fields());
}

bool parse_login(const xml::Element& root, const std::string& computer, AuthCookie* out,
                 std::string* err) {
    const xml::Element* desc = root.name == "jnlp" ? root.child("application-desc") : nullptr;
    if (!desc)
        return fail(err, "unexpected response <" + root.name + ">");
    // The arguments are positional. Unset ones are empty, "(null)" or "-1".
    const auto args = desc->children_named("argument");
    auto arg = [&args](size_t i) {
        std::string v = i < args.size() ? args[i]->text_trim() : "";
        return (v == "(null)" || v == "-1") ? std::string() : v;
    };
    if (arg(12) != "tunnel")
        return fail(err, "the login reply is not for a tunnel connection");
    if (arg(14) != "4100")
        return fail(err, "the login reply has an unsupported client version");

    AuthCookie c;
    auto saved = [&arg](size_t i) { return percent_decode(arg(i), true); };
    c.authcookie = saved(1);
    c.portal = saved(3);
    c.user = saved(4);
    c.domain = saved(7);
    c.preferred_ip = saved(15);
    c.preferred_ipv6 = saved(18);
    c.computer = computer;
    if (c.authcookie.empty() || c.user.empty())
        return fail(err, "the login reply has no authentication cookie or user");
    for (const auto& [name, value] : c.fields()) {
        if (has_control_chars(value))
            return fail(err, "control character in the login reply");
    }
    *out = std::move(c);
    return true;
}

bool valid_gateway_address(const std::string& s) {
    if (s.empty() || s.size() > 260)
        return false;
    size_t host_end = 0;
    if (s[0] == '[') {  // IPv6 literal
        const size_t close = s.find(']');
        if (close == std::string::npos || close < 2)
            return false;
        for (size_t i = 1; i < close; ++i) {
            if (!std::isxdigit(static_cast<unsigned char>(s[i])) && s[i] != ':' && s[i] != '.')
                return false;
        }
        host_end = close + 1;
    } else {
        host_end = std::min(s.find(':'), s.size());
        if (host_end == 0 || s[0] == '-' || s[0] == '.')
            return false;
        for (size_t i = 0; i < host_end; ++i) {
            const auto c = static_cast<unsigned char>(s[i]);
            if (!std::isalnum(c) && c != '.' && c != '-' && c != '_')
                return false;
        }
    }
    if (host_end == s.size())
        return true;
    const std::string port = s.substr(host_end + 1);
    return s[host_end] == ':' && !port.empty() && port.size() <= 5 &&
           port.find_first_not_of("0123456789") == std::string::npos && std::stol(port) >= 1 &&
           std::stol(port) <= 65535;
}

bool parse_portal_config(const xml::Element& root, PortalConfig* out, std::string* err) {
    if (root.name != "policy")
        return fail(err, "unexpected response <" + root.name + ">");
    PortalConfig cfg;
    // The portal says "empty" for a cookie it does not hand out.
    auto cookie = [&root](const char* name) {
        const std::string v = child_text(root, name);
        return v == "empty" ? std::string() : v;
    };
    cfg.userauthcookie = cookie("portal-userauthcookie");
    cfg.prelogon_userauthcookie = cookie("portal-prelogonuserauthcookie");
    cfg.app_version = child_text(root, "version");

    const xml::Element* list = root.child("gateways");
    list = list ? list->child("external") : nullptr;
    list = list ? list->child("list") : nullptr;
    const auto entries = list ? list->children_named("entry") : std::vector<const xml::Element*>{};
    for (const xml::Element* entry : entries) {
        const char* address = entry->attr("name");
        if (!address || !valid_gateway_address(address))
            continue;  // never send credentials to something that is not a host
        GatewayEntry g;
        g.address = address;
        g.name = child_text(*entry, "description");
        if (const xml::Element* rules = entry->child("priority-rule")) {
            for (const xml::Element* rule : rules->children_named("entry")) {
                const char* region = rule->attr("name");
                const std::string priority = child_text(*rule, "priority");
                if (region && !priority.empty())
                    g.priorities.emplace_back(region, std::atoi(priority.c_str()));
            }
        }
        cfg.gateways.push_back(std::move(g));
    }
    if (cfg.gateways.empty())
        return fail(err, "the portal lists no usable gateway");
    *out = std::move(cfg);
    return true;
}

const GatewayEntry* choose_gateway(const PortalConfig& cfg, const std::string& region,
                                   const std::string& wanted) {
    const GatewayEntry* best = nullptr;
    int best_priority = INT_MAX;
    for (const auto& g : cfg.gateways) {
        if (!wanted.empty()) {
            if (iequals(g.address, wanted) || iequals(g.name, wanted))
                return &g;
            continue;
        }
        // Lowest number wins; an entry without a rule for us comes last.
        int priority = INT_MAX;
        for (const auto& [name, value] : g.priorities) {
            if (name == region || name == "Any")
                priority = std::min(priority, value);
        }
        if (!best || priority < best_priority) {
            best = &g;
            best_priority = priority;
        }
    }
    return best;
}

bool parse_tunnel_settings(const xml::Element& root, TunnelSettings* out, std::string* err) {
    if (root.name != "response")
        return fail(err, "unexpected response <" + root.name + ">");
    TunnelSettings t;
    t.tunnel_path = child_text(root, "ssl-tunnel-url");
    if (t.tunnel_path.empty())
        t.tunnel_path = "/ssl-tunnel-connect.sslvpn";
    // A path on this gateway, to which the tunnel appends its own query.
    const bool bad_char =
        std::any_of(t.tunnel_path.begin(), t.tunnel_path.end(),
                    [](unsigned char c) { return c <= 0x20 || c == 0x7f || c == '?' || c == '#'; });
    if (t.tunnel_path[0] != '/' || t.tunnel_path.rfind("//", 0) == 0 || bad_char)
        return fail(err, "invalid tunnel path");
    t.ip_address = child_text(root, "ip-address");
    t.ip_address_v6 = child_text(root, "ip-address-v6");
    if (t.ip_address.empty() && t.ip_address_v6.empty())
        return fail(err, "the gateway assigned no IP address");
    const std::string lifetime = child_text(root, "lifetime");
    t.lifetime_s = std::max(0L, std::strtol(lifetime.c_str(), nullptr, 10));
    *out = std::move(t);
    return true;
}

bool parse_hip_check(const xml::Element& root, bool* report_needed, std::string* err) {
    const std::string needed = child_text(root, "hip-report-needed");
    if (root.name != "response" || (needed != "yes" && needed != "no"))
        return fail(err, "unexpected response <" + root.name + ">");
    *report_needed = needed == "yes";
    return true;
}

std::string hip_check_md5(const AuthCookie& cookie) {
    // Everything that stays the same when the user logs in again.
    AuthCookie stable = cookie;
    stable.authcookie.clear();
    stable.preferred_ip.clear();
    stable.preferred_ipv6.clear();
    const std::string data = stable.to_string();
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    if (EVP_Digest(data.data(), data.size(), md, &n, EVP_md5(), nullptr) != 1)
        return "";
    return rand::to_hex(md, n);
}

bool parse_saml_callback(const std::string& link, SamlResult* out, std::string* err) {
    static const char kScheme[] = "globalprotectcallback:";
    const std::string s = trim(link);
    if (s.compare(0, sizeof kScheme - 1, kScheme) != 0)
        return fail(err, "not a globalprotectcallback: link");
    size_t start = sizeof kScheme - 1;
    while (start < s.size() && s[start] == '/')
        ++start;
    std::string data = s.substr(start);

    SamlResult r;
    if (data.rfind("cas-as", 0) == 0) {
        // Cloud Authentication Service: cas-as=1&un=<user>&token=<token>
        if (data.find('=') == std::string::npos)
            data = percent_decode(data, false);  // escaped as a whole
        r.field = "token";
        for (size_t pos = 0; pos < data.size();) {
            const size_t end = std::min(data.find('&', pos), data.size());
            const std::string pair = data.substr(pos, end - pos);
            const size_t eq = pair.find('=');
            if (eq != std::string::npos) {
                const std::string name = pair.substr(0, eq);
                const std::string value = percent_decode(pair.substr(eq + 1), true);
                if (name == "un")
                    r.username = value;
                else if (name == "token")
                    r.value = value;
            }
            pos = end + 1;
        }
    } else {
        // Base64 of a page that carries the result in pseudo-XML tags.
        std::string page;
        if (!base64_decode(percent_decode(data, false), &page))
            return fail(err, "the link data is not valid base64");
        return saml_result_from_page(page, out, err);
    }
    if (r.username.empty() || r.value.empty())
        return fail(err, "the link carries no user name or authentication cookie");
    if (has_control_chars(r.username) || has_control_chars(r.value))
        return fail(err, "control character in the link");
    *out = std::move(r);
    return true;
}

bool saml_result_from_page(const std::string& page, SamlResult* out, std::string* err) {
    return saml_fields(
        [&page](const std::string& name) {
            const std::string open = "<" + name + ">";
            const size_t a = page.find(open);
            if (a == std::string::npos)
                return std::string();
            const size_t b = page.find("</" + name + ">", a + open.size());
            if (b == std::string::npos)
                return std::string();
            return html::decode_entities(trim(page.substr(a + open.size(), b - a - open.size())));
        },
        out, err);
}

bool saml_result_from_headers(const std::map<std::string, std::string>& headers, SamlResult* out,
                              std::string* err) {
    return saml_fields(
        [&headers](const std::string& name) {
            const auto it = headers.find(name);
            return it == headers.end() ? std::string() : trim(it->second);
        },
        out, err);
}

std::string saml_callback_link(const SamlResult& result) {
    return "globalprotectcallback:" +
           base64_encode("<saml-auth-status>1</saml-auth-status><saml-username>" +
                         html::escape_text(result.username) + "</saml-username><" + result.field +
                         ">" + html::escape_text(result.value) + "</" + result.field + ">");
}

bool same_server(const std::string& url, const std::string& server_url) {
    std::string host, server_host;
    int port = 0, server_port = 0;
    return https_authority(url, &host, &port) &&
           https_authority(server_url, &server_host, &server_port) && port == server_port &&
           iequals(host, server_host);
}

}  // namespace gp::protocol
