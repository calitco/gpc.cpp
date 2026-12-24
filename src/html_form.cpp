// SAML POST binding form reader — see include/gp/html_form.h.
#include "gp/html_form.h"

#include <algorithm>
#include <cctype>
#include <cstring>

#include "gp/html_escape.h"

namespace gp::html {

// Unknown references are passed through unchanged (HTML is lenient; we must not
// MISS a '<' or '"' hiding inside an entity).
std::string decode_entities(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        if (s[i] != '&') {
            out += s[i++];
            continue;
        }
        auto semi = s.find(';', i);
        if (semi == std::string::npos || semi - i > 12) {
            out += s[i++];  // not a reference: literal '&'
            continue;
        }
        std::string ref = s.substr(i + 1, semi - i - 1);
        if (ref == "amp")
            out += '&';
        else if (ref == "lt")
            out += '<';
        else if (ref == "gt")
            out += '>';
        else if (ref == "quot")
            out += '"';
        else if (ref == "apos")
            out += '\'';
        else if (!ref.empty() && ref[0] == '#') {
            unsigned long cp = 0;
            bool ok = false;
            try {
                size_t digits = 2;
                int base = 16;
                if (!(ref.size() > 2 && (ref[1] == 'x' || ref[1] == 'X'))) {
                    digits = 1;
                    base = 10;
                }
                std::string num = ref.substr(digits);
                if (!num.empty()) {
                    size_t consumed = 0;
                    cp = std::stoul(num, &consumed, base);
                    ok = (consumed == num.size() && cp > 0 && cp <= 0x10FFFF);
                }
            } catch (...) {
                ok = false;
            }
            if (!ok) {
                out += s[i++];
                continue;
            }
            // UTF-8 encode (portal values are ASCII in practice; anything above
            // 0x7F is encoded so the byte stream stays well-formed).
            if (cp < 0x80) {
                out += static_cast<char>(cp);
            } else if (cp < 0x800) {
                out += static_cast<char>(0xC0 | (cp >> 6));
                out += static_cast<char>(0x80 | (cp & 0x3F));
            } else if (cp < 0x10000) {
                out += static_cast<char>(0xE0 | (cp >> 12));
                out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
                out += static_cast<char>(0x80 | (cp & 0x3F));
            } else {
                out += static_cast<char>(0xF0 | (cp >> 18));
                out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
                out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
                out += static_cast<char>(0x80 | (cp & 0x3F));
            }
        } else {
            out += s[i++];  // unknown entity name: literal
            continue;
        }
        i = semi + 1;
    }
    return out;
}

namespace {

std::string to_lower(std::string s) {
    for (auto& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// Control characters other than the whitespace ones.
bool has_control_chars(const std::string& s, bool allow_whitespace) {
    for (unsigned char c : s) {
        if (allow_whitespace && (c == '\t' || c == '\r' || c == '\n'))
            continue;
        if (c < 0x20 || c == 0x7f)
            return true;
    }
    return false;
}

// Parse the attribute list of a tag. `body` is the text after the tag name,
// up to and including its closing '>'. *ok is set false on an unterminated
// quoted value (the document is malformed for our purposes).
std::vector<std::pair<std::string, std::string>> parse_tag_attrs(const std::string& body,
                                                                 bool* ok) {
    std::vector<std::pair<std::string, std::string>> attrs;
    size_t i = 0;
    while (i < body.size()) {
        while (i < body.size() && std::isspace(static_cast<unsigned char>(body[i])))
            i++;
        if (i >= body.size() || body[i] == '>' || body[i] == '/')
            break;
        size_t n0 = i;
        while (i < body.size() && !std::isspace(static_cast<unsigned char>(body[i])) &&
               body[i] != '=' && body[i] != '>' && body[i] != '/') {
            i++;
        }
        std::string name = to_lower(body.substr(n0, i - n0));
        if (name.empty()) {
            i++;  // stray character: skip one byte and keep going
            continue;
        }
        while (i < body.size() && std::isspace(static_cast<unsigned char>(body[i])))
            i++;
        std::string value;
        if (i < body.size() && body[i] == '=') {
            i++;
            while (i < body.size() && std::isspace(static_cast<unsigned char>(body[i])))
                i++;
            if (i < body.size() && (body[i] == '"' || body[i] == '\'')) {
                char q = body[i++];
                auto e = body.find(q, i);
                if (e == std::string::npos) {
                    *ok = false;  // unterminated quote: document malformed
                    return attrs;
                }
                value = body.substr(i, e - i);
                i = e + 1;
            } else {
                size_t v0 = i;
                while (i < body.size() && !std::isspace(static_cast<unsigned char>(body[i])) &&
                       body[i] != '>') {
                    i++;
                }
                value = body.substr(v0, i - v0);
            }
        }
        attrs.emplace_back(std::move(name), std::move(value));
    }
    return attrs;
}

// Scan for the closing '>' of a tag starting at `start`. A quote opens a quoted
// value only right after '=', as in HTML: a stray quote elsewhere is literal.
size_t find_tag_end(const std::string& s, size_t start) {
    char quote = 0;
    bool value_next = false;
    for (size_t i = start; i < s.size(); ++i) {
        const char c = s[i];
        if (quote) {
            if (c == quote)
                quote = 0;
        } else if (c == '>') {
            return i;
        } else if (value_next && (c == '"' || c == '\'')) {
            quote = c;
            value_next = false;
        } else if (c == '=') {
            value_next = true;
        } else if (!std::isspace(static_cast<unsigned char>(c))) {
            value_next = false;
        }
    }
    return std::string::npos;
}

// A lowercased copy of `html`, same length, with comments and the contents of
// <script> and <style> blanked, so that only real markup is matched. Attribute
// values are read from the original at the same offsets.
std::string markup_view(const std::string& html) {
    const std::string lower = to_lower(html);
    std::string view = lower;
    auto blank = [&view](size_t from, size_t to) {
        std::fill(view.begin() + static_cast<long>(from), view.begin() + static_cast<long>(to),
                  ' ');
    };
    size_t i = 0;
    while ((i = lower.find('<', i)) != std::string::npos) {
        if (lower.compare(i, 4, "<!--") == 0) {
            size_t end = lower.find("-->", i + 4);
            end = (end == std::string::npos) ? lower.size() : end + 3;
            blank(i, end);
            i = end;
            continue;
        }
        const char next = (i + 1 < lower.size()) ? lower[i + 1] : '\0';
        if (!std::isalpha(static_cast<unsigned char>(next)) && next != '/') {
            ++i;
            continue;
        }
        // Skip the whole tag, so "<!--" inside an attribute is not a comment.
        const size_t end = find_tag_end(lower, i + 1);
        if (end == std::string::npos)
            break;
        for (const char* raw : {"script", "style"}) {
            const size_t n = std::strlen(raw);
            if (lower.compare(i + 1, n, raw) == 0 &&
                !std::isalnum(static_cast<unsigned char>(lower[i + 1 + n]))) {
                size_t close = lower.find(std::string("</") + raw, end + 1);
                if (close == std::string::npos)
                    close = lower.size();
                blank(end + 1, close);
            }
        }
        i = end + 1;
    }
    return view;
}

// Find "<name" (name in lowercase, `view` from markup_view) followed by
// whitespace, '>' or '/', so <formaction does not match <form.
size_t find_tag(const std::string& view, const std::string& name, size_t from) {
    const std::string needle = "<" + name;
    size_t i = from;
    while ((i = view.find(needle, i)) != std::string::npos) {
        const char c = (i + needle.size() < view.size()) ? view[i + needle.size()] : '\0';
        if (std::isspace(static_cast<unsigned char>(c)) || c == '>' || c == '/')
            return i;
        i += needle.size();
    }
    return std::string::npos;
}

const std::pair<std::string, std::string>* attr_get(
    const std::vector<std::pair<std::string, std::string>>& attrs, const std::string& name) {
    for (const auto& a : attrs)
        if (a.first == name)
            return &a;
    return nullptr;
}

}  // namespace

bool parse_post_form(const std::string& page, size_t max_bytes, Form* out, std::string* err) {
    auto fail = [&](const std::string& msg) {
        if (err)
            *err = msg;
        return false;
    };
    if (page.size() > max_bytes)
        return fail("form document exceeds size cap");
    if (page.find('\0') != std::string::npos)
        return fail("NUL byte in form document");

    const std::string view = markup_view(page);
    const size_t fstart = find_tag(view, "form", 0);
    if (fstart == std::string::npos)
        return fail("no <form> element found");
    const size_t fend = find_tag_end(page, fstart + 5);
    if (fend == std::string::npos)
        return fail("unterminated <form> tag");

    bool attrs_ok = true;
    const auto attrs = parse_tag_attrs(page.substr(fstart + 5, fend - fstart - 5), &attrs_ok);
    if (!attrs_ok)
        return fail("malformed attribute in <form> tag");

    // A binding that would put the request in a URL is not the POST binding.
    const auto* m = attr_get(attrs, "method");
    if (!m || to_lower(decode_entities(m->second)) != "post")
        return fail("form is not method=post");

    const auto* a = attr_get(attrs, "action");
    if (!a)
        return fail("form has no action attribute");
    std::string action = decode_entities(a->second);
    const size_t ab = action.find_first_not_of(" \t\r\n");
    if (ab == std::string::npos)
        return fail("empty form action");
    action = action.substr(ab, action.find_last_not_of(" \t\r\n") - ab + 1);
    // Absolute http(s) only: no javascript:, data: or relative targets.
    if (!valid_redirect_target(action, {}))
        return fail("form action is not an absolute http(s) URL");

    Form form;
    form.action = std::move(action);

    // Hidden inputs between the opening tag and </form> (or end of document).
    const size_t range_start = fend + 1;
    size_t range_end = page.size();
    for (size_t i = view.find("</form", range_start); i != std::string::npos;
         i = view.find("</form", i + 6)) {
        const size_t after = view.find_first_not_of(" \t\r\n", i + 6);
        if (after != std::string::npos && view[after] == '>') {
            range_end = i;
            break;
        }
    }

    size_t pos = range_start;
    while ((pos = find_tag(view, "input", pos)) != std::string::npos && pos < range_end) {
        const size_t iend = find_tag_end(page, pos + 6);
        if (iend == std::string::npos)
            return fail("unterminated <input> tag");
        bool iok = true;
        const auto iattrs = parse_tag_attrs(page.substr(pos + 6, iend - pos - 6), &iok);
        if (!iok)
            return fail("malformed attribute in <input> tag");
        pos = iend + 1;

        const auto* t = attr_get(iattrs, "type");
        if (!t || to_lower(decode_entities(t->second)) != "hidden")
            continue;
        const auto* n = attr_get(iattrs, "name");
        if (!n)
            continue;
        std::string name = decode_entities(n->second);
        std::string value;
        if (const auto* v = attr_get(iattrs, "value"))
            value = decode_entities(v->second);
        if (has_control_chars(name, false) || has_control_chars(value, true))
            return fail("control character in hidden input name/value");
        form.fields.emplace_back(std::move(name), std::move(value));
    }

    *out = std::move(form);
    return true;
}

}  // namespace gp::html
