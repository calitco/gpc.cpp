// Reads the form of a SAML POST binding from the page a gateway sends, so that
// the local auth page can submit the same fields without serving any
// server-provided HTML.
#pragma once

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

namespace gp::html {

struct Form {
    std::string action;  // absolute http(s) URL
    // Hidden inputs in document order. Other inputs are ignored.
    std::vector<std::pair<std::string, std::string>> fields;
};

// Parse the first <form method=post> in `page` and its hidden inputs. Fails
// closed on NUL bytes, page.size() > max_bytes, no form, a method other than
// POST, an action that is not an absolute http(s) URL, or control characters
// in the action or a field name.
bool parse_post_form(const std::string& page, size_t max_bytes, Form* out,
                     std::string* err = nullptr);

// Decode the predefined and numeric character references; anything else stays.
std::string decode_entities(const std::string& s);

}  // namespace gp::html
