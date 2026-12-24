// Cookie persistence implementation. See include/gp/cookie_store.h for the
// security properties (0700 dir / 0600 file enforced and re-verified, atomic
// writes, fail-closed on any permission mismatch).
#include "gp/cookie_store.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <sstream>

namespace gp::cookies {

namespace {

std::string to_lower(std::string s) {
    for (auto& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// Domains and hosts compare case-insensitively; leading dots are dropped.
std::string normalize_domain(std::string d) {
    while (!d.empty() && d.front() == '.')
        d.erase(d.begin());
    return to_lower(std::move(d));
}

bool is_ip_address(const std::string& host) {
    in_addr a4{};
    return (!host.empty() && host.front() == '[') || inet_pton(AF_INET, host.c_str(), &a4) == 1;
}

// Latest expiry kept (year 2242): later dates would overflow system_clock.
constexpr long long kMaxExpiry = 1LL << 33;

std::chrono::system_clock::time_point expiry_from_unix(long long secs) {
    secs = std::clamp(secs, 0LL, kMaxExpiry);
    return std::chrono::system_clock::from_time_t(static_cast<time_t>(secs));
}

bool line_is_bad(const std::string& s) {
    return s.find('\t') != std::string::npos || s.find('\n') != std::string::npos ||
           s.find('\r') != std::string::npos;
}

// RFC 6265 section 5.1.4 path-match.
bool path_matches(const std::string& cookie_path, const std::string& req_path) {
    if (cookie_path == req_path)
        return true;
    if (req_path.rfind(cookie_path, 0) != 0)
        return false;
    if (cookie_path.empty() || cookie_path.back() == '/')
        return true;
    return req_path.size() > cookie_path.size() && req_path[cookie_path.size()] == '/';
}

bool domain_matches(const Cookie& c, const std::string& host) {
    if (host == c.domain)
        return true;
    if (c.host_only)
        return false;
    const std::string suffix = "." + c.domain;
    return host.size() > suffix.size() &&
           host.compare(host.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool parse_line(const std::string& raw, Cookie* out, bool* ok) {
    std::string line = raw;
    if (!line.empty() && line.back() == '\r')
        line.pop_back();
    if (line.empty() || line[0] == '#') {
        *ok = true;  // comments/blank: valid, nothing to store
        return false;
    }
    std::vector<std::string> f;
    std::string cur;
    for (char ch : line) {
        if (ch == '\t') {
            f.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(ch);
        }
    }
    f.push_back(cur);
    if (f.size() != 7)
        return false;

    Cookie c;
    c.domain = normalize_domain(f[0]);
    c.host_only = f[1] != "1";
    c.path = f[2].empty() ? "/" : f[2];
    c.secure = f[3] == "1";
    char* end = nullptr;
    long exp = std::strtol(f[4].c_str(), &end, 10);
    if (end == f[4].c_str() || *end != '\0')
        return false;
    c.expires = exp <= 0
                    ? std::nullopt
                    : std::optional<std::chrono::system_clock::time_point>(expiry_from_unix(exp));
    c.name = f[5];
    c.value = f[6];
    if (c.domain.empty() || c.name.empty())
        return false;

    *out = std::move(c);
    *ok = true;
    return true;
}

// ---- Set-Cookie parsing helpers (RFC 6265 section 4.1.1) ------------------

std::string trim_ws(const std::string& s) {
    // Strip all ASCII line whitespace too: a Set-Cookie value arriving with a
    // trailing CRLF (e.g. from a header parser that keeps line terminators)
    // must not leak into the last attribute's value.
    size_t f = s.find_first_not_of(" \t\r\n");
    if (f == std::string::npos)
        return "";
    size_t l = s.find_last_not_of(" \t\r\n");
    return s.substr(f, l - f + 1);
}

// cookie-name is *token: printable ASCII without space or delimiters.
bool valid_cookie_name(const std::string& s) {
    if (s.empty())
        return false;
    for (unsigned char c : s) {
        if (c < 0x21 || c > 0x7e)
            return false;
        if (std::strchr("()\"/,:<>?@[]\\{}", static_cast<int>(c)))
            return false;
    }
    return true;
}

// Values may be quoted or bare; control chars / DEL are always rejected so a
// malicious Set-Cookie cannot inject headers when the cookie is re-emitted.
bool valid_cookie_value(const std::string& s) {
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7f)
            return false;
    }
    return true;
}

// Cookie dates, as RFC 6265 section 5.1.1 parses them: tokens in any order,
// so "Thu, 01-Jan-1970 00:00:01 GMT" and asctime forms work too. Always UTC.
// nullopt = unparseable.
std::optional<std::chrono::system_clock::time_point> parse_cookie_date(const std::string& s) {
    auto delimiter = [](unsigned char c) {
        return c == 0x09 || (c >= 0x20 && c <= 0x2F) || (c >= 0x3B && c <= 0x40) ||
               (c >= 0x5B && c <= 0x60) || (c >= 0x7B && c <= 0x7E);
    };
    // Leading digits of `t` (between min and max of them), followed by a
    // non-digit or the end.
    auto digits = [](const std::string& t, size_t& pos, size_t min, size_t max, int* out) {
        size_t n = 0;
        int v = 0;
        while (pos + n < t.size() && std::isdigit(static_cast<unsigned char>(t[pos + n])) &&
               n <= max) {
            v = v * 10 + (t[pos + n] - '0');
            ++n;
        }
        if (n < min || n > max)
            return false;
        pos += n;
        *out = v;
        return true;
    };
    static const char* const kMonths[] = {"jan", "feb", "mar", "apr", "may", "jun",
                                          "jul", "aug", "sep", "oct", "nov", "dec"};
    int hour = -1, minute = 0, second = 0, day = -1, month = -1, year = -1;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && delimiter(static_cast<unsigned char>(s[i])))
            ++i;
        const size_t start = i;
        while (i < s.size() && !delimiter(static_cast<unsigned char>(s[i])))
            ++i;
        const std::string token = s.substr(start, i - start);
        if (token.empty())
            continue;
        size_t p = 0;
        int h = 0, m = 0, sec = 0, v = 0;
        if (hour < 0 && digits(token, p, 1, 2, &h) && p < token.size() && token[p] == ':' &&
            digits(token, ++p, 1, 2, &m) && p < token.size() && token[p] == ':' &&
            digits(token, ++p, 1, 2, &sec)) {
            hour = h;
            minute = m;
            second = sec;
            continue;
        }
        p = 0;
        if (day < 0 && digits(token, p, 1, 2, &v)) {
            day = v;
            continue;
        }
        if (month < 0 && token.size() >= 3) {
            const std::string prefix = to_lower(token.substr(0, 3));
            for (int k = 0; k < 12; ++k) {
                if (prefix == kMonths[k])
                    month = k;
            }
            if (month >= 0)
                continue;
        }
        p = 0;
        if (year < 0 && digits(token, p, 2, 4, &v))
            year = v;
    }
    if (year >= 70 && year <= 99)
        year += 1900;
    else if (year >= 0 && year <= 69)
        year += 2000;
    if (hour < 0 || day < 1 || day > 31 || month < 0 || year < 1601 || hour > 23 || minute > 59 ||
        second > 59) {
        return std::nullopt;
    }
    struct tm t{};
    t.tm_year = year - 1900;
    t.tm_mon = month;
    t.tm_mday = day;
    t.tm_hour = hour;
    t.tm_min = minute;
    t.tm_sec = second;
    return expiry_from_unix(timegm(&t));
}

// Create `dir` and any missing parents, each 0700.
bool make_dirs(const std::string& dir) {
    for (size_t slash = dir.find('/', 1);; slash = dir.find('/', slash + 1)) {
        const std::string part = dir.substr(0, slash);
        if (mkdir(part.c_str(), 0700) != 0 && errno != EEXIST)
            return false;
        if (slash == std::string::npos)
            return true;
    }
}

}  // namespace

std::string Store::default_dir() {
    // Per user. XDG_RUNTIME_DIR is private and cleared at logout, which suits
    // session cookies.
    auto absolute = [](const char* v) { return v != nullptr && v[0] == '/'; };
    if (const char* run = std::getenv("XDG_RUNTIME_DIR"); absolute(run))
        return std::string(run) + "/gpclient/cookies";
    if (const char* home = std::getenv("HOME"); absolute(home))
        return std::string(home) + "/.local/state/gpclient/cookies";
    return "/tmp/gpclient-cookies-" + std::to_string(::geteuid());
}

std::optional<Cookie> parse_set_cookie(const std::string& header_value,
                                       const std::string& default_domain) {
    std::string v = trim_ws(header_value);
    if (v.empty())
        return std::nullopt;

    // Cookie-pair is everything before the first ';'.
    auto sc = v.find(';');
    std::string pair = (sc == std::string::npos) ? v : v.substr(0, sc);
    auto eq = pair.find('=');
    if (eq == std::string::npos)
        return std::nullopt;

    std::string name = trim_ws(pair.substr(0, eq));
    std::string value = trim_ws(pair.substr(eq + 1));
    if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
        value = value.substr(1, value.size() - 2);
        if (value.find('"') != std::string::npos)
            return std::nullopt;
    }
    if (!valid_cookie_name(name) || !valid_cookie_value(value))
        return std::nullopt;

    const std::string host = normalize_domain(default_domain);  // request host
    Cookie c;
    c.name = name;
    c.value = value;
    c.domain = host;
    c.host_only = true;  // no Domain attribute => host-only (RFC 6265 5.2.3)
    c.path = "/";
    std::string domain_attr;
    std::optional<std::chrono::system_clock::time_point> max_age_expiry;

    size_t pos = (sc == std::string::npos) ? v.size() : sc + 1;
    while (pos < v.size()) {
        auto next = v.find(';', pos);
        std::string attr =
            trim_ws(v.substr(pos, (next == std::string::npos) ? v.size() : next - pos));
        pos = (next == std::string::npos) ? v.size() : next + 1;
        if (attr.empty())
            continue;

        auto aeq = attr.find('=');
        std::string aname =
            to_lower(trim_ws(aeq == std::string::npos ? attr : attr.substr(0, aeq)));
        std::string aval = (aeq == std::string::npos) ? "" : trim_ws(attr.substr(aeq + 1));

        if (aname == "domain") {
            const std::string d = normalize_domain(aval);
            if (!d.empty())
                domain_attr = d;
        } else if (aname == "path") {
            // Malformed paths (not starting with '/') are ignored per spec.
            if (!aval.empty() && aval.front() == '/')
                c.path = aval;
        } else if (aname == "expires") {
            auto t = parse_cookie_date(aval);
            if (t)
                c.expires = *t;  // unparseable => attribute ignored
        } else if (aname == "max-age") {
            char* endp = nullptr;
            long secs = std::strtol(aval.c_str(), &endp, 10);
            if (endp != aval.c_str() && *endp == '\0') {
                // <= 0 => already expired (epoch). strtol saturates, and so
                // does the addition.
                const long long now = static_cast<long long>(time(nullptr));
                max_age_expiry = expiry_from_unix(
                    secs <= 0 ? 0 : (secs >= kMaxExpiry - now ? kMaxExpiry : now + secs));
            }
        } else if (aname == "secure") {
            c.secure = true;
        } else if (aname == "httponly") {
            c.http_only = true;
        }
        // Unknown attributes are ignored.
    }

    // Max-Age wins over Expires, whatever their order.
    if (max_age_expiry)
        c.expires = max_age_expiry;

    // A Domain attribute must cover the host that set the cookie, or the whole
    // cookie is ignored (RFC 6265 5.3): otherwise one server could plant cookies
    // for another. A single label (a TLD) is only accepted for itself.
    if (!domain_attr.empty()) {
        const std::string suffix = "." + domain_attr;
        const bool parent = !is_ip_address(host) && domain_attr.find('.') != std::string::npos &&
                            host.size() > suffix.size() &&
                            host.compare(host.size() - suffix.size(), suffix.size(), suffix) == 0;
        if (domain_attr != host && !parent)
            return std::nullopt;
        c.domain = domain_attr;
        c.host_only = is_ip_address(host);
    }

    if (c.domain.empty())
        return std::nullopt;
    return c;
}

Store Store::open(const std::string& dir, std::string* err) {
    Store s;
    s.dir_ = dir;

    if (!make_dirs(dir)) {
        if (err)
            *err = "mkdir failed: " + std::string(std::strerror(errno));
        return s;
    }
    // Refuse anything another user controls (matters most when run as root).
    struct stat link{};
    if (lstat(dir.c_str(), &link) == 0 && S_ISLNK(link.st_mode) && link.st_uid != ::geteuid()) {
        if (err)
            *err = "store dir is a symlink owned by another user";
        return s;
    }
    int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY);
    if (dfd < 0) {
        if (err)
            *err = "open dir failed: " + std::string(std::strerror(errno));
        return s;
    }
    struct stat owner{};
    if (fstat(dfd, &owner) != 0 || owner.st_uid != ::geteuid()) {
        if (err)
            *err = "store dir " + dir + " is owned by another user";
        ::close(dfd);
        return s;
    }
    // Enforce 0700 regardless of umask and verify.
    if (fchmod(dfd, 0700) != 0) {
        if (err)
            *err = "cannot enforce 0700 on store dir: " + std::string(std::strerror(errno));
        ::close(dfd);
        return s;
    }
    struct stat st{};
    if (fstat(dfd, &st) != 0 || (st.st_mode & 0777) != 0700) {
        if (err)
            *err = "store dir mode is not 0700 after fchmod";
        ::close(dfd);
        return s;
    }
    ::close(dfd);

    const std::string fpath = dir + "/cookies.txt";
    int fd = ::open(fpath.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (err)
            *err = "open cookies.txt failed: " + std::string(std::strerror(errno));
        return s;
    }
    if (fchmod(fd, 0600) != 0 || fstat(fd, &st) != 0 || (st.st_mode & 0777) != 0600 ||
        st.st_uid != ::geteuid()) {
        if (err)
            *err = "cannot enforce/verify 0600 on cookies.txt";
        ::close(fd);
        return s;
    }

    // Read the whole file from the fd we already hold.
    std::string content;
    if (st.st_size > 0) {
        content.resize(static_cast<size_t>(st.st_size));
        size_t got = 0;
        while (got < content.size()) {
            ssize_t n = ::read(fd, content.data() + got, content.size() - got);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                if (err)
                    *err = "read cookies.txt failed: " + std::string(std::strerror(errno));
                ::close(fd);
                return s;
            }
            if (n == 0)
                break;
            got += static_cast<size_t>(n);
        }
        content.resize(got);
    }
    ::close(fd);

    std::istringstream in(content);
    std::string line;
    while (std::getline(in, line)) {
        Cookie c;
        bool ok = false;
        if (parse_line(line, &c, &ok)) {
            s.cookies_.push_back(std::move(c));
        } else if (!ok) {
            ++s.skipped_;  // malformed: skipped, never fatal
        }
    }

    s.ok_ = true;
    return s;
}
bool Store::set(const Cookie& c, std::string* err) {
    if (!ok_) {
        if (err)
            *err = "store not open";
        return false;
    }
    if (c.name.empty() || c.domain.empty()) {
        if (err)
            *err = "cookie name and domain must be non-empty";
        return false;
    }
    if (line_is_bad(c.name) || line_is_bad(c.value)) {
        if (err)
            *err = "cookie name/value contains tab or newline";
        return false;
    }

    Cookie copy = c;
    copy.domain = normalize_domain(copy.domain);
    if (copy.path.empty())
        copy.path = "/";
    // An expired cookie is how a server deletes one. It must not be written:
    // the file format cannot tell expiry 0 from "session cookie".
    const bool expired =
        copy.expires.has_value() && *copy.expires <= std::chrono::system_clock::now();

    for (auto it = cookies_.begin(); it != cookies_.end(); ++it) {
        if (it->name == copy.name && it->domain == copy.domain && it->path == copy.path) {
            if (expired)
                cookies_.erase(it);
            else
                *it = std::move(copy);
            return save(err);
        }
    }
    if (expired)
        return true;
    cookies_.push_back(std::move(copy));
    return save(err);
}

std::optional<Cookie> Store::find(const std::string& domain, const std::string& path,
                                  const std::string& name) const {
    for (const auto& c : cookies_) {
        if (c.name == name && c.domain == normalize_domain(domain) && c.path == path) {
            return c;
        }
    }
    return std::nullopt;
}

std::vector<Cookie> Store::for_request(const std::string& host, bool https,
                                       const std::string& path) const {
    const auto now = std::chrono::system_clock::now();
    const std::string request_host = to_lower(host);
    const std::string request_path = path.substr(0, path.find_first_of("?#"));
    std::vector<Cookie> out;
    for (const auto& c : cookies_) {
        if (c.expires.has_value() && *c.expires <= now)
            continue;  // expired
        if (c.secure && !https)
            continue;
        if (!domain_matches(c, request_host))
            continue;
        if (!path_matches(c.path, request_path))
            continue;
        out.push_back(c);
    }
    std::sort(out.begin(), out.end(), [](const Cookie& a, const Cookie& b) {
        if (a.path.size() != b.path.size())
            return a.path.size() > b.path.size();
        return a.name < b.name;
    });
    return out;
}

bool Store::remove(const std::string& domain, const std::string& name) {
    const std::string d = normalize_domain(domain);
    auto it = cookies_.begin();
    bool removed = false;
    while (it != cookies_.end()) {
        if (it->name == name && it->domain == d) {
            it = cookies_.erase(it);
            removed = true;
        } else {
            ++it;
        }
    }
    if (removed)
        save(nullptr);
    return removed;
}

void Store::clear() {
    if (cookies_.empty())
        return;
    cookies_.clear();
    save(nullptr);
}

bool Store::save(std::string* err) const {
    std::string content;
    for (const auto& c : cookies_) {
        long exp = !c.expires.has_value()
                       ? 0L
                       : static_cast<long>(std::chrono::system_clock::to_time_t(*c.expires));
        content += c.domain + "\t" + (c.host_only ? "0" : "1") + "\t" + c.path + "\t" +
                   (c.secure ? "1" : "0") + "\t" + std::to_string(exp) + "\t" + c.name + "\t" +
                   c.value + "\n";
    }

    std::string tmp = dir_ + "/cookies.txt.tmpXXXXXX";  // unique per writer
    int fd = ::mkostemp(tmp.data(), O_CLOEXEC);
    if (fd < 0) {
        if (err)
            *err = "open temp failed: " + std::string(std::strerror(errno));
        return false;
    }
    size_t off = 0;
    bool ok = true;
    while (off < content.size()) {
        ssize_t n = ::write(fd, content.data() + off, content.size() - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            ok = false;
            break;
        }
        off += static_cast<size_t>(n);
    }
    if (ok && (fchmod(fd, 0600) != 0 || fsync(fd) != 0))
        ok = false;
    ::close(fd);
    if (!ok) {
        ::unlink(tmp.c_str());
        if (err)
            *err = "write temp failed: " + std::string(std::strerror(errno));
        return false;
    }
    const std::string fpath = dir_ + "/cookies.txt";
    if (rename(tmp.c_str(), fpath.c_str()) != 0) {
        ::unlink(tmp.c_str());
        if (err)
            *err = "rename failed: " + std::string(std::strerror(errno));
        return false;
    }
    struct stat st{};
    if (stat(fpath.c_str(), &st) != 0 || (st.st_mode & 0777) != 0600) {
        if (err)
            *err = "cookies.txt mode is not 0600 after save";
        return false;
    }
    return true;
}

}  // namespace gp::cookies