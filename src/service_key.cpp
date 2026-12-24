#include "gp/service_key.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <sstream>
#include <stdexcept>

#include "gp/random.h"

namespace gp::service {

ServiceKey ServiceKey::generate() {
    // No hardcoded fallback exists (M-1): the old code shipped a 32-byte zero
    // constant for debug builds. Here the key is always fresh CSPRNG output,
    // and an all-zero result (astronomically unlikely) is rejected anyway.
    for (int attempt = 0; attempt < 8; ++attempt) {
        auto b = rand::random_bytes(kSize);
        bool all_zero = true;
        for (unsigned char c : b)
            all_zero = all_zero && (c == 0);
        if (!all_zero) {
            ServiceKey k;
            k.bytes_ = std::move(b);
            return k;
        }
    }
    throw std::runtime_error("CSPRNG produced only zero blocks (hardware fault?)");
}

bool ServiceKey::load_from_file(const std::string& path, bool allow_insecure_permissions,
                                std::string* err) {
    // Check the file that is actually read (no stat-then-open window). O_NONBLOCK
    // keeps a FIFO from blocking; it does not affect regular files.
    const int fd = ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (err)
            *err = "cannot open key file: " + path;
        return false;
    }
    auto close_and_fail = [&](const std::string& msg) {
        ::close(fd);
        if (err)
            *err = msg;
        return false;
    };
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
        return close_and_fail("key file is not a regular file: " + path);
    // World/group-readable key files are refused by default. The old design's
    // API key protected the whole service API; a shared file defeats that.
    if ((st.st_mode & 077) != 0 && !allow_insecure_permissions) {
        std::ostringstream oss;
        oss << "key file has group/other permission bits (mode 0" << std::oct
            << (st.st_mode & 07777) << ")";
        return close_and_fail(oss.str() + "; fix with chmod 600 or pass --allow-insecure-key-file");
    }

    // Read one byte more than a key, to notice a longer file.
    std::vector<unsigned char> buf(kSize + 1);
    std::size_t got = 0;
    while (got < buf.size()) {
        ssize_t n = ::read(fd, buf.data() + got, buf.size() - got);
        if (n <= 0)
            break;
        got += static_cast<std::size_t>(n);
    }
    ::close(fd);
    if (got != kSize) {
        if (err) {
            *err = "key file must be exactly " + std::to_string(kSize) + " bytes (got " +
                   (got > kSize ? "more" : std::to_string(got)) + ")";
        }
        return false;
    }
    buf.resize(kSize);
    bool all_zero = true;
    for (unsigned char c : buf)
        all_zero = all_zero && (c == 0);
    if (all_zero) {
        if (err)
            *err = "refusing all-zero key file";
        return false;
    }
    bytes_ = std::move(buf);
    return true;
}

std::string ServiceKey::hex() const {
    return rand::to_hex(bytes_);
}

}  // namespace gp::service
