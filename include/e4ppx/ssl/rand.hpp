#pragma once

#include <openssl/rand.h>
#include <limits>
#include <stdexcept>

namespace e4ppx::openssl {

struct rand {
    void operator()(unsigned char* out, std::size_t size) const {
        if (size > static_cast<std::size_t>((std::numeric_limits<int>::max)()) ||
            RAND_bytes(out, static_cast<int>(size)) != 1)
            throw std::runtime_error("RAND_bytes failed");
    }
    static void poll() {
        if (RAND_poll() != 1) throw std::runtime_error("RAND_poll failed");
    }
};
} // namespace e4ppx::openssl
