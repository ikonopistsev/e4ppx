#pragma once

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <algorithm>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace e4ppx::openssl {

struct b64enc {
    std::string operator()(const void* input, int size) const {
        if (size < 0 || size > ((std::numeric_limits<int>::max)() / 4 - 1) * 3)
            throw std::length_error("Invalid Base64 input size");
        if (!size) return {};
        const auto length = 4 * ((size + 2) / 3);
        std::string result(static_cast<std::size_t>(length) + 1, '\0');
        if (EVP_EncodeBlock(reinterpret_cast<unsigned char*>(result.data()),
                            static_cast<const unsigned char*>(input), size) != length)
            throw std::runtime_error("Base64 encoding failed");
        result.resize(length);
        return result;
    }

    int encode(const void* input, int size, char* output, int capacity) const {
        if (!output || capacity <= 0) return 0;
        const auto encoded = (*this)(input, size);
        const auto count = (std::min)(encoded.size(), static_cast<std::size_t>(capacity));
        std::memcpy(output, encoded.data(), count);
        return static_cast<int>(count);
    }
};

struct b64dec {
    int decode(const char* input, int size, char* output, int capacity) const noexcept {
        if (!input || size <= 0 || !output || capacity <= 0) return 0;
        using bio = std::unique_ptr<BIO, decltype(&BIO_free_all)>;
        bio filter(BIO_new(BIO_f_base64()), BIO_free_all);
        bio source(BIO_new_mem_buf(input, size), BIO_free_all);
        if (!filter || !source) return 0;
        BIO_set_flags(filter.get(), BIO_FLAGS_BASE64_NO_NL);
        BIO_push(filter.get(), source.release());
        return BIO_read(filter.get(), output, capacity);
    }

    int operator()(std::string_view input, char* output, int capacity) const noexcept {
        if (input.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) return 0;
        return decode(input.data(), static_cast<int>(input.size()), output, capacity);
    }
};
} // namespace e4ppx::openssl
