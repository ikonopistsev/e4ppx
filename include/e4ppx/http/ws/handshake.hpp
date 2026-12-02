#pragma once

#include "e4ppx/ssl/base64.hpp"
#include "e4ppx/ssl/rand.hpp"
#include <openssl/sha.h>
#include <event2/http.h>
#include <algorithm>
#include <array>
#include <string>
#include <string_view>

namespace e4ppx::http::ws {

namespace detail {
inline bool ascii_equal(std::string_view a, std::string_view b) noexcept {
    auto lower = [](unsigned char ch) { return ch >= 'A' && ch <= 'Z' ? ch + ('a' - 'A') : ch; };
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(),
        [lower](char x, char y) { return lower(x) == lower(y); });
}

inline std::string_view trim_ows(std::string_view text) noexcept {
    const auto first = text.find_first_not_of(" \t");
    if (first == text.npos) return {};
    return text.substr(first, text.find_last_not_of(" \t") - first + 1);
}

inline bool has_token(std::string_view list, std::string_view wanted) noexcept {
    while (!list.empty()) {
        auto sep = list.find(',');
        if (ascii_equal(trim_ows(list.substr(0, sep)), wanted)) return true;
        if (sep == list.npos) break;
        list.remove_prefix(sep + 1);
    }
    return false;
}

inline bool is_token(std::string_view text) noexcept {
    constexpr std::string_view symbols("!#$%&'*+-.^_" "\x60" "|~");
    return !text.empty() && std::all_of(text.begin(), text.end(), [symbols](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
               (c >= 'a' && c <= 'z') || symbols.find(static_cast<char>(c)) != symbols.npos;
    });
}
} // namespace detail

struct handshake {
    std::string key_;

    static std::string create_accept_key(std::string_view key) {
        std::string guid(key);
        guid += "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        std::array<unsigned char, SHA_DIGEST_LENGTH> digest;
        if (!SHA1(reinterpret_cast<const unsigned char*>(guid.data()), guid.size(), digest.data()))
            throw std::runtime_error("Cannot compute WebSocket accept key");
        return openssl::b64enc{}(digest.data(), static_cast<int>(digest.size()));
    }
    static std::string create_client_key() {
        std::array<unsigned char, 16> nonce;
        openssl::rand{}(nonce.data(), nonce.size());
        return openssl::b64enc{}(nonce.data(), static_cast<int>(nonce.size()));
    }
    std::string create_key() {
        auto key = create_client_key();
        key_ = create_accept_key(key);
        return key;
    }
    bool accept(std::string_view header) const noexcept { return !key_.empty() && header == key_; }
    bool accept(const char* header) const noexcept { return header && accept(std::string_view(header)); }

    template<class Request> requires requires(const Request& req) { req.input_headers(); }
    bool accept(const Request& req) const noexcept {
        auto header = [&](const char* name) -> std::string_view {
            const char* value = evhttp_find_header(req.input_headers(), name);
            return value ? value : "";
        };
        return req.get_response_code() == 101 && accept(header("Sec-WebSocket-Accept")) &&
               detail::has_token(header("Upgrade"), "websocket") &&
               detail::has_token(header("Connection"), "upgrade");
    }
    void clear() noexcept { key_.clear(); }
};
} // namespace e4ppx::http::ws
