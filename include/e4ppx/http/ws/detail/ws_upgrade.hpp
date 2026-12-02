#pragma once

#include "e4ppx/http/ws/handshake.hpp"
#include <charconv>
#include <stdexcept>

namespace e4ppx::http::ws::detail {

inline std::string_view next_line(std::string_view& block) {
    auto end = block.find("\r\n");
    if (end == block.npos) throw std::runtime_error("Incomplete WebSocket upgrade headers");
    auto line = block.substr(0, end);
    block.remove_prefix(end + 2);
    return line;
}

struct deflate_parameters {
    int server_window_bits{}; // zero until the server accepts the extension
    bool server_no_context_takeover{};
};

inline int parse_window_bits(std::string_view value) {
    // RFC 6455 permits both a token and a quoted, escaped token.
    const bool quoted = value.size() >= 2 && value.front() == '"' && value.back() == '"';
    if (quoted) { value.remove_prefix(1); value.remove_suffix(1); }
    int result = 0;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (quoted && value[i] == '\\' && ++i == value.size()) return 0;
        const char c = value[i];
        if (c < '0' || c > '9' || (result == 0 && c == '0') || result > 1) return 0;
        result = result * 10 + (c - '0');
    }
    return result >= 8 && result <= 15 ? result : 0;
}

inline deflate_parameters negotiate_deflate(std::string_view value) {
    auto delimiter = value.find(';');
    if (trim_ows(value.substr(0, delimiter)) != "permessage-deflate")
        throw std::runtime_error("Unexpected WebSocket extension");
    deflate_parameters result;
    bool client_no_context{};
    while (delimiter != value.npos) {
        value.remove_prefix(delimiter + 1);
        delimiter = value.find(';');
        auto part = trim_ows(value.substr(0, delimiter));
        if (part == "server_no_context_takeover" && !result.server_no_context_takeover) {
            result.server_no_context_takeover = true;
        } else if (part == "client_no_context_takeover" && !client_no_context) {
            client_no_context = true;
        } else {
            auto equal = part.find('=');
            if (equal == part.npos || trim_ows(part.substr(0, equal)) != "server_max_window_bits" ||
                result.server_window_bits != 0 ||
                !(result.server_window_bits = parse_window_bits(trim_ows(part.substr(equal + 1)))))
                throw std::runtime_error("Invalid or repeated permessage-deflate parameter");
        }
    }
    if (!result.server_window_bits) result.server_window_bits = 15;
    return result;
}

// Returns false for an interim 1xx response preceding the upgrade.
inline bool check_upgrade(std::string_view headers, const handshake& challenge, std::string_view protocol,
                          deflate_parameters* compression = nullptr) {
    const auto status = next_line(headers);
    if (!status.starts_with("HTTP/1.1 ") || status.size() < 12 ||
        (status.size() > 12 && status[12] != ' '))
        throw std::runtime_error("Invalid WebSocket HTTP status line");
    int code{};
    const auto [end, err] = std::from_chars(status.data() + 9, status.data() + 12, code);
    if (err != std::errc{} || end != status.data() + 12 || code < 100 || code > 999)
        throw std::runtime_error("Invalid WebSocket HTTP status code");
    if (code >= 200) throw std::runtime_error("WebSocket upgrade refused (HTTP " + std::to_string(code) + ")");

    bool upgrade{}, connection{}, accepted{}, selected{};
    for (;;) {
        const auto line = next_line(headers);
        if (line.empty()) break;
        const auto colon = line.find(':');
        if (colon == line.npos || !is_token(line.substr(0, colon)))
            throw std::runtime_error("Invalid WebSocket HTTP header");
        const auto name = line.substr(0, colon);
        const auto value = trim_ows(line.substr(colon + 1));
        if (std::any_of(value.begin(), value.end(), [](unsigned char ch) {
                return (ch < 32 && ch != '\t') || ch == 127;
            })) throw std::runtime_error("Invalid byte in WebSocket HTTP header");
        if (code != 101) continue;
        if (ascii_equal(name, "Upgrade")) upgrade |= has_token(value, "websocket");
        else if (ascii_equal(name, "Connection")) connection |= has_token(value, "upgrade");
        else if (ascii_equal(name, "Sec-WebSocket-Accept")) {
            if (accepted || !challenge.accept(value)) throw std::runtime_error("Invalid Sec-WebSocket-Accept");
            accepted = true;
        } else if (ascii_equal(name, "Sec-WebSocket-Protocol")) {
            if (selected || protocol.empty() || value != protocol)
                throw std::runtime_error("WebSocket subprotocol mismatch");
            selected = true;
        } else if (ascii_equal(name, "Sec-WebSocket-Extensions")) {
            if (!compression || compression->server_window_bits)
                throw std::runtime_error("Unexpected or repeated WebSocket extension");
            *compression = negotiate_deflate(value);
        }
    }
    if (code != 101) return false;
    if (!upgrade || !connection || !accepted || (!protocol.empty() && !selected))
        throw std::runtime_error("Missing or invalid WebSocket upgrade headers");
    return true;
}
} // namespace e4ppx::http::ws::detail
