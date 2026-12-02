#pragma once

#include <zlib-ng.h>
#include <wslay/wslay.h>
#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace e4ppx::http::ws::detail {

struct invalid_payload {
    wslay_status_code code;
};

// wslay validates uncompressed text. Compressed text is checked after inflation.
inline bool valid_utf8(std::string_view text) noexcept {
    for (std::size_t i = 0; i < text.size();) {
        auto lead = static_cast<unsigned char>(text[i++]);
        if (lead < 0x80) continue;
        if (lead < 0xc2 || lead > 0xf4) return false;
        const unsigned trailing = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
        if (text.size() - i < trailing) return false;
        const auto first = static_cast<unsigned char>(text[i]);
        if ((lead == 0xe0 && first < 0xa0) || (lead == 0xed && first > 0x9f) ||
            (lead == 0xf0 && first < 0x90) || (lead == 0xf4 && first > 0x8f)) return false;
        for (unsigned j = 0; j < trailing; ++j)
            if ((static_cast<unsigned char>(text[i++]) & 0xc0) != 0x80) return false;
    }
    return true;
}

class deflate_codec final {
    static constexpr std::array<std::uint8_t, 4> sync_tail{0, 0, 255, 255};
    zng_stream incoming_{};
    zng_stream outgoing_{};
    bool reset_incoming_;

    void inflate_part(std::span<const std::uint8_t> bytes, std::string& output, std::size_t max_message_size) {
        incoming_.next_in = bytes.data();
        incoming_.avail_in = static_cast<std::uint32_t>(bytes.size());
        std::array<std::uint8_t, 8192> chunk;
        do {
            const auto before = incoming_.avail_in;
            incoming_.next_out = chunk.data();
            incoming_.avail_out = static_cast<std::uint32_t>(chunk.size());
            const int rc = zng_inflate(&incoming_, Z_NO_FLUSH);
            const auto produced = chunk.size() - incoming_.avail_out;
            if (produced > max_message_size - output.size())
                throw invalid_payload{WSLAY_CODE_MESSAGE_TOO_BIG};
            output.append(reinterpret_cast<const char*>(chunk.data()), produced);
            if (rc == Z_STREAM_END) {
                // A BFINAL block can precede the final empty stored block (RFC 7692 7.2.3.4).
                if (zng_inflateResetKeep(&incoming_) != Z_OK)
                    throw std::runtime_error("Cannot continue WebSocket inflater");
            } else if (rc != Z_OK && rc != Z_BUF_ERROR) {
                throw invalid_payload{WSLAY_CODE_PROTOCOL_ERROR};
            }
            if (incoming_.avail_in && before == incoming_.avail_in && !produced)
                throw invalid_payload{WSLAY_CODE_PROTOCOL_ERROR};
        } while (incoming_.avail_in || incoming_.avail_out == 0);
    }

public:
    deflate_codec(int server_window_bits, bool server_no_context_takeover)
        : reset_incoming_(server_no_context_takeover) {
        if (zng_inflateInit2(&incoming_, -server_window_bits) != Z_OK)
            throw std::runtime_error("Cannot initialize WebSocket inflater");
    }
    deflate_codec(const deflate_codec&) = delete;
    deflate_codec& operator=(const deflate_codec&) = delete;
    ~deflate_codec() {
        zng_inflateEnd(&incoming_);
        if (outgoing_.state) zng_deflateEnd(&outgoing_);
    }

    std::string decode_text(std::span<const std::uint8_t> data, std::size_t max_message_size) {
        std::string text;
        inflate_part(data, text, max_message_size);
        // The sender removes only LEN/NLEN of the final empty, byte-aligned stored block.
        if (zng_inflateSyncPoint(&incoming_) != 1)
            throw invalid_payload{WSLAY_CODE_PROTOCOL_ERROR};
        inflate_part(sync_tail, text, max_message_size);
        if (!valid_utf8(text)) throw invalid_payload{WSLAY_CODE_INVALID_FRAME_PAYLOAD_DATA};
        if (reset_incoming_ && zng_inflateReset(&incoming_) != Z_OK)
            throw std::runtime_error("Cannot reset WebSocket inflater");
        return text;
    }

    std::string encode_text(std::string_view text) {
        // A sender may start each compressed message with an empty dictionary even
        // when takeover is allowed. A rejected queue write cannot desynchronize the peer.
        const int initialized = outgoing_.state ? zng_deflateReset(&outgoing_) :
            zng_deflateInit2(&outgoing_, Z_BEST_SPEED, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
        if (initialized != Z_OK) throw std::runtime_error("Cannot initialize WebSocket deflater");
        outgoing_.next_in = reinterpret_cast<const std::uint8_t*>(text.data());
        outgoing_.avail_in = static_cast<std::uint32_t>(text.size());
        std::string output;
        std::array<std::uint8_t, 8192> chunk;
        do {
            outgoing_.next_out = chunk.data();
            outgoing_.avail_out = static_cast<std::uint32_t>(chunk.size());
            if (zng_deflate(&outgoing_, Z_SYNC_FLUSH) != Z_OK)
                throw std::runtime_error("WebSocket deflate failed");
            output.append(reinterpret_cast<const char*>(chunk.data()), chunk.size() - outgoing_.avail_out);
        } while (outgoing_.avail_in || outgoing_.avail_out == 0);
        const std::string_view end{reinterpret_cast<const char*>(sync_tail.data()), sync_tail.size()};
        if (!output.ends_with(end)) throw std::runtime_error("WebSocket deflate flush failed");
        output.resize(output.size() - sync_tail.size());
        return output;
    }
};

} // namespace e4ppx::http::ws::detail
