#pragma once

#include "e4ppx/ssl/context.hpp"
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

struct event_base;
struct evdns_base;

namespace e4ppx::http::ws {

struct endpoint {
    bool tls{};
    std::string host;       // DNS name or unbracketed IP
    std::uint16_t port{};
    std::string authority;  // HTTP Host, including an explicit port
    std::string target;     // path and query in origin-form

    static endpoint parse(std::string_view url);
};

struct callbacks {
    std::function<void()> opened;
    std::function<void(std::string_view)> text;
    std::function<void(std::string_view)> closed;
};

// All operations and callbacks run on the supplied event loop. The caller owns
// the loop and resolver. Callback views are borrowed for the duration of a call.
class client final {
public:
    client(event_base* base, evdns_base* dns, callbacks handlers);
    client(const client&) = delete;
    client& operator=(const client&) = delete;
    ~client();

    // Configuration errors throw before any network I/O. Connection failures
    // are delivered once to closed. A requested subprotocol must be negotiated.
    void open(std::string_view url, std::string_view subprotocol, const openssl::client_options& tls = {});
    // Offer RFC 7692 only when explicitly requested and the codec is built in.
    void open(std::string_view url, std::string_view subprotocol, const openssl::client_options& tls,
              bool permessage_deflate);
    int send_text(std::string_view message);
    // Sends an ordinary text frame when permessage-deflate was not negotiated.
    int send_compressed_text(std::string_view message);
    int close();
    void reset() noexcept;  // immediate, silent cancellation

private:
    struct connection;
    event_base* base_;
    evdns_base* dns_;
    callbacks handlers_;
    std::unique_ptr<connection> active_;
};
} // namespace e4ppx::http::ws
