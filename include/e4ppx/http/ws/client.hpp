#pragma once

#include "e4ppx/ssl/context.hpp"
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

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

// Value receiver for independently supplied functors. Omitted callbacks are no-ops.
template<class Open = std::nullptr_t, class Text = std::nullptr_t, class Close = std::nullptr_t>
struct callbacks {
    Open on_open{};
    Text on_text{};
    Close on_close{};

    void opened() { call(on_open); }
    void text(std::string_view message) { call(on_text, message); }
    void closed(std::string_view reason) { call(on_close, reason); }

private:
    template<class F, class... Args>
    static void call(F& fn, Args... args) {
        if constexpr (!std::is_null_pointer_v<F>) {
            if constexpr (std::is_pointer_v<F>) {
                if (!fn) return;
            }
            fn(args...);
        }
    }
};

// All operations and callbacks run on the supplied event loop. The caller owns
// the loop and resolver. Callback views are borrowed for the duration of a call.
// An lvalue receiver outlives its callbacks. A value receiver is copied into each
// connection so an active callback can reset, replace or destroy the client.
template<class Receiver>
class client final {
public:
    client(event_base* base, evdns_base* dns, Receiver receiver);
    client(event_base*, evdns_base*, std::remove_reference_t<Receiver>&&)
        requires std::is_lvalue_reference_v<Receiver> = delete;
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
    Receiver receiver_;
    std::unique_ptr<connection> active_;
};

template<class Receiver>
client(event_base*, evdns_base*, Receiver&&) -> client<Receiver>;

} // namespace e4ppx::http::ws

#include "detail/client_impl.hpp"
