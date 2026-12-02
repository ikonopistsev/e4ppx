#pragma once

#include "e4ppx/http/ws/client.hpp"
#include "e4ppx/http/ws/evwslay.hpp"
#include "e4ppx/ssl/bev.hpp"
#include "e4pp/uri.hpp"
#include "ws_upgrade.hpp"
#include "ws_resolver.hpp"
#if E4PPX_HAS_DEFLATE
#include "ws_deflate.hpp"
#endif
#include <event2/bufferevent_ssl.h>
#include <event2/util.h>
#include <algorithm>
#include <chrono>
#include <optional>

namespace e4ppx::http::ws {

inline endpoint endpoint::parse(std::string_view url) {
    if (url.empty() || std::any_of(url.begin(), url.end(), [](unsigned char c) { return c <= 32 || c == 127; }))
        throw std::invalid_argument("Invalid WebSocket server URL");
    e4pp::uri uri(url);
    endpoint ep;
    ep.tls = detail::ascii_equal(uri.scheme(), "wss") || detail::ascii_equal(uri.scheme(), "https");
    if (!ep.tls && !(detail::ascii_equal(uri.scheme(), "ws") || detail::ascii_equal(uri.scheme(), "http")))
        throw std::invalid_argument("Expected a ws:// or wss:// server URL");
    if (uri.host().empty() || evhttp_uri_get_userinfo(uri.handle()) || evhttp_uri_get_fragment(uri.handle()))
        throw std::invalid_argument("Invalid WebSocket authority or fragment");
    const auto rest = url.substr(url.find(':') + 1);
    if (!rest.starts_with("//")) throw std::invalid_argument("Missing WebSocket authority");
    const auto authority = rest.substr(2, rest.substr(2).find_first_of("/?"));
    auto host = uri.host();
    if (host.starts_with('[') && host.ends_with(']')) {
        host = host.substr(1, host.size() - 2);
    } else if (host.find('%') != host.npos) {
        throw std::invalid_argument("Escaped DNS name in WebSocket URL");
    }
    if (authority.ends_with(':') || uri.port() == 0) throw std::invalid_argument("Invalid WebSocket server port");
    ep.host = host;
    ep.port = static_cast<std::uint16_t>(uri.port() < 0 ? (ep.tls ? 443 : 80) : uri.port());
    ep.authority = authority;
    ep.target = uri.request_target();
    return ep;
}

namespace detail {
using namespace std::chrono_literals;
inline constexpr std::size_t max_headers = 16 * 1024;
inline constexpr auto connect_timeout = 10s;
inline constexpr timeval close_timeout{3, 0};

constexpr std::chrono::microseconds tcp_attempt_timeout(std::chrono::microseconds remaining,
                                                       std::int64_t addresses) noexcept {
    if (remaining <= 0us || addresses <= 0) return 0us;
    constexpr std::chrono::microseconds max_intermediate = 2s;
    // Leave time after TCP for the TLS handshake and HTTP upgrade.
    const auto handshake = (std::min)(remaining / 3, max_intermediate);
    const auto share = (remaining - handshake) / addresses;
    return (std::max)(1us, addresses == 1 ? share : (std::min)(share, max_intermediate));
}

static_assert(tcp_attempt_timeout(10s, 6) == 1'333'333us);
static_assert(tcp_attempt_timeout(900ms, 3) == 200ms);
static_assert(tcp_attempt_timeout(10s, 1) == 8s);

inline std::string transport_error(bufferevent* bev, bool tls, short events) {
    if (tls) {
        if (auto* ssl = bufferevent_openssl_get_ssl(bev)) {
            long verify = SSL_get_verify_result(ssl);
            if (verify != X509_V_OK) return std::string("TLS verification: ") + X509_verify_cert_error_string(verify);
        }
        if (auto error = bufferevent_get_openssl_error(bev)) {
            if (auto* reason = ERR_reason_error_string(error)) return std::string("TLS: ") + reason;
            return "TLS connection failed";
        }
    }
    if (events & BEV_EVENT_TIMEOUT) return "Transport timeout";
    if (events & BEV_EVENT_EOF) return "Peer closed the transport";
    const auto error = EVUTIL_SOCKET_ERROR();
    return error ? std::string("Socket: ") + evutil_socket_error_to_string(error) : "Transport error";
}
} // namespace detail

template<class Receiver>
struct client<Receiver>::connection final {
    detail::callback_lifetime<connection> lifetime;
    struct frame_message {
        connection* self;
        void operator()(wslay_opcode op, std::span<const std::uint8_t> bytes, bool compressed) const {
            auto guard = self->lifetime.enter();
            if (op == WSLAY_TEXT_FRAME) {
#if E4PPX_HAS_DEFLATE
                if (compressed) {
                    std::string text;
                    try { text = self->codec->decode_text(bytes, default_max_message_size); }
                    catch (const detail::invalid_payload& error) {
                        self->arm_close_deadline();
                        if (self->websocket->fail(error.code) != 0) self->finish("Invalid compressed WebSocket text");
                        return;
                    }
                    self->receiver.text(text);
                    return;
                }
#else
                (void)compressed;
#endif
                const auto text = bytes.empty() ? std::string_view{} :
                    std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
                self->receiver.text(text);
            } else if (op == WSLAY_CONNECTION_CLOSE) {
                self->arm_close_deadline();
            } else if (op == WSLAY_BINARY_FRAME) {
                self->finish("Unsupported binary WebSocket message");
            }
        }
    };
    struct frame_closed {
        connection* self;
        void operator()(const close_info& info) const noexcept {
            auto guard = self->lifetime.enter();
            try {
                auto cause = info.cause;
                if (info.events && self->remote.tls) {
                    auto* ssl = bufferevent_openssl_get_ssl(self->stream);
                    if ((info.events & (BEV_EVENT_ERROR | BEV_EVENT_TIMEOUT)) ||
                        !(SSL_get_shutdown(ssl) & SSL_RECEIVED_SHUTDOWN)) cause = close_cause::transport;
                }
                switch (cause) {
                case close_cause::transport:
                    self->finish(detail::transport_error(self->stream.handle(), self->remote.tls, info.events));
                    break;
                case close_cause::local: self->end_websocket("Local WebSocket close"); break;
                case close_cause::peer:
                    self->end_websocket("Peer WebSocket close " + std::to_string(info.received_code)); break;
                case close_cause::framing:
                    self->finish("WebSocket protocol error " + std::to_string(info.sent_code)); break;
                case close_cause::callback:
                    if (info.exception) std::rethrow_exception(info.exception);
                    self->finish("WebSocket message handler failed");
                    break;
                }
            } catch (const std::exception& e) { self->finish(e.what()); }
              catch (...) { self->finish("WebSocket message handler failed"); }
        }
    };

    using frames = evwslay<frame_message, frame_closed>;
    endpoint remote;
    std::string protocol;
    Receiver receiver;
    openssl::session_cache* sessions;
    std::uint64_t session_generation{};
    std::chrono::steady_clock::time_point tls_connected{};
    detail::resolver lookup;
    detail::resolver::addresses addresses;
    const evutil_addrinfo* next_address{};
    std::int64_t addresses_left{};
    std::chrono::steady_clock::time_point connect_deadline;
    e4pp::bev tcp;
    e4pp::bev stream;
    std::unique_ptr<event, decltype(&event_free)> timer{nullptr, event_free};
    std::unique_ptr<event, decltype(&event_free)> shutdown_ready{nullptr, event_free};
    std::string close_reason;
    std::optional<frames> websocket;
    bool offer_deflate{};
#if E4PPX_HAS_DEFLATE
    std::optional<detail::deflate_codec> codec;
#endif
    handshake challenge;
    std::string request;
    std::size_t consumed_headers{};

    connection(endpoint remote, std::string_view protocol, Receiver& source, openssl::session_cache* cache)
        : remote(std::move(remote)), protocol(protocol), receiver(source), sessions(cache) {}

    ~connection() { cancel(); }

    void cancel() noexcept {
        lookup.reset();
        next_address = nullptr;
        addresses.reset();
        if (tcp) tcp.set_cb(nullptr, nullptr, nullptr, nullptr);
        tcp.reset();
        websocket.reset();
#if E4PPX_HAS_DEFLATE
        codec.reset();
#endif
        shutdown_ready.reset();
        timer.reset();
        if (stream) bufferevent_setcb(stream.handle(), nullptr, nullptr, nullptr, nullptr);
        stream.reset();
    }

    void finish(std::string_view reason) noexcept {
        if (!timer) return;
        cancel();
        try { receiver.closed(reason); } catch (...) {}
    }

    static void deadline(evutil_socket_t, short, void* arg) noexcept {
        auto* self = static_cast<connection*>(arg);
        auto guard = self->lifetime.enter();
        self->finish((self->websocket || !self->close_reason.empty()) ? "WebSocket close timed out" : "WebSocket connection timed out");
    }

    static void on_read(bufferevent*, void* arg) noexcept {
        auto* self = static_cast<connection*>(arg);
        auto guard = self->lifetime.enter();
        try { self->read_upgrade(); }
        catch (const std::exception& e) { self->finish(e.what()); }
        catch (...) { self->finish("WebSocket upgrade handler failed"); }
    }

    static void on_event(bufferevent* bev, short what, void* arg) noexcept {
        auto* self = static_cast<connection*>(arg);
        auto guard = self->lifetime.enter();
        try {
            if (what & (BEV_EVENT_ERROR | BEV_EVENT_EOF | BEV_EVENT_TIMEOUT)) {
                if (evbuffer_get_length(bufferevent_get_input(bev))) self->read_upgrade();
                if (self->websocket) self->websocket->transport_event(what);
                else if (self->stream) self->finish(detail::transport_error(bev, self->remote.tls, what));
            } else if (what & BEV_EVENT_CONNECTED) {
                if (self->remote.tls) {
                    auto* ssl = bufferevent_openssl_get_ssl(bev);
                    if (!ssl || !SSL_is_init_finished(ssl) || SSL_get_verify_result(ssl) != X509_V_OK)
                        throw std::runtime_error("TLS peer verification failed");
                    if (self->sessions) self->tls_connected = std::chrono::steady_clock::now();
                }
                self->stream.write(self->request);
            }
        } catch (const std::exception& e) { self->finish(e.what()); }
          catch (...) { self->finish("WebSocket transport callback failed"); }
    }

    void prepare(e4pp::queue_handle_type queue, const openssl::client_options& options) {
        auto key = challenge.create_key();
        request = "GET " + remote.target + " HTTP/1.1\r\nHost: " + remote.authority +
            "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Key: " + key + "\r\n";
        if (!protocol.empty()) request += "Sec-WebSocket-Protocol: " + protocol + "\r\n";
        if (offer_deflate) request += "Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover\r\n";
        request += "Origin: " + std::string(remote.tls ? "https://" : "http://") + remote.authority + "\r\n\r\n";

        if (remote.tls) {
            auto ctx = openssl::context::create_client(options);
            openssl::session ssl(ctx.handle());
            ssl.set_hostname(remote.host);
            // libevent owns the SSL even if construction fails with CLOSE_ON_FREE.
            stream = openssl::bev::create(ssl.release(), queue, -1, BUFFEREVENT_SSL_CONNECTING,
                e4pp::bev_close_on_free | e4pp::bev_defer_callbacks);
        } else if (!options.empty()) {
            throw std::invalid_argument("TLS files require a wss:// server URL");
        }
        timer.reset(evtimer_new(queue, deadline, this));
        connect_deadline = std::chrono::steady_clock::now() + detail::connect_timeout;
        const auto timeout = e4pp::make_timeval(detail::connect_timeout);
        if (!timer || evtimer_add(timer.get(), &timeout) < 0)
            throw std::runtime_error("Cannot start WebSocket connect timer");
    }

    static void resolved(int status, detail::resolver::addresses result, void* arg) noexcept {
        auto* self = static_cast<connection*>(arg);
        auto guard = self->lifetime.enter();
        try {
            if (status) {
                self->finish(std::string("DNS: ") + evutil_gai_strerror(status));
                return;
            }
            self->addresses = std::move(result);
            self->next_address = self->addresses.get();
            for (auto* entry = self->next_address; entry; entry = entry->ai_next) ++self->addresses_left;
            self->dial_next("No TCP address for WebSocket server");
        } catch (const std::exception& e) { self->finish(e.what()); }
    }

    void dial_next(std::string error) {
        while (next_address) {
            const auto remaining = std::chrono::duration_cast<std::chrono::microseconds>(
                connect_deadline - std::chrono::steady_clock::now());
            const auto attempt = detail::tcp_attempt_timeout(remaining, addresses_left--);
            if (attempt.count() == 0) {
                finish("WebSocket connection timed out");
                return;
            }
            const auto* address = next_address;
            next_address = address->ai_next;
            if (tcp) tcp.set_cb(nullptr, nullptr, nullptr, nullptr);
            tcp.attach(bufferevent_socket_new(event_get_base(timer.get()), -1,
                BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS));
            if (!tcp) throw std::runtime_error("Cannot create TCP connection");
            tcp.set_cb(nullptr, nullptr, on_tcp, this);
            const auto timeout = e4pp::make_timeval(attempt);
            if (bufferevent_set_timeouts(tcp, nullptr, &timeout) < 0)
                throw std::runtime_error("Cannot set TCP connect timeout");
            if (bufferevent_socket_connect(tcp, address->ai_addr, static_cast<int>(address->ai_addrlen)) == 0)
                return;
            error = detail::transport_error(tcp, false, BEV_EVENT_ERROR);
        }
        finish(error);
    }

    static void on_tcp(bufferevent* bev, short what, void* arg) noexcept {
        auto* self = static_cast<connection*>(arg);
        auto guard = self->lifetime.enter();
        try {
            if (what & (BEV_EVENT_ERROR | BEV_EVENT_EOF | BEV_EVENT_TIMEOUT))
                self->dial_next(detail::transport_error(bev, false, what));
            else if (what & BEV_EVENT_CONNECTED)
                self->tcp_connected();
        } catch (const std::exception& e) { self->finish(e.what()); }
    }

    void tcp_connected() {
        next_address = nullptr;
        addresses.reset();
        tcp.set_cb(nullptr, nullptr, nullptr, nullptr);
        if (remote.tls) {
            // Transfer the connected socket to the preconfigured TLS session.
            // Certificate and handshake failures terminate this connection.
            if (sessions) session_generation = sessions->offer(bufferevent_openssl_get_ssl(stream), remote.host, remote.port);
            tcp.disable(EV_READ | EV_WRITE);
            const auto fd = tcp.get_fd();
            tcp.set(-1);
            const int status = bufferevent_setfd(stream, fd);
            if (SSL_get_fd(bufferevent_openssl_get_ssl(stream)) < 0) {
                evutil_closesocket(fd);
                throw std::runtime_error("Cannot bind TLS to the TCP socket");
            }
            tcp.reset();
            if (status != 0) throw std::runtime_error("Cannot start TLS handshake");
        } else {
            tcp.swap(stream);
            if (bufferevent_set_timeouts(stream, nullptr, nullptr) < 0)
                throw std::runtime_error("Cannot clear TCP connect timeout");
        }
        stream.set_cb(on_read, nullptr, on_event, this);
        stream.set_watermark(EV_READ, 0, detail::max_headers);
        stream.enable(EV_READ | EV_WRITE);
        if (!remote.tls) stream.write(request);
    }

    void read_upgrade() {
        auto* bev = stream.handle();
        auto* input = bufferevent_get_input(bev);
        for (;;) {
            auto at = evbuffer_search(input, "\r\n\r\n", 4, nullptr);
            if (at.pos < 0) {
                if (evbuffer_get_length(input) + consumed_headers >= detail::max_headers)
                    throw std::runtime_error("WebSocket upgrade headers too large");
                return;
            }
            const auto length = static_cast<std::size_t>(at.pos) + 4;
            consumed_headers += length;
            if (consumed_headers > detail::max_headers) throw std::runtime_error("WebSocket upgrade headers too large");
            auto* bytes = evbuffer_pullup(input, static_cast<ev_ssize_t>(length));
            if (!bytes) throw std::bad_alloc();
            detail::deflate_parameters deflate;
            bool accepted = detail::check_upgrade({reinterpret_cast<const char*>(bytes), length}, challenge, protocol,
                                                  offer_deflate ? &deflate : nullptr);
            evbuffer_drain(input, length);
            if (!accepted) continue;

            evtimer_del(timer.get());
            bufferevent_setwatermark(bev, EV_READ, 0, 0);
#if E4PPX_HAS_DEFLATE
            if (deflate.server_window_bits) codec.emplace(deflate.server_window_bits, deflate.server_no_context_takeover);
#endif
            websocket.emplace(*bev, frame_message{this}, frame_closed{this}, default_max_message_size,
                              deflate.server_window_bits != 0);
            receiver.opened();
            return;
        }
    }

    void arm_close_deadline() {
        if (!evtimer_pending(timer.get(), nullptr) && evtimer_add(timer.get(), &detail::close_timeout) < 0)
            throw std::runtime_error("Cannot start WebSocket close timer");
    }

    static void retry_tls_shutdown(evutil_socket_t, short, void* arg) noexcept {
        auto* self = static_cast<connection*>(arg);
        auto guard = self->lifetime.enter();
        self->send_close_notify();
    }

    // libevent frees the SSL without sending close_notify. On an orderly WS
    // close, finish writing that alert on the nonblocking socket before release.
    void send_close_notify() noexcept {
        auto* bev = stream.handle();
        auto* ssl = bufferevent_openssl_get_ssl(bev);
        ERR_clear_error();
        const int result = SSL_shutdown(ssl);
        if (result >= 0) { // our alert was sent
            if (sessions) sessions->remember(ssl, session_generation, tls_connected);
            finish(close_reason);
            return;
        }
        const int error = SSL_get_error(ssl, result);
        if (error != SSL_ERROR_WANT_WRITE && error != SSL_ERROR_WANT_READ) {
            finish("TLS shutdown failed");
            return;
        }
        shutdown_ready.reset(event_new(bufferevent_get_base(bev), bufferevent_getfd(bev),
            error == SSL_ERROR_WANT_WRITE ? EV_WRITE : EV_READ, retry_tls_shutdown, this));
        if (!shutdown_ready || event_add(shutdown_ready.get(), nullptr) < 0)
            finish("Cannot wait for TLS close_notify");
    }

    void end_websocket(std::string reason) {
        if (!remote.tls) { finish(reason); return; }
        arm_close_deadline();
        close_reason = std::move(reason);
        websocket.reset();
        bufferevent_disable(stream.handle(), EV_READ | EV_WRITE);
        send_close_notify();
    }

    int graceful_close() {
        if (!close_reason.empty()) return WSLAY_ERR_NO_MORE_MSG;
        if (!websocket) { finish("Local close before WebSocket upgrade"); return 0; }
        try { arm_close_deadline(); }
        catch (const std::exception& e) { finish(e.what()); return WSLAY_ERR_CALLBACK_FAILURE; }
        return websocket->close();
    }
};

template<class Receiver>
client<Receiver>::client(e4pp::queue_handle_type queue, e4pp::dns_handle_type dns, Receiver receiver,
                         openssl::session_cache* sessions)
    : queue_(queue), dns_(dns), receiver_(std::forward<Receiver>(receiver)), sessions_(sessions) {
    static_assert(std::is_copy_constructible_v<Receiver>, "Pass a noncopyable receiver by lvalue reference");
    if (!queue_ || !dns_) throw std::invalid_argument("WebSocket client requires an event loop and resolver");
}
template<class Receiver>
client<Receiver>::~client() { reset(); }
template<class Receiver>
void client<Receiver>::open(std::string_view url, std::string_view protocol, const openssl::client_options& options) {
    open(url, protocol, options, false);
}
template<class Receiver>
void client<Receiver>::open(std::string_view url, std::string_view protocol, const openssl::client_options& options,
                  bool permessage_deflate) {
    if (!protocol.empty() && !detail::is_token(protocol)) throw std::invalid_argument("Invalid WebSocket subprotocol");
    options.validate();
    auto next = std::make_unique<connection>(endpoint::parse(url), protocol, receiver_, sessions_);
#if E4PPX_HAS_DEFLATE
    next->offer_deflate = permessage_deflate;
#else
    (void)permessage_deflate;
#endif
    next->prepare(queue_, options);
    reset();
    active_ = std::move(next);
    auto* conn = active_.get();
    auto guard = conn->lifetime.enter();
    try { conn->lookup.start(dns_, conn->remote.host.c_str(), conn->remote.port, connection::resolved, conn); }
    catch (const std::exception& e) { conn->finish(e.what()); }
}
template<class Receiver>
int client<Receiver>::send_text(std::string_view text) {
    if (!active_ || !active_->websocket) return WSLAY_ERR_NO_MORE_MSG;
    auto guard = active_->lifetime.enter();
    return active_->websocket->send_text(text);
}
template<class Receiver>
int client<Receiver>::send_compressed_text(std::string_view text) {
#if E4PPX_HAS_DEFLATE
    if (active_ && active_->websocket && active_->codec) {
        auto guard = active_->lifetime.enter();
        if (text.size() > default_max_message_size) return WSLAY_ERR_WOULDBLOCK;
        if (!detail::valid_utf8(text)) return WSLAY_ERR_INVALID_ARGUMENT;
        try {
            const auto payload = active_->codec->encode_text(text);
            const auto* data = reinterpret_cast<const std::uint8_t*>(payload.data());
            return active_->websocket->send(WSLAY_TEXT_FRAME, {data, payload.size()}, true);
        } catch (const std::bad_alloc&) { return WSLAY_ERR_NOMEM; }
          catch (const std::exception&) { return WSLAY_ERR_CALLBACK_FAILURE; }
    }
#endif
    return send_text(text);
}
template<class Receiver>
bool client<Receiver>::tls_session_reused() const noexcept {
    if (!active_ || !active_->remote.tls || !active_->stream) return false;
    auto* ssl = bufferevent_openssl_get_ssl(active_->stream);
    return SSL_is_init_finished(ssl) && SSL_session_reused(ssl);
}
template<class Receiver>
int client<Receiver>::close() {
    if (!active_ || !active_->timer) return WSLAY_ERR_NO_MORE_MSG;
    auto guard = active_->lifetime.enter();
    return active_->graceful_close();
}
template<class Receiver>
void client<Receiver>::reset() noexcept {
    if (!active_) return;
    active_->cancel();
    active_->lifetime.retire(std::move(active_));
}
} // namespace e4ppx::http::ws
