#pragma once

#include "detail/callback_lifetime.hpp"
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <event2/util.h>
#if defined(_MSC_VER) && !defined(_SSIZE_T_DEFINED)
#include <BaseTsd.h>
typedef SSIZE_T ssize_t;
#define _SSIZE_T_DEFINED
#endif
#include <wslay/wslay.h>

#include <algorithm>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <span>
#include <stdexcept>
#include <string_view>
#include <type_traits>
#include <utility>

namespace e4ppx::http::ws {

inline constexpr std::size_t default_max_message_size = 16 * 1024 * 1024;

enum class close_cause { local, peer, transport, framing, callback };

struct close_info {
    close_cause cause;
    short events{};
    int error{};
    std::uint16_t sent_code{};
    std::uint16_t received_code{};
    std::exception_ptr exception{};
};

// Takes over the callbacks of an upgraded, caller-owned bufferevent.
// Use on its event-loop thread. Payload views are valid during on_message.
// The bufferevent must outlive the adapter or be detached with reset().
template<class OnMessage, class OnClose>
class evwslay {
    struct session {
        detail::callback_lifetime<session> lifetime;
        OnMessage message;
        OnClose closed;
        bufferevent* bev{};
        wslay_event_context_ptr ctx{};
        bool driving{};
        bool local_close{};

        session(OnMessage m, OnClose c) : message(std::move(m)), closed(std::move(c)) {}
        ~session() { if (ctx) wslay_event_context_free(ctx); }

        void detach() noexcept {
            if (bev) {
                bufferevent_setcb(bev, nullptr, nullptr, nullptr, nullptr);
                bev = nullptr;
            }
        }

        void finish(close_info info) noexcept {
            if (!bev) return;
            info.sent_code = wslay_event_get_status_code_sent(ctx);
            info.received_code = wslay_event_get_status_code_received(ctx);
            detach();
            std::invoke(closed, info);
        }

        static ssize_t receive(wslay_event_context_ptr ctx, std::uint8_t* dst,
                               std::size_t len, int, void* arg) noexcept {
            auto* bev = static_cast<session*>(arg)->bev;
            int n = bev ? evbuffer_remove(bufferevent_get_input(bev), dst, len) : 0;
            if (n > 0) return n;
            wslay_event_set_error(ctx, n == 0 ? WSLAY_ERR_WOULDBLOCK : WSLAY_ERR_CALLBACK_FAILURE);
            return -1;
        }

        static ssize_t transmit(wslay_event_context_ptr ctx, const std::uint8_t* data,
                                std::size_t len, int, void* arg) noexcept {
            auto* bev = static_cast<session*>(arg)->bev;
            if (bev) {
                constexpr std::size_t high_watermark = 256 * 1024;
                auto queued = evbuffer_get_length(bufferevent_get_output(bev));
                if (queued >= high_watermark) {
                    wslay_event_set_error(ctx, WSLAY_ERR_WOULDBLOCK);
                    return -1;
                }
                auto count = (std::min)(len, high_watermark - queued);
                if (bufferevent_write(bev, data, count) == 0) return static_cast<ssize_t>(count);
            }
            wslay_event_set_error(ctx, WSLAY_ERR_CALLBACK_FAILURE);
            return -1;
        }

        static int mask(wslay_event_context_ptr, std::uint8_t* dst,
                        std::size_t len, void*) noexcept {
            evutil_secure_rng_get_bytes(dst, len);
            return 0;
        }

        static void deliver(wslay_event_context_ptr,
                            const wslay_event_on_msg_recv_arg* msg, void* arg) noexcept {
            auto& self = *static_cast<session*>(arg);
            if (!self.bev) return;
            try {
                const auto op = static_cast<wslay_opcode>(msg->opcode);
                const std::span<const std::uint8_t> bytes{msg->msg, msg->msg_length};
                if constexpr (std::is_invocable_v<OnMessage&, wslay_opcode, decltype(bytes), bool>)
                    std::invoke(self.message, op, bytes, wslay_get_rsv1(msg->rsv) != 0);
                else
                    std::invoke(self.message, op, bytes);
            } catch (...) {
                close_info info{close_cause::callback};
                info.exception = std::current_exception();
                self.finish(info);
            }
        }

        void drive(bool read, short events = 0) noexcept {
            if (driving || !bev) return;
            auto guard = lifetime.enter();
            driving = true;
            int rc = read ? wslay_event_recv(ctx) : 0;
            if (bev && rc == 0) rc = wslay_event_send(ctx);
            if (bev && rc != 0) {
                finish({close_cause::framing, 0, rc});
            } else if (bev) {
                bool reading = wslay_event_want_read(ctx) != 0;
                bool writing = wslay_event_want_write(ctx) ||
                               evbuffer_get_length(bufferevent_get_output(bev)) != 0;
                if (!reading && !writing && wslay_event_get_close_sent(ctx)) {
                    auto cause = close_cause::framing;
                    if (local_close) cause = close_cause::local;
                    else if (wslay_event_get_close_received(ctx)) cause = close_cause::peer;
                    finish({cause, events});
                } else {
                    short want = (reading ? EV_READ : 0) | (writing ? EV_WRITE : 0);
                    short enabled = bufferevent_get_enabled(bev) & (EV_READ | EV_WRITE);
                    if (want & ~enabled) bufferevent_enable(bev, want & ~enabled);
                    if (enabled & ~want) bufferevent_disable(bev, enabled & ~want);
                }
            }
            driving = false;
        }

        static void readable(bufferevent*, void* arg) noexcept { static_cast<session*>(arg)->drive(true); }
        static void writable(bufferevent*, void* arg) noexcept { static_cast<session*>(arg)->drive(false); }
        static void event(bufferevent*, short what, void* arg) noexcept {
            if (!(what & (BEV_EVENT_ERROR | BEV_EVENT_EOF | BEV_EVENT_TIMEOUT))) return;
            auto* self = static_cast<session*>(arg);
            auto guard = self->lifetime.enter();
            if (self->bev && evbuffer_get_length(bufferevent_get_input(self->bev)))
                self->drive(true, what);
            if (self->bev && wslay_event_get_close_received(self->ctx))
                self->finish({self->local_close ? close_cause::local : close_cause::peer, what});
            else if (self->bev) self->finish({close_cause::transport, what});
        }

        void attach(bufferevent& stream, std::uint64_t max_message_size, bool allow_compressed) {
            if (evutil_secure_rng_init() != 0) throw std::runtime_error("WebSocket mask RNG");
            wslay_event_callbacks cb{receive, transmit, mask, nullptr, nullptr, nullptr, deliver};
            if (wslay_event_context_client_init(&ctx, &cb, this) != 0)
                throw std::runtime_error("wslay client initialization");
            wslay_event_config_set_max_recv_msg_length(ctx, max_message_size);
            if (allow_compressed) {
                if constexpr (!std::is_invocable_v<OnMessage&, wslay_opcode, std::span<const std::uint8_t>, bool>)
                    throw std::invalid_argument("Compressed messages require an RSV1-aware handler");
                wslay_event_config_set_allowed_rsv_bits(ctx, WSLAY_RSV1_BIT);
            }
            if (bufferevent_enable(&stream, EV_READ) != 0)
                throw std::runtime_error("enabling WebSocket reads");
            bev = &stream;
            bufferevent_setcb(bev, readable, writable, event, this);
            if (evbuffer_get_length(bufferevent_get_input(bev)))
                bufferevent_trigger(bev, EV_READ, BEV_TRIG_DEFER_CALLBACKS | BEV_TRIG_IGNORE_WATERMARKS);
        }
    };

    std::unique_ptr<session> state_;

public:
    evwslay(bufferevent& bev, OnMessage message, OnClose closed,
            std::uint64_t max_message_size = default_max_message_size, bool allow_compressed = false)
        : state_(std::make_unique<session>(std::move(message), std::move(closed))) {
        static_assert(std::is_nothrow_invocable_v<OnClose&, const close_info&>,
                      "The terminal callback must be noexcept");
        state_->attach(bev, max_message_size, allow_compressed);
    }

    evwslay(const evwslay&) = delete;
    evwslay& operator=(const evwslay&) = delete;
    evwslay(evwslay&&) noexcept = default;
    evwslay& operator=(evwslay&& rhs) noexcept {
        if (this != &rhs) { reset(); state_ = std::move(rhs.state_); }
        return *this;
    }
    ~evwslay() { reset(); }

    void reset() noexcept {
        if (!state_) return;
        state_->detach();
        state_->lifetime.retire(std::move(state_));
    }

    void transport_event(short events) noexcept {
        if (state_ && state_->bev) session::event(state_->bev, events, state_.get());
    }

    // wslay copies the payload before returning from queue_msg.
    int send(wslay_opcode opcode, std::span<const std::uint8_t> data, bool compressed = false) {
        auto* s = state_.get();
        if (!s || !s->bev || s->local_close) return WSLAY_ERR_NO_MORE_MSG;
        // A slow peer cannot grow the wslay queue without bound, even with empty frames.
        constexpr std::size_t queue_limit = 16 * 1024 * 1024;
        auto pending = wslay_event_get_queued_msg_length(s->ctx);
        if (wslay_event_get_queued_msg_count(s->ctx) >= 1024 || pending > queue_limit ||
            data.size() > queue_limit - pending) return WSLAY_ERR_WOULDBLOCK;
        wslay_event_msg msg{static_cast<std::uint8_t>(opcode), data.data(), data.size()};
        int rc = wslay_event_queue_msg_ex(s->ctx, &msg, compressed ? WSLAY_RSV1_BIT : WSLAY_RSV_NONE);
        if (rc == 0) s->drive(false);
        return rc;
    }

    int send_text(std::string_view text) {
        return send(WSLAY_TEXT_FRAME, {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
    }

    // A malformed data message ends reads, and the protocol Close is drained before release.
    int fail(std::uint16_t code) {
        auto* s = state_.get();
        if (!s || !s->bev) return WSLAY_ERR_NO_MORE_MSG;
        wslay_event_shutdown_read(s->ctx);
        const int rc = wslay_event_queue_close(s->ctx, code, nullptr, 0);
        if (rc == 0) s->drive(false);
        return rc;
    }

    int close(std::uint16_t code = 1000) {
        auto* s = state_.get();
        if (!s || !s->bev || s->local_close) return WSLAY_ERR_NO_MORE_MSG;
        int rc = wslay_event_queue_close(s->ctx, code, nullptr, 0);
        if (rc == 0) { s->local_close = true; s->drive(false); }
        return rc;
    }
};

} // namespace e4ppx::http::ws
