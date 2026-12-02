#pragma once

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
    struct session : std::enable_shared_from_this<session> {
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
            if (bev && bufferevent_write(bev, data, len) == 0)
                return static_cast<ssize_t>(len);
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
                std::invoke(self.message, static_cast<wslay_opcode>(msg->opcode),
                            std::span<const std::uint8_t>{msg->msg, msg->msg_length});
            } catch (...) {
                close_info info{close_cause::callback};
                info.exception = std::current_exception();
                self.finish(info);
            }
        }

        void drive(bool read) noexcept {
            if (driving || !bev) return;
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
                    finish({cause});
                } else {
                    short want = (reading ? EV_READ : 0) | (writing ? EV_WRITE : 0);
                    short enabled = bufferevent_get_enabled(bev) & (EV_READ | EV_WRITE);
                    if (want & ~enabled) bufferevent_enable(bev, want & ~enabled);
                    if (enabled & ~want) bufferevent_disable(bev, enabled & ~want);
                }
            }
            driving = false;
        }

        static std::shared_ptr<session> hold(void* arg) noexcept {
            return static_cast<session*>(arg)->shared_from_this();
        }
        static void readable(bufferevent*, void* arg) noexcept { hold(arg)->drive(true); }
        static void writable(bufferevent*, void* arg) noexcept { hold(arg)->drive(false); }
        static void event(bufferevent*, short what, void* arg) noexcept {
            if (what & (BEV_EVENT_ERROR | BEV_EVENT_EOF | BEV_EVENT_TIMEOUT))
                hold(arg)->finish({close_cause::transport, what});
        }

        void attach(bufferevent& stream) {
            if (evutil_secure_rng_init() != 0) throw std::runtime_error("WebSocket mask RNG");
            wslay_event_callbacks cb{receive, transmit, mask, nullptr, nullptr, nullptr, deliver};
            if (wslay_event_context_client_init(&ctx, &cb, this) != 0)
                throw std::runtime_error("wslay client initialization");
            if (bufferevent_enable(&stream, EV_READ) != 0)
                throw std::runtime_error("enabling WebSocket reads");
            bev = &stream;
            bufferevent_setcb(bev, readable, writable, event, this);
            if (evbuffer_get_length(bufferevent_get_input(bev)))
                bufferevent_trigger(bev, EV_READ, BEV_TRIG_DEFER_CALLBACKS | BEV_TRIG_IGNORE_WATERMARKS);
        }
    };

    std::shared_ptr<session> state_;

public:
    evwslay(bufferevent& bev, OnMessage message, OnClose closed)
        : state_(std::make_shared<session>(std::move(message), std::move(closed))) {
        static_assert(std::is_nothrow_invocable_v<OnClose&, const close_info&>,
                      "The terminal callback must be noexcept");
        state_->attach(bev);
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
        if (state_) state_->detach();
        state_.reset();
    }

    // wslay copies the payload before returning from queue_msg.
    int send(wslay_opcode opcode, std::span<const std::uint8_t> data) {
        auto s = state_;
        if (!s || !s->bev || s->local_close) return WSLAY_ERR_NO_MORE_MSG;
        wslay_event_msg msg{static_cast<std::uint8_t>(opcode), data.data(), data.size()};
        int rc = wslay_event_queue_msg(s->ctx, &msg);
        if (rc == 0) s->drive(false);
        return rc;
    }

    int send_text(std::string_view text) {
        return send(WSLAY_TEXT_FRAME, {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
    }

    int close(std::uint16_t code = 1000) {
        auto s = state_;
        if (!s || !s->bev || s->local_close) return WSLAY_ERR_NO_MORE_MSG;
        int rc = wslay_event_queue_close(s->ctx, code, nullptr, 0);
        if (rc == 0) { s->local_close = true; s->drive(false); }
        return rc;
    }
};

} // namespace e4ppx::http::ws
