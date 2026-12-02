#ifdef _WIN32
#include <winsock2.h>
#endif
#include <e4ppx/http/ws/evwslay.hpp>
#include <event2/event.h>
#include <cstdio>

#define CHECK(condition) do { if (!(condition)) { std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; } } while (0)

int main() {
#ifdef _WIN32
    WSADATA wsa{};
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif
    namespace ws = e4ppx::http::ws;
    event_base* base = event_base_new();
    CHECK(base);
    bufferevent* pair[2]{};
    CHECK(bufferevent_pair_new(base, BEV_OPT_DEFER_CALLBACKS, pair) == 0);
    CHECK(bufferevent_enable(pair[0], EV_READ | EV_WRITE) == 0);
    CHECK(bufferevent_enable(pair[1], EV_READ | EV_WRITE) == 0);
    const unsigned char greeting[]{0x81, 2, 'Q', 'D'};
    CHECK(bufferevent_write(pair[1], greeting, sizeof(greeting)) == 0);
    event_base_loop(base, EVLOOP_NONBLOCK);
    int messages = 0, closures = 0;
    ws::close_info result{};
    {
        ws::evwslay client{*pair[0],
            [&](wslay_opcode op, std::span<const std::uint8_t> data) {
                if (op == WSLAY_TEXT_FRAME && data.size() == 2 && data[0] == 'Q' && data[1] == 'D') ++messages;
            },
            [&](const ws::close_info& info) noexcept { ++closures; result = info; }};
        bufferevent_trigger_event(pair[0], BEV_EVENT_CONNECTED, BEV_TRIG_DEFER_CALLBACKS);
        event_base_loop(base, EVLOOP_NONBLOCK);
        CHECK(messages == 1 && closures == 0);
        CHECK(client.send_text("ok") == 0);
        event_base_loop(base, EVLOOP_NONBLOCK);
        CHECK(evbuffer_get_length(bufferevent_get_input(pair[1])) == 8);
        const unsigned char close_frame[]{0x88, 2, 0x03, 0xe8};
        CHECK(bufferevent_write(pair[1], close_frame, sizeof(close_frame)) == 0);
        event_base_loop(base, EVLOOP_NONBLOCK);
        CHECK(closures == 1 && result.cause == ws::close_cause::peer);
        CHECK(result.sent_code == 1000 && result.received_code == 1000);
    }
    {
        ws::evwslay client{*pair[0], [](auto, auto) {},
            [&](const ws::close_info& info) noexcept { ++closures; result = info; }};
        bufferevent_trigger_event(pair[0], BEV_EVENT_TIMEOUT | BEV_EVENT_READING, BEV_TRIG_DEFER_CALLBACKS);
        event_base_loop(base, EVLOOP_NONBLOCK);
        CHECK(closures == 2 && result.cause == ws::close_cause::transport);
        CHECK(result.events == (BEV_EVENT_TIMEOUT | BEV_EVENT_READING));
    }
    {
        ws::evwslay client{*pair[0], [](auto, auto) {},
            [&](const ws::close_info& info) noexcept { ++closures; result = info; }};
        CHECK(client.close() == 0);
        event_base_loop(base, EVLOOP_NONBLOCK);
        // libevent can report an error with a final WS Close still buffered.
        const unsigned char ack[]{0x88, 2, 0x03, 0xe8};
        auto* input = bufferevent_get_input(pair[0]);
        CHECK(evbuffer_unfreeze(input, 0) == 0);
        CHECK(evbuffer_add(input, ack, sizeof(ack)) == 0);
        CHECK(evbuffer_freeze(input, 0) == 0);
        client.transport_event(BEV_EVENT_ERROR | BEV_EVENT_READING);
        CHECK(closures == 3 && result.received_code == 1000);
        CHECK(result.events == (BEV_EVENT_ERROR | BEV_EVENT_READING));
    }
    bufferevent_free(pair[0]);
    bufferevent_free(pair[1]);
    event_base_free(base);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
