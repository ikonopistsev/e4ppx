#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#endif
#include <e4ppx/http/ws/client.hpp>
#include <event2/dns.h>
#include <event2/event.h>
#include <cstdio>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace ws = e4ppx::http::ws;

namespace {

void free_dns(evdns_base* base) { evdns_base_free(base, 0); }

int run(const char* url, bool offer) {
    std::unique_ptr<event_base, decltype(&event_base_free)> base(event_base_new(), event_base_free);
    if (!base) throw std::runtime_error("create test event base");
    std::unique_ptr<evdns_base, decltype(&free_dns)> dns(evdns_base_new(base.get(), 0), free_dns);
    if (!dns) throw std::runtime_error("create local resolver");

    unsigned opened{}, texts{}, closed{};
    bool write_failed{};
    ws::client client(base.get(), dns.get(), {
        [&] {
            ++opened;
            write_failed = client.send_text("opened") != 0;
        },
        [&](std::string_view text) {
            ++texts;
            // Keep the 16 MiB receive-boundary check independent of the send queue.
            const auto sent = text.size() > 1024 * 1024
                ? client.send_text("bytes=" + std::to_string(text.size()))
                : client.send_compressed_text(text);
            if (sent != 0) write_failed = true;
        },
        [&](std::string_view) {
            ++closed;
            event_base_loopbreak(base.get());
        }
    });
    if (offer) client.open(url, "interop.v1", {}, true);
    else client.open(url, "interop.v1");
    const timeval deadline{5, 0};
    event_base_loopexit(base.get(), &deadline);
    event_base_dispatch(base.get());
    client.reset();
    event_base_loop(base.get(), EVLOOP_NONBLOCK);
    std::printf("%u %u %u\n", opened, texts, closed);
    return write_failed || closed != 1 ? 1 : 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 3) return 1;
#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
#endif
    int result = 1;
    try {
        result = run(argv[1], std::string_view(argv[2]) == "offer");
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return result;
}
