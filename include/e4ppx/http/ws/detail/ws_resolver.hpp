#pragma once

#include "e4pp/dns.hpp"
#include <event2/dns.h>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>

namespace e4ppx::http::ws::detail {

class resolver final {
    struct free_addresses {
        void operator()(evutil_addrinfo* value) const noexcept { evutil_freeaddrinfo(value); }
    };

public:
    using addresses = std::unique_ptr<evutil_addrinfo, free_addresses>;
    using callback = void (*)(int status, addresses result, void* arg) noexcept;

private:
    struct lookup {
        resolver* owner;
        callback done;
        void* arg;
        evdns_getaddrinfo_request* request{};
    };

    // The single completion from evdns owns this cookie, even after cancellation.
    lookup* pending_{};

    static void complete(int status, evutil_addrinfo* raw, void* arg) noexcept {
        std::unique_ptr<lookup> operation{static_cast<lookup*>(arg)};
        addresses result{raw};
        if (operation->owner) {
            operation->owner->pending_ = nullptr;
            operation->done(status, std::move(result), operation->arg);
        }
    }

public:
    resolver() = default;
    resolver(const resolver&) = delete;
    resolver& operator=(const resolver&) = delete;
    ~resolver() { reset(); }

    // Call on the DNS event loop. IP literals, hosts and cache hits complete inline.
    void start(e4pp::dns_handle_type dns, const char* host, std::uint16_t port, callback done, void* arg) {
        const auto service = std::to_string(port);
        evutil_addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        hints.ai_flags = EVUTIL_AI_NUMERICSERV;

        auto operation = std::make_unique<lookup>(lookup{this, done, arg});
        reset();
        pending_ = operation.get();
        if (auto* request = evdns_getaddrinfo(dns, host, service.c_str(), &hints, complete, operation.release()))
            pending_->request = request; // the async completion still owns the cookie
    }

    void reset() noexcept {
        if (auto* operation = std::exchange(pending_, nullptr)) {
            operation->owner = nullptr;
            // Keep the cookie until evdns dispatches the cancellation on its event loop.
            evdns_getaddrinfo_cancel(operation->request);
        }
    }
};

} // namespace e4ppx::http::ws::detail
