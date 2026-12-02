#include "ws_loopback_peer.hpp"
#include <e4ppx/http/ws/detail/ws_resolver.hpp>
#include <e4ppx/http/ws/client.hpp>
#include <event2/dns.h>
#include <chrono>
#include <cstdio>
#include <optional>
#include <stop_token>
#include <thread>
#include <type_traits>

using namespace std::chrono_literals;
namespace ws = e4ppx::http::ws;

namespace ws_test {

void free_dns(evdns_base* dns) { evdns_base_free(dns, 0); }

struct observations {
    int opened{}, ticks{}, closed{};
    bool exchange{};
    std::string error, reason;
    std::string_view expected_text{"tick"};
};

class suite {
public:
    void opened() {
        ++seen_.opened;
        if (seen_.exchange && client_.send_text("hello") != 0) seen_.error = "write from opened callback failed";
    }

    void text(std::string_view message) {
        ++seen_.ticks;
        if (message != seen_.expected_text) seen_.error = "unexpected first WS text";
        if (seen_.exchange && client_.close() != 0) seen_.error = "close from message callback failed";
    }

    void closed(std::string_view reason) {
        ++seen_.closed;
        seen_.reason.assign(reason);
    }

private:
    pki certs_;
    handle<event_base, event_base_free> base_{event_base_new()};
    handle<evdns_base, free_dns> dns_{evdns_base_new(base_.get(), 0)};
    observations seen_;
    ws::client<suite&> client_;

    void drain() {
        require(event_base_loop(base_.get(), EVLOOP_NONBLOCK) >= 0, "dispatch local events");
    }

    template<class Predicate>
    void wait(loopback_peer& peer, Predicate done, std::chrono::milliseconds timeout = 3s) {
        const auto limit = std::chrono::steady_clock::now() + timeout;
        do {
            drain();
            if (!peer.failure.empty()) throw std::runtime_error(peer.failure);
            if (!seen_.error.empty()) throw std::runtime_error(seen_.error);
            if (done()) return;
            std::this_thread::sleep_for(1ms);
        } while (std::chrono::steady_clock::now() < limit);
        throw std::runtime_error("loopback event deadline expired");
    }

    void quiet() {
        const auto until = std::chrono::steady_clock::now() + 30ms;
        do {
            drain();
            std::this_thread::sleep_for(1ms);
        } while (std::chrono::steady_clock::now() < until);
    }

    e4ppx::openssl::client_options options(bool identity = false) const {
        e4ppx::openssl::client_options result;
        result.ca_file = certs_.dir.file("ca.pem");
        if (identity) {
            result.cert_file = certs_.dir.file("client-chain.pem");
            result.key_file = certs_.dir.file("client-key.pem");
        }
        return result;
    }

    std::string url(const loopback_peer& peer, wire mode, const char* host = "127.0.0.1",
                    const char* path = "/q?book=one") const {
        return std::string{mode == wire::plain ? "ws://" : "wss://"} + host + ":" +
               std::to_string(peer.port) + path;
    }

    void begin(const char* name, bool exchange = false) {
        std::fprintf(stderr, "  %s\n", name);
        client_.reset();
        seen_ = {};
        seen_.exchange = exchange;
    }

    void success(const char* name, wire mode, const char* host, bool root_path = false,
                 response reply = response::upgrade) {
        begin(name, true);
        const bool compressed = reply == response::compressed_upgrade;
        if (compressed) seen_.expected_text = "Hello";
        loopback_peer peer{base_.get(), certs_, mode, reply};
        client_.open(url(peer, mode, host, root_path ? "" : "/q?book=one"), "quotes.v1",
                     mode == wire::plain ? e4ppx::openssl::client_options{} : options(mode == wire::mutual_tls), compressed);
        wait(peer, [&] { return seen_.closed != 0; }, 8s);
        quiet();
        if (!seen_.opened && seen_.closed) throw std::runtime_error("client closed before upgrade: " + seen_.reason);
        require(seen_.opened == 1 && seen_.ticks == 1 && seen_.closed == 1 &&
                peer.connections == 1 && peer.requests == 1 && peer.texts == 1 && peer.received == "hello" &&
                peer.closes == 1, "full handshake, application messages or close handshake failed");
        require(peer.first_line == (root_path ? "GET / HTTP/1.1" : "GET /q?book=one HTTP/1.1"), "request target");
        require(peer.host_header == std::string(host) + ":" + std::to_string(peer.port), "Host and port");
        require(peer.client_authenticated == (mode == wire::mutual_tls), "server verification of client identity");
        if (mode != wire::plain) {
            const char* sni = std::string_view(host) == "127.0.0.1" ? "" : host;
            require(peer.sni == sni, "DNS/IP SNI behavior");
            wait(peer, [&] { return peer.transport_closed; });
            require(peer.received_close_notify, "server saw a truncated TLS close after a normal WS close");
        }
    }

    void resumption(int version) {
        begin(version == TLS1_2_VERSION ? "TLS 1.2 session resumption" : "TLS 1.3 session resumption");
        constexpr auto mode = wire::mutual_tls;
        loopback_peer peer{base_.get(), certs_, mode, response::upgrade};
        peer.test_tickets(version);
        e4ppx::openssl::session_cache cache;
        ws::client stream(base_.get(), dns_.get(), *this, &cache);
        auto config = options(true);
        config.ca_file = certs_.dir.file("resume-ca.pem");
        config.cert_file = certs_.dir.file("resume-client.pem");
        config.key_file = certs_.dir.file("resume-key.pem");

        // A deployment may replace PEM contents without changing either metadata value.
        const auto timestamp = std::filesystem::file_time_type::clock::now();
        auto keep_metadata = [&](const std::string& path) {
            const auto size = std::filesystem::file_size(path);
            require(size <= 4096, "oversized fixture PEM");
            std::ofstream out(path, std::ios::binary | std::ios::app);
            out << std::string(4096 - static_cast<std::size_t>(size), '\n');
            out.close();
            require(!out.fail(), "pad fixture PEM");
            std::filesystem::last_write_time(path, timestamp);
        };
        auto write_ca = [&](const identity& ca) {
            certs_.write_cert("resume-ca.pem", ca);
            keep_metadata(config.ca_file);
        };
        auto write_identity = [&](const identity& id) {
            certs_.write_cert("resume-client.pem", id, &certs_.client_issuer);
            certs_.write_key("resume-key.pem", id);
            keep_metadata(config.cert_file);
            keep_metadata(config.key_file);
        };
        write_ca(certs_.root);
        write_identity(certs_.client);

        const char* host = "localhost";
        auto serial = ASN1_INTEGER_get(X509_get0_serialNumber(certs_.client.cert.get()));
        enum class exchange { full, resumed, declined };
        auto connect = [&](exchange expected) {
            const int offers = peer.offered_tickets;
            peer.disconnect();
            seen_ = {};
            peer.decline_ticket = expected == exchange::declined;
            stream.open(url(peer, mode, host), "quotes.v1", config);
            wait(peer, [&] { return seen_.ticks || seen_.closed; });
            if (!seen_.ticks) throw std::runtime_error("session test failed to upgrade: " + seen_.reason);
            require(seen_.opened == 1 && peer.client_serial == serial, "wrong authenticated mTLS identity");
            require(stream.tls_session_reused() == (expected == exchange::resumed) &&
                    peer.resumed == (expected == exchange::resumed), "client/server resumption result");
            require(peer.offered_tickets == offers + (expected != exchange::full),
                    "unexpected ticket offer at the server");
        };
        auto clean_close = [&] {
            require(stream.close() == 0, "initiate clean close");
            wait(peer, [&] { return seen_.closed == 1 && peer.transport_closed; });
            require(peer.received_close_notify, "missing TLS alert on a resumable connection");
        };

        connect(exchange::full);
        clean_close();
        connect(exchange::resumed);
        clean_close();
        connect(exchange::resumed);
        clean_close();
        connect(exchange::declined); // A valid ticket reached the server; it deliberately refused it.
        clean_close();
        connect(exchange::resumed);
        clean_close();

        host = "127.0.0.1"; // Same listener, same certificate, different reference identity.
        connect(exchange::full);
        {
            // A second attempt claims the cache before this full handshake's connection closes.
            auto ctx = e4ppx::openssl::context::create_client(config);
            e4ppx::openssl::session newer(ctx.handle());
            newer.set_hostname(host);
            cache.offer(newer.handle(), host, peer.port);
        }
        clean_close();
        connect(exchange::full); // The older connection could otherwise write its ticket back.
        clean_close();
        connect(exchange::resumed);
        stream.reset();
        wait(peer, [&] { return peer.transport_closed; });
        require(!peer.received_close_notify && !seen_.closed, "client reset was not abrupt and silent");
        connect(exchange::full);
        clean_close();
        connect(exchange::resumed);
        peer.disconnect(); // TCP loss with no TLS alert or WS Close.
        wait(peer, [&] { return seen_.closed == 1; });
        connect(exchange::full);
        clean_close();

        auto replacement = issue("rotated feeder", 8, &certs_.client_issuer, false, "clientAuth");
        write_identity(replacement);
        serial = ASN1_INTEGER_get(X509_get0_serialNumber(replacement.cert.get()));
        connect(exchange::full);
        clean_close();
        connect(exchange::resumed);
        clean_close();

        write_ca(certs_.other_root);
        const int requests = peer.requests, offers = peer.offered_tickets;
        peer.disconnect();
        seen_ = {};
        stream.open(url(peer, mode, host), "quotes.v1", config);
        wait(peer, [&] { return seen_.closed || seen_.opened; });
        require(!seen_.opened && !seen_.ticks && !seen_.reason.empty() && peer.requests == requests &&
                peer.offered_tickets == offers, "a replaced CA still authenticated the old session");
        write_ca(certs_.root);
        connect(exchange::full);
        clean_close();

        if (version == TLS1_3_VERSION) {
            peer.tickets_per_handshake = 0;
            connect(exchange::resumed); // Consume the existing ticket; the server issues no replacement.
            clean_close();
            connect(exchange::full);
            clean_close();
            connect(exchange::full); // The last full handshake did not issue any ticket either.
            clean_close();
        }
    }

    void resolver_lifetime() {
        begin("DNS order, synchronous hosts result and deferred cancellation");
        using resolver = ws::detail::resolver;
        struct answer {
            resolver::addresses entries;
            int calls{}, status{};
        } canceled, hosts;
        auto record = [](int status, resolver::addresses entries, void* arg) noexcept {
            auto& out = *static_cast<answer*>(arg);
            ++out.calls;
            out.status = status;
            out.entries = std::move(entries);
        };
        {
            resolver lookup;
            // This base has no nameservers. Unknown names stay pending until cancelled.
            lookup.start(dns_.get(), "pending-one.test", 443, record, &canceled);
            require(canceled.calls == 0, "expected pending DNS request");
            lookup.start(dns_.get(), "fallback.test", 443, record, &hosts);
            require(hosts.calls == 1 && hosts.status == 0, "hosts result should complete inline");
            lookup.start(dns_.get(), "pending-two.test", 443, record, &canceled);
        }
        drain();
        require(canceled.calls == 0, "callback after DNS replacement or destruction");
        auto* entry = hosts.entries.get();
        for (auto ip : {INADDR_LOOPBACK + 1U, INADDR_LOOPBACK + 0U}) {
            require(entry && entry->ai_family == AF_INET, "missing DNS address");
            auto* addr = reinterpret_cast<const sockaddr_in*>(entry->ai_addr);
            require(ntohl(addr->sin_addr.s_addr) == ip && ntohs(addr->sin_port) == 443,
                    "DNS address order or port");
            entry = entry->ai_next;
        }
        require(!entry, "unexpected DNS addresses");

        auto self = std::make_unique<resolver>();
        self->start(dns_.get(), "127.0.0.1", 443, [](int, resolver::addresses, void* arg) noexcept {
            static_cast<std::unique_ptr<resolver>*>(arg)->reset();
        }, &self);
        require(!self, "inline DNS callback did not release its owner");
    }

    void cancel_from_callback(const char* name, bool on_open, bool destroy) {
        begin(name);
        loopback_peer peer{base_.get(), certs_, wire::tls, response::upgrade};
        struct capture;
        struct observation {
            const capture* executing{};
            bool cancel_returned{};
            bool released_after_cancel{};
        } lifetime;
        struct capture {
            observation& lifetime;
            ~capture() {
                if (lifetime.executing == this) {
                    lifetime.released_after_cancel = lifetime.cancel_returned;
                    lifetime.executing = nullptr;
                }
            }
        };
        std::stop_source stop;
        auto cancel = [&](const capture& active) {
            lifetime.executing = &active;
            stop.request_stop(); // The registered callback resets the connection or destroys its client inline.
            lifetime.cancel_returned = true;
        };
        auto handlers = [&] {
            return ws::callbacks{
                [&, probe = capture{lifetime}] { ++seen_.opened; if (on_open) cancel(probe); },
                [&, probe = capture{lifetime}](std::string_view) { ++seen_.ticks; if (!on_open) cancel(probe); },
                [&](std::string_view) { ++seen_.closed; }};
        };
        using stream_type = decltype(ws::client(base_.get(), dns_.get(), handlers()));
        static_assert(std::is_same_v<stream_type, ws::client<decltype(handlers())>>);
        std::optional<stream_type> stream(std::in_place, base_.get(), dns_.get(), handlers());
        std::stop_callback cancel_stream(stop.get_token(), [&] {
            if (destroy) stream.reset();
            else stream->reset();
        });
        stream->open(url(peer, wire::tls), "quotes.v1", options());
        wait(peer, [&] { return peer.transport_closed; });
        quiet();
        require(seen_.opened == 1 && seen_.ticks == (on_open ? 0 : 1) && seen_.closed == 0,
                "unexpected callback during or after cancellation");
        require(lifetime.released_after_cancel, "active lambda capture was not retained until cancellation returned");
    }

    void reopen_from_closed() {
        begin("replace connection inside closed callback");
        loopback_peer first{base_.get(), certs_, wire::tls, response::reject_status};
        loopback_peer second{base_.get(), certs_, wire::mutual_tls, response::upgrade};
        struct receiver {
            observations& seen;
            std::string next_url;
            e4ppx::openssl::client_options identity;

            void opened() { ++seen.opened; }
            void text(std::string_view message) {
                ++seen.ticks;
                if (message != "tick" || stream->close() != 0) seen.error = "close of replacement failed";
            }
            void closed(std::string_view) {
                if (++seen.closed == 1) stream->open(next_url, "quotes.v1", identity);
            }
            ws::client<receiver&>* stream{};
        } sink{seen_, url(second, wire::mutual_tls), options(true)};
        ws::client stream(base_.get(), dns_.get(), sink);
        static_assert(std::is_same_v<decltype(stream), ws::client<receiver&>>);
        static_assert(!std::is_constructible_v<ws::client<const receiver&>, event_base*, evdns_base*, receiver&&>);
        sink.stream = &stream;
        stream.open(url(first, wire::tls), "quotes.v1", options());
        wait(second, [&] { return seen_.closed == 2; });
        quiet();
        require(first.failure.empty() && first.requests == 1 && second.client_authenticated &&
                second.requests == 1 && second.closes == 1 && seen_.opened == 1 && seen_.ticks == 1,
                "replacement connection lost or duplicate callback");
    }

    void reject_tls_before_fallback() {
        begin("certificate mismatch stops address failover");
        loopback_peer first{base_.get(), certs_, wire::tls, response::upgrade, true, INADDR_LOOPBACK + 1U};
        loopback_peer second{base_.get(), certs_, wire::tls, response::upgrade, false, INADDR_LOOPBACK, first.port};
        client_.open(url(first, wire::tls, "fallback.test"), "quotes.v1", options());
        wait(first, [&] { return seen_.closed || seen_.opened; });
        quiet();
        require(seen_.closed == 1 && seen_.opened == 0 && !seen_.reason.empty() &&
                first.connections == 1 && first.requests == 0 && second.connections == 0,
                "TLS authentication failure silently tried another address");
    }

    void reject(const char* name, wire mode, e4ppx::openssl::client_options config,
                response reply, bool wrong_name, int connections, int requests) {
        begin(name);
        loopback_peer peer{base_.get(), certs_, mode, reply, wrong_name};
        bool rejected = false;
        try {
            client_.open(url(peer, mode, mode == wire::plain ? "127.0.0.1" : "localhost"), "quotes.v1", config);
        } catch (const std::exception& e) {
            rejected = true;
            seen_.reason = e.what();
        }
        wait(peer, [&] { return rejected || seen_.closed != 0 || seen_.opened != 0; });
        quiet();
        require(!seen_.reason.empty(), "missing failure diagnosis");
        require(seen_.opened == 0 && seen_.ticks == 0 && seen_.closed <= 1, "unexpected WS callback on rejection");
        require(peer.connections == connections && peer.requests == requests && peer.texts == 0,
                "connection reached an unexpected protocol stage");
    }

public:
    suite() : client_(base_.get(), dns_.get(), *this) {
        require(base_ && dns_, "create local event loop and resolver");
        require(evdns_base_load_hosts(dns_.get(), certs_.dir.file("hosts").c_str()) == 0,
                "load loopback-only names");
    }

    void run() {
        resolver_lifetime();
        success("plain WS without trailing slash", wire::plain, "127.0.0.1", true);
        success("WSS with trusted server and DNS SNI", wire::tls, "localhost");
        success("WSS with server IP SAN", wire::tls, "127.0.0.1");
        success("mTLS with client intermediate chain", wire::mutual_tls, "localhost");
#if E4PPX_HAS_DEFLATE
        success("permessage-deflate over mutual TLS", wire::mutual_tls, "localhost", false, response::compressed_upgrade);
#endif

        auto untrusted = options();
        untrusted.ca_file = certs_.dir.file("other-ca.pem");
        reject("untrusted CA", wire::tls, untrusted, response::upgrade, false, 1, 0);
        reject("default trust store rejects private test CA", wire::tls, {}, response::upgrade, false, 1, 0);
        reject("server name mismatch", wire::tls, options(), response::upgrade, true, 1, 0);
        reject("server requires absent client identity", wire::mutual_tls, options(), response::upgrade, false, 1, 0);

        auto partial = options(true);
        partial.key_file.clear();
        reject("client certificate without key", wire::tls, partial, response::upgrade, false, 0, 0);
        partial = options(true);
        partial.cert_file.clear();
        reject("client key without certificate", wire::tls, partial, response::upgrade, false, 0, 0);
        auto missing_file = options();
        missing_file.ca_file = certs_.dir.file("missing-ca.pem");
        reject("missing custom CA file", wire::tls, missing_file, response::upgrade, false, 0, 0);
        auto mismatch = options(true);
        mismatch.key_file = certs_.dir.file("other-key.pem");
        reject("mismatched identity", wire::mutual_tls, mismatch, response::upgrade, false, 0, 0);
        reject("TLS identity configured for plaintext", wire::plain, options(true), response::upgrade, false, 0, 0);

        for (auto reply : {response::reject_status, response::wrong_accept, response::no_upgrade,
                           response::no_connection, response::wrong_protocol, response::unsolicited_extension})
            reject("invalid HTTP upgrade", wire::plain, {}, reply, false, 1, 1);

        begin("bounded close when peer does not acknowledge the close", true);
        {
            loopback_peer peer{base_.get(), certs_, wire::tls, response::withhold_close};
            client_.open(url(peer, wire::tls), "quotes.v1", options());
            wait(peer, [&] { return peer.closes == 1; });
            wait(peer, [&] { return seen_.closed != 0; }, 6s);
            require(seen_.opened == 1 && seen_.closed == 1 && seen_.reason.find("timed out") != std::string::npos,
                    "missing close timeout");
        }
        begin("stop during HTTP upgrade");
        {
            loopback_peer peer{base_.get(), certs_, wire::tls, response::stay_in_http};
            client_.open(url(peer, wire::tls), "quotes.v1", options());
            wait(peer, [&] { return peer.requests == 1; });
            const auto start = std::chrono::steady_clock::now();
            client_.reset();
            require(std::chrono::steady_clock::now() - start < 1s, "stopping waited for the peer");
            quiet();
            require(seen_.opened == 0 && seen_.ticks == 0 && seen_.closed == 0, "callback after cancelling upgrade");
        }
        success("reuse same client after cancellation", wire::mutual_tls, "localhost");
        cancel_from_callback("reset during opened", true, false);
        cancel_from_callback("destroy sole client during opened", true, true);
        cancel_from_callback("reset during text", false, false);
        cancel_from_callback("destroy sole client during text", false, true);
        reopen_from_closed();
        resumption(TLS1_2_VERSION);
        resumption(TLS1_3_VERSION);
        reject_tls_before_fallback();
        success("mTLS on the second resolved address", wire::mutual_tls, "fallback.test");
    }
};

} // namespace ws_test

int main() {
#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
#endif
    int result = 0;
    try {
        ws_test::suite{}.run();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "WS loopback test failed: %s\n", e.what());
        result = 1;
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return result;
}
