#pragma once

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/bufferevent_ssl.h>
#include <event2/event.h>
#include <event2/listener.h>
#include <event2/util.h>
#include <array>
#include <string_view>
#include "ws_test_pki.hpp"

namespace ws_test {

enum class wire { plain, tls, mutual_tls };
enum class response { upgrade, compressed_upgrade, reject_status, wrong_accept, no_upgrade, no_connection, wrong_protocol,
                      unsolicited_extension, stay_in_http, withhold_close };

inline std::string get_header(std::string_view headers, std::string_view name) {
    auto line = headers.find("\r\n") + 2;
    while (line < headers.size()) {
        const auto end = headers.find("\r\n", line);
        if (end == std::string_view::npos || end == line) break;
        const auto field = headers.substr(line, end - line);
        if (field.size() > name.size() && field[name.size()] == ':' &&
            evutil_ascii_strncasecmp(field.data(), name.data(), name.size()) == 0) {
            const auto first = field.find_first_not_of(" \t", name.size() + 1);
            return first == std::string_view::npos ? std::string{} : std::string{field.substr(first)};
        }
        line = end + 2;
    }
    return {};
}

inline std::string acceptance(std::string key) {
    key += "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    unsigned char hash[EVP_MAX_MD_SIZE], encoded[64];
    unsigned int n{};
    require(EVP_Digest(key.data(), key.size(), hash, &n, EVP_sha1(), nullptr) == 1, "compute test WS accept");
    const auto size = EVP_EncodeBlock(encoded, hash, static_cast<int>(n));
    return {reinterpret_cast<const char*>(encoded), static_cast<std::size_t>(size)};
}

class loopback_peer {
    event_base* base_;
    const pki& certs_;
    response reply_;
    handle<SSL_CTX, SSL_CTX_free> context_;
    handle<evconnlistener, evconnlistener_free> listener_;
    handle<bufferevent, bufferevent_free> stream_;
    bool upgraded_{};

    template<class F>
    void guard(F&& f) noexcept {
        try {
            f();
        } catch (const std::exception& e) {
            failure = e.what();
        } catch (...) {
            failure = "unexpected exception in test server";
        }
    }

    static void accept_cb(evconnlistener*, evutil_socket_t fd, sockaddr*, int, void* arg) noexcept {
        auto& self = *static_cast<loopback_peer*>(arg);
        self.guard([&] { self.accept(fd); });
    }

    void accept(evutil_socket_t fd) {
        ++connections;
        if (stream_) {
            evutil_closesocket(fd);
            throw std::runtime_error("second connection in a single attempt");
        }
        upgraded_ = client_authenticated = transport_closed = received_close_notify = false;
        resumed = false;
        client_serial = 0;
        const int flags = BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS;
        if (context_) {
            handle<SSL, SSL_free> ssl{SSL_new(context_.get())};
            if (!ssl || (tickets_per_handshake >= 0 && SSL_set_num_tickets(ssl.get(), tickets_per_handshake) != 1)) {
                evutil_closesocket(fd);
                throw std::runtime_error("create TLS test connection");
            }
            // CLOSE_ON_FREE also transfers SSL ownership on construction failure.
            stream_.reset(bufferevent_openssl_socket_new(base_, fd, ssl.release(), BUFFEREVENT_SSL_ACCEPTING, flags));
        } else {
            stream_.reset(bufferevent_socket_new(base_, fd, flags));
        }
        require(static_cast<bool>(stream_), "create loopback stream");
        bufferevent_setcb(stream_.get(), read_cb, nullptr, event_cb, this);
        require(bufferevent_enable(stream_.get(), EV_READ | EV_WRITE) == 0, "enable loopback stream");
    }

    static void event_cb(bufferevent* bev, short what, void* arg) noexcept {
        auto& self = *static_cast<loopback_peer*>(arg);
        if (what & (BEV_EVENT_ERROR | BEV_EVENT_EOF)) {
            self.transport_closed = true;
            if (self.context_) {
                auto* ssl = bufferevent_openssl_get_ssl(bev);
                self.received_close_notify = (SSL_get_shutdown(ssl) & SSL_RECEIVED_SHUTDOWN) != 0;
                if (self.received_close_notify) SSL_shutdown(ssl);
            }
        }
    }

    static void read_cb(bufferevent*, void* arg) noexcept {
        auto& self = *static_cast<loopback_peer*>(arg);
        self.guard([&] { self.read(); });
    }

    void read() {
        auto* input = bufferevent_get_input(stream_.get());
        if (!upgraded_) {
            auto end = evbuffer_search(input, "\r\n\r\n", 4, nullptr);
            if (end.pos < 0) return;
            std::string request(static_cast<std::size_t>(end.pos) + 4, '\0');
            require(evbuffer_remove(input, request.data(), request.size()) == static_cast<int>(request.size()),
                    "read upgrade request");
            ++requests;
            first_line = request.substr(0, request.find("\r\n"));
            host_header = get_header(request, "Host");
            require(get_header(request, "Sec-WebSocket-Protocol") == "quotes.v1", "client subprotocol offer");
            require(get_header(request, "Sec-WebSocket-Version") == "13", "client WS version");
            const auto key = get_header(request, "Sec-WebSocket-Key");
            require(key.size() == 24, "client WS key size");

            if (context_) {
                auto* ssl = bufferevent_openssl_get_ssl(stream_.get());
                resumed = SSL_session_reused(ssl) != 0;
                const auto* name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
                sni = name ? name : "";
                auto* cert = SSL_get0_peer_certificate(ssl);
                if (cert && SSL_get_verify_result(ssl) == X509_V_OK) {
                    client_serial = ASN1_INTEGER_get(X509_get0_serialNumber(cert));
                    client_authenticated = X509_cmp(cert, certs_.client.cert.get()) == 0;
                }
            }
            if (reply_ == response::stay_in_http) return;

            std::string reply = reply_ == response::reject_status ? "HTTP/1.1 200 OK\r\n" :
                "HTTP/1.1 101 Switching Protocols\r\n";
            if (reply_ != response::no_upgrade) reply += "uPgRaDe: websocket\r\n";
            if (reply_ != response::no_connection) reply += "Connection: keep-alive, Upgrade\r\n";
            reply += "Sec-WebSocket-Accept: " + (reply_ == response::wrong_accept ? acceptance("wrong") : acceptance(key));
            reply += reply_ == response::wrong_protocol ? "\r\nSec-WebSocket-Protocol: other\r\n" :
                                                         "\r\nSec-WebSocket-Protocol: quotes.v1\r\n";
            if (reply_ == response::compressed_upgrade) {
                require(get_header(request, "Sec-WebSocket-Extensions") == "permessage-deflate; client_no_context_takeover",
                        "mTLS client did not offer compression");
            }
            if (reply_ == response::compressed_upgrade || reply_ == response::unsolicited_extension)
                reply += "Sec-WebSocket-Extensions: permessage-deflate\r\n";
            // One application write deliberately combines HTTP headers and the first WS message.
            reply += "\r\n";
            if (reply_ == response::compressed_upgrade)
                reply.append("\xc1\x07\xf2\x48\xcd\xc9\xc9\x07\x00", 9); // RFC 7692 Hello
            else
                reply.append("\x81\x04tick", 6);
            require(bufferevent_write(stream_.get(), reply.data(), reply.size()) == 0, "send test upgrade and tick");
            upgraded_ = true;
        }

        // Test clients only send short, masked text/Close frames.
        while (evbuffer_get_length(input) >= 2) {
            unsigned char prefix[2];
            require(evbuffer_copyout(input, prefix, 2) == 2, "read frame prefix");
            const auto length = static_cast<std::size_t>(prefix[1] & 0x7f);
            require((prefix[0] & 0x80) && (prefix[1] & 0x80) && length <= 125, "client sent unexpected frame");
            if (evbuffer_get_length(input) < 6 + length) return;
            std::array<unsigned char, 131> frame{};
            require(evbuffer_remove(input, frame.data(), 6 + length) == static_cast<int>(6 + length),
                    "read masked client frame");
            for (std::size_t i = 0; i < length; ++i) frame[6 + i] ^= frame[2 + i % 4];
            const unsigned opcode = frame[0] & 0xf;
            if (opcode == 1) {
                ++texts;
                received.assign(reinterpret_cast<const char*>(frame.data() + 6), length);
            } else if (opcode == 8) {
                ++closes;
                require(length == 2 && frame[6] == 3 && frame[7] == 0xe8, "client sent unexpected close code");
                if (reply_ == response::withhold_close) continue;
                const unsigned char ack[]{0x88, 2, 3, 0xe8};
                require(bufferevent_write(stream_.get(), ack, sizeof(ack)) == 0, "reply to WS close");
            } else {
                throw std::runtime_error("unexpected opcode");
            }
        }
    }

public:
    int connections{}, requests{}, texts{}, closes{};
    bool client_authenticated{}, transport_closed{}, received_close_notify{}, resumed{}, decline_ticket{};
    int offered_tickets{}, tickets_per_handshake{-1};
    long client_serial{};
    std::uint16_t port{};
    std::string first_line, host_header, sni, received, failure;

    loopback_peer(event_base* base, const pki& certs, wire mode, response reply, bool wrong_name = false,
                  std::uint32_t listen_ip = INADDR_LOOPBACK, std::uint16_t listen_port = 0)
        : base_(base), certs_(certs), reply_(reply) {
        if (mode != wire::plain) {
            context_.reset(SSL_CTX_new(TLS_server_method()));
            const auto& id = wrong_name ? certs.other_name : certs.server;
            require(context_ && SSL_CTX_use_certificate(context_.get(), id.cert.get()) == 1 &&
                    SSL_CTX_use_PrivateKey(context_.get(), id.key.get()) == 1 &&
                    SSL_CTX_add1_chain_cert(context_.get(), certs.intermediate.cert.get()) == 1, "server test identity");
            if (mode == wire::mutual_tls) {
                require(X509_STORE_add_cert(SSL_CTX_get_cert_store(context_.get()), certs.root.cert.get()) == 1,
                        "test server trust");
                SSL_CTX_set_verify(context_.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
            }
        }
        sockaddr_in bound{};
        bound.sin_family = AF_INET;
        bound.sin_addr.s_addr = htonl(listen_ip);
        bound.sin_port = htons(listen_port);
        listener_.reset(evconnlistener_new_bind(base_, accept_cb, this, LEV_OPT_CLOSE_ON_FREE,
                        8, reinterpret_cast<sockaddr*>(&bound), sizeof(bound)));
        require(static_cast<bool>(listener_), "bind loopback listener");
        ev_socklen_t length = sizeof(bound);
        require(getsockname(evconnlistener_get_fd(listener_.get()), reinterpret_cast<sockaddr*>(&bound), &length) == 0,
                "get loopback port");
        port = ntohs(bound.sin_port);
    }
    void test_tickets(int version) {
        const unsigned char id[] = "ws-loopback";
        require(SSL_CTX_set_min_proto_version(context_.get(), version) == 1 &&
                SSL_CTX_set_max_proto_version(context_.get(), version) == 1 &&
                SSL_CTX_set_session_id_context(context_.get(), id, sizeof(id) - 1) == 1,
                "pin fixture TLS version and session id context");
        auto decrypt = [](SSL*, SSL_SESSION*, const unsigned char*, std::size_t,
                          SSL_TICKET_STATUS status, void* arg) noexcept -> SSL_TICKET_RETURN {
            auto& peer = *static_cast<loopback_peer*>(arg);
            switch (status) {
            case SSL_TICKET_SUCCESS:
            case SSL_TICKET_SUCCESS_RENEW:
                ++peer.offered_tickets;
                if (peer.decline_ticket) return SSL_TICKET_RETURN_IGNORE_RENEW;
                return status == SSL_TICKET_SUCCESS ? SSL_TICKET_RETURN_USE : SSL_TICKET_RETURN_USE_RENEW;
            case SSL_TICKET_NONE: return SSL_TICKET_RETURN_IGNORE;
            case SSL_TICKET_EMPTY:
            case SSL_TICKET_NO_DECRYPT: return SSL_TICKET_RETURN_IGNORE_RENEW;
            default: return SSL_TICKET_RETURN_ABORT;
            }
        };
        require(SSL_CTX_set_session_ticket_cb(context_.get(), nullptr, decrypt, this) == 1,
                "install test server ticket observer");
    }

    // Keep the listener, ticket keys and server session cache across connections.
    void disconnect() {
        if (stream_) bufferevent_setcb(stream_.get(), nullptr, nullptr, nullptr, nullptr);
        stream_.reset();
    }
    ~loopback_peer() { disconnect(); }
};

} // namespace ws_test
