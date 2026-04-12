#pragma once

#include "e4pp/bev.hpp"
#include <event2/bufferevent_ssl.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

namespace e4ppx {
namespace openssl {

// --- SSL transport policy ---

struct ssl_transport
{
    SSL* ssl_{};
    bufferevent_ssl_state state_{BUFFEREVENT_SSL_CONNECTING};

    ssl_transport() = default;

    // Connect mode (client)
    explicit ssl_transport(SSL* ssl) noexcept
        : ssl_{ssl}
        , state_{BUFFEREVENT_SSL_CONNECTING}
    {
        assert(ssl);
    }

    // Explicit state (client connect or server accept)
    ssl_transport(SSL* ssl, bufferevent_ssl_state state) noexcept
        : ssl_{ssl}
        , state_{state}
    {
        assert(ssl);
    }

    // Accept mode (server) convenience
    static ssl_transport accepting(SSL* ssl) noexcept
    {
        return ssl_transport{ssl, BUFFEREVENT_SSL_ACCEPTING};
    }

    // --- transport interface ---

    e4pp::bufferevent_ptr create(e4pp::queue_handle_type base,
        evutil_socket_t fd, e4pp::bev_flag opts) const
    {
        assert(ssl_);
        return e4pp::detail::check_pointer(
            "bufferevent_openssl_socket_new",
            bufferevent_openssl_socket_new(base, fd, ssl_, state_, opts));
    }

    void connect(e4pp::bufferevent_ptr h,
        const sockaddr* addr, int len) const
    {
        assert(h && addr);
        e4pp::detail::check_result("bufferevent_socket_connect",
            bufferevent_socket_connect(h,
                const_cast<sockaddr*>(addr), len));
    }

    void connect(e4pp::bufferevent_ptr h,
        e4pp::dns_handle_type dns, int af,
        const char* hostname, int port) const
    {
        assert(h && dns && hostname);

        auto ssl_ptr = bufferevent_openssl_get_ssl(h);
        if (ssl_ptr)
        {
            // Set expected hostname for certificate verification
            SSL_set1_host(ssl_ptr, hostname);
            // Set SNI hostname for SSL handshake
            SSL_set_tlsext_host_name(ssl_ptr, hostname);
        }

        e4pp::detail::check_result(
            "bufferevent_socket_connect_hostname",
            bufferevent_socket_connect_hostname(h, dns,
                af, hostname, port));
    }

    void shutdown(e4pp::bufferevent_ptr h) const noexcept
    {
        if (!h)
            return;

        auto ssl_ptr = bufferevent_openssl_get_ssl(h);
        if (!ssl_ptr)
            return;

        // If the underlying socket is closed or in error state,
        // set SSL_RECEIVED_SHUTDOWN to avoid waiting for close_notify
        evutil_socket_t fd = bufferevent_getfd(h);
        if (fd == -1)
            SSL_set_shutdown(ssl_ptr, SSL_RECEIVED_SHUTDOWN);

        SSL_shutdown(ssl_ptr);
    }

    // --- SSL-specific accessors ---

    static SSL* get_ssl(e4pp::bufferevent_ptr h) noexcept
    {
        return bufferevent_openssl_get_ssl(h);
    }

    static unsigned long get_error(e4pp::bufferevent_ptr h) noexcept
    {
        return bufferevent_get_openssl_error(h);
    }

    static void allow_dirty_shutdown(e4pp::bufferevent_ptr h) noexcept
    {
        bufferevent_openssl_set_allow_dirty_shutdown(h, 1);
    }

    static bool is_ssl_connected(e4pp::bufferevent_ptr h) noexcept
    {
        auto s = bufferevent_openssl_get_ssl(h);
        return s && SSL_is_init_finished(s);
    }

    static X509* get_peer_certificate(e4pp::bufferevent_ptr h) noexcept
    {
        auto s = bufferevent_openssl_get_ssl(h);
        return s ? SSL_get_peer_certificate(s) : nullptr;
    }

    static auto get_cipher(e4pp::bufferevent_ptr h) noexcept
    {
        auto s = bufferevent_openssl_get_ssl(h);
        return s ? SSL_get_cipher(s) : nullptr;
    }

    static auto get_version(e4pp::bufferevent_ptr h) noexcept
    {
        auto s = bufferevent_openssl_get_ssl(h);
        return s ? SSL_get_version(s) : nullptr;
    }

    static void set_shutdown_state(e4pp::bufferevent_ptr h, int mode) noexcept
    {
        auto s = bufferevent_openssl_get_ssl(h);
        if (s)
            SSL_set_shutdown(s, mode);
    }

    static int get_shutdown_state(e4pp::bufferevent_ptr h) noexcept
    {
        auto s = bufferevent_openssl_get_ssl(h);
        return s ? SSL_get_shutdown(s) : 0;
    }
};

} // namespace openssl
} // namespace e4ppx
