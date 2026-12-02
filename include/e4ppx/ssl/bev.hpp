#pragma once

#include "e4ppx/ssl/transport.hpp"
#include <event2/bufferevent_ssl.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <memory>

namespace e4ppx {
namespace openssl {

// SSL buffer event class
class bev 
    : public e4pp::bev
{
    // Import types from base class
    using queue_handle_type = e4pp::queue_handle_type;
    using bev_flag = e4pp::bev_flag;
    using dns_handle_type = e4pp::dns_handle_type;
    
    // Import constants from base class  
    static constexpr auto bev_close_on_free = e4pp::bev_close_on_free;
    
private:
    auto assert_ssl() const noexcept
    {
        auto ssl_ptr = bufferevent_openssl_get_ssl(assert_handle());
        assert(ssl_ptr);
        return ssl_ptr;
    }

public:
    // Default constructor - empty SSL bev
    bev() = default;
    
    // Move constructor and assignment
    bev(bev&&) = default;
    bev& operator=(bev&&) = default;
    
    // No copy constructor/assignment
    bev(const bev&) = delete;
    bev& operator=(const bev&) = delete;

    static auto create(SSL* ssl, queue_handle_type queue, evutil_socket_t fd,
        bufferevent_ssl_state state = BUFFEREVENT_SSL_CONNECTING,
        bev_flag opt = bev_close_on_free)
    {
        assert(ssl);
        assert(queue);
        
        auto ptr = e4pp::detail::check_pointer("bufferevent_openssl_socket_new",
            bufferevent_openssl_socket_new(queue, fd, ssl, state, opt));
        
        return bev{ptr};
    }    

    // Create SSL buffer event for accepting connections (server mode)
    static auto accept(SSL* ssl, queue_handle_type queue, 
        evutil_socket_t fd, bev_flag opt = bev_close_on_free)
    {
        assert(ssl);
        assert(queue);
        assert(fd != -1); // Server must have valid connected socket
        
        auto ptr = e4pp::detail::check_pointer("bufferevent_openssl_socket_new",
            bufferevent_openssl_socket_new(queue, fd, ssl, 
                BUFFEREVENT_SSL_ACCEPTING, opt));        
        return bev{ptr};
    }    

    // Constructor from raw handle (takes ownership)
    explicit bev(e4pp::bufferevent_ptr ptr) noexcept
        { attach(ptr); }

    // Constructor from SSL* and queue (takes ownership of SSL*)
    explicit bev(SSL* ssl, queue_handle_type queue, 
        evutil_socket_t fd = -1, bev_flag opt = bev_close_on_free)
        : e4pp::bev{create(ssl, queue, fd, BUFFEREVENT_SSL_CONNECTING, opt)} 
    {   }

    // Get SSL handle from bufferevent
    SSL* ssl() const noexcept
    {
        return assert_ssl();
    }

    operator SSL*() const noexcept
    {
        return assert_ssl();
    }

    void shutdown() noexcept
    {
        ssl_transport{}.shutdown(handle());
    }

    void connect(e4pp::dns_handle_type dns, int af,
        const std::string& hostname, int port)
    {
        if (hostname.find('\0') != hostname.npos)
            throw std::invalid_argument("Invalid TLS peer name");
        ssl_transport{}.connect(assert_handle(), dns, af, hostname.c_str(), port);
    }

    // SSL-specific methods
    
    // Check if SSL handshake is complete
    bool is_ssl_connected() const noexcept
    {
        return SSL_is_init_finished(assert_ssl());
    }

    // Set SSL shutdown state explicitly
    void set_shutdown_state(int mode) noexcept
    {
        SSL_set_shutdown(assert_ssl(), mode);
    }

    // Get current SSL shutdown state
    int get_shutdown_state() const noexcept
    {
        return SSL_get_shutdown(assert_ssl());
    }

    // Check if we received shutdown from peer
    bool received_shutdown() const noexcept
    {
        return (get_shutdown_state() & SSL_RECEIVED_SHUTDOWN) != 0;
    }

    // Check if we sent shutdown to peer
    bool sent_shutdown() const noexcept
    {
        return (get_shutdown_state() & SSL_SENT_SHUTDOWN) != 0;
    }

    // Get SSL error (requires OpenSSL support in libevent)
    unsigned long get_ssl_error() const noexcept
    {
        return bufferevent_get_openssl_error(assert_handle());
    }

    // Allow dirty shutdown (requires OpenSSL support in libevent)
    void allow_dirty_shutdown() noexcept
    {
        bufferevent_openssl_set_allow_dirty_shutdown(assert_handle(), 1);
    }

    // Get peer certificate
    X509* get_peer_certificate() const noexcept
    {
        return SSL_get_peer_certificate(assert_ssl());
    }

    // Get cipher info
    auto get_cipher() const noexcept
    {
        return SSL_get_cipher(assert_ssl());
    }

    // Get SSL version
    auto get_version() const noexcept
    {
        return SSL_get_version(assert_ssl());
    }
};

} // namespace openssl
} // namespace e4ppx