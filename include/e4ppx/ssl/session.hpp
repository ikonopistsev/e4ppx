#pragma once

#include "e4ppx/ssl/context.hpp"
#include <event2/util.h>
#include <openssl/x509v3.h>
#include <array>

namespace e4ppx::openssl {

inline bool is_ip_literal(const char* host) noexcept {
    std::array<unsigned char, 16> binary{};
    return evutil_inet_pton(AF_INET, host, binary.data()) == 1 ||
           evutil_inet_pton(AF_INET6, host, binary.data()) == 1;
}

// The same identity is used for certificate verification and DNS SNI.
// RFC 6066 excludes IP literals from the SNI host_name field.
inline void set_peer_identity(SSL* ssl, std::string_view host) {
    if (!ssl || host.empty() || host.find('\0') != host.npos)
        throw std::invalid_argument("Missing or invalid TLS peer name");
    std::string name(host);
    auto* param = SSL_get0_param(ssl);
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (is_ip_literal(name.c_str())) {
        check_tls(X509_VERIFY_PARAM_set1_ip_asc(param, name.c_str()), "Cannot set TLS IP identity");
    } else {
        check_tls(SSL_set1_host(ssl, name.c_str()), "Cannot set TLS DNS identity");
        check_tls(SSL_set_tlsext_host_name(ssl, name.c_str()), "Cannot set TLS SNI");
    }
}

class session {
    std::unique_ptr<SSL, decltype(&SSL_free)> ssl_{nullptr, SSL_free};
public:
    using handle_type = SSL*;
    session() = default;
    explicit session(SSL_CTX* ctx) : ssl_(SSL_new(ctx), SSL_free) {
        if (!ssl_) throw std::runtime_error("Cannot allocate TLS session");
    }
    handle_type handle() const noexcept { return ssl_.get(); }
    operator handle_type() const noexcept { return handle(); }
    handle_type release() noexcept { return ssl_.release(); }
    void set_hostname(std::string_view host) { set_peer_identity(handle(), host); }
    std::unique_ptr<X509, decltype(&X509_free)> get_peer_certificate() const {
        return {SSL_get_peer_certificate(handle()), X509_free};
    }
    bool verify_hostname(std::string_view host) const {
        auto cert = get_peer_certificate();
        if (!cert || host.empty() || host.find('\0') != host.npos) return false;
        std::string name(host);
        return is_ip_literal(name.c_str())
            ? X509_check_ip_asc(cert.get(), name.c_str(), 0) == 1
            : X509_check_host(cert.get(), name.c_str(), name.size(), X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, nullptr) == 1;
    }
};
} // namespace e4ppx::openssl
