#pragma once

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace e4ppx::openssl {

// One origin and one outstanding ticket per feeder. Access is serialized by
// the caller. Only an orderly connection can provide a ticket for its successor.
class session_cache final {
    using clock = std::chrono::steady_clock;
    using chain = STACK_OF(X509);
    static void free_chain(chain* certs) noexcept { sk_X509_pop_free(certs, X509_free); }

    std::unique_ptr<SSL_SESSION, decltype(&SSL_SESSION_free)> ticket_{nullptr, SSL_SESSION_free};
    std::unique_ptr<chain, decltype(&free_chain)> peer_{nullptr, free_chain};
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> identity_{nullptr, SSL_CTX_free};
    std::string host_;
    std::uint16_t port_{};
    std::uint64_t generation_{};
    clock::time_point expires_{};

    static bool current(X509* cert) noexcept {
        return X509_cmp_current_time(X509_get0_notBefore(cert)) < 0 &&
               X509_cmp_current_time(X509_get0_notAfter(cert)) > 0;
    }

    bool same_identity(SSL_CTX* ctx) const noexcept {
        auto* leaf = SSL_CTX_get0_certificate(ctx);
        if (!identity_ || !leaf) return !identity_ && !leaf;
        if (X509_cmp(SSL_CTX_get0_certificate(identity_.get()), leaf) != 0 || !current(leaf)) return false;
        chain *previous{}, *actual{};
        SSL_CTX_get0_chain_certs(identity_.get(), &previous);
        SSL_CTX_get0_chain_certs(ctx, &actual);
        const int count = sk_X509_num(actual);
        if (count != sk_X509_num(previous)) return false;
        for (int i = 0; i < count; ++i) {
            auto* cert = sk_X509_value(actual, i);
            if (X509_cmp(sk_X509_value(previous, i), cert) != 0 || !current(cert)) return false;
        }
        return true;
    }

    // A resumed handshake does not send the server certificates again. Verify
    // the original peer-supplied chain against today's store, date and DNS/IP.
    bool trusted(SSL* ssl) const noexcept {
        if (!peer_ || sk_X509_num(peer_.get()) < 1) return false;
        std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> verify{X509_STORE_CTX_new(), X509_STORE_CTX_free};
        auto* store = SSL_CTX_get_cert_store(SSL_get_SSL_CTX(ssl));
        if (!verify || X509_STORE_CTX_init(verify.get(), store, sk_X509_value(peer_.get(), 0), peer_.get()) != 1 ||
            X509_STORE_CTX_set_default(verify.get(), "ssl_server") != 1) return false;
        auto* params = X509_STORE_CTX_get0_param(verify.get());
        if (X509_VERIFY_PARAM_set1(params, SSL_get0_param(ssl)) != 1) return false;
        X509_VERIFY_PARAM_set_auth_level(params, SSL_get_security_level(ssl));
        return X509_verify_cert(verify.get()) == 1;
    }

public:
    // Called after hostname setup on the fresh per-connection context. The
    // native cache records whether TLS 1.3 actually issued a new ticket.
    std::uint64_t offer(SSL* ssl, std::string_view host, std::uint16_t port) {
        ++generation_;
        auto* ctx = SSL_get_SSL_CTX(ssl);
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
        SSL_CTX_sess_set_cache_size(ctx, 1);
        auto ticket = std::move(ticket_);
        if (port == port_ && host == host_ && ticket && clock::now() < expires_ &&
            same_identity(ctx) && trusted(ssl) && SSL_set_session(ssl, ticket.get()) == 1) return generation_;
        peer_.reset();
        identity_.reset();
        host_.assign(host);
        port_ = port;
        ERR_clear_error(); // a cache miss falls through to ordinary TLS verification
        return generation_;
    }

    // SSL_shutdown has sent close_notify. The current session also includes
    // the most recent TLS 1.3 NewSessionTicket processed during application I/O.
    void remember(SSL* ssl, std::uint64_t generation, clock::time_point connected) noexcept {
        // A retiring connection may finish after a replacement has already opened.
        if (generation != generation_ || SSL_get_verify_result(ssl) != X509_V_OK) return;
        auto* session = SSL_get0_session(ssl);
        if (!session || !SSL_SESSION_is_resumable(session)) return;
        auto* ctx = SSL_get_SSL_CTX(ssl);
        if (SSL_version(ssl) >= TLS1_3_VERSION && SSL_CTX_sess_number(ctx) == 0) return;
        if (!SSL_session_reused(ssl)) {
            peer_.reset(X509_chain_up_ref(SSL_get_peer_cert_chain(ssl)));
            if (!peer_) return;
            identity_.reset();
            if (SSL_CTX_get0_certificate(ctx)) {
                if (SSL_CTX_up_ref(ctx) != 1) return;
                identity_.reset(ctx);
            }
            // Renewed tickets must not extend the lifetime of the original authentication.
            auto lifetime = std::chrono::seconds(SSL_SESSION_get_timeout(session));
            const auto hint = std::chrono::seconds(SSL_SESSION_get_ticket_lifetime_hint(session));
            if (hint.count() > 0 && hint < lifetime) lifetime = hint;
            expires_ = connected + lifetime;
        }
        if (clock::now() < expires_) ticket_.reset(SSL_SESSION_dup(session));
    }
};

} // namespace e4ppx::openssl
