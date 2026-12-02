#pragma once

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace e4ppx::openssl {

struct client_options {
    std::string ca_file;
    std::string cert_file;
    std::string key_file;

    bool empty() const noexcept { return ca_file.empty() && cert_file.empty() && key_file.empty(); }
    void validate() const {
        if (ca_file.find('\0') != ca_file.npos || cert_file.find('\0') != cert_file.npos ||
            key_file.find('\0') != key_file.npos) throw std::invalid_argument("NUL in TLS file path");
        if (cert_file.empty() != key_file.empty())
            throw std::invalid_argument("TLS requires both cert_file and key_file for a client identity");
    }
};

inline void check_tls(int result, std::string_view operation) {
    if (result == 1) return;
    std::string what(operation);
    if (auto* detail = ERR_reason_error_string(ERR_peek_last_error())) {
        what.append(" (").append(detail).append(")");
    }
    throw std::runtime_error(what);
}

// OpenSSL 1.1 and later manage global initialization and cleanup.
struct engine final {};

class context final {
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx_{nullptr, SSL_CTX_free};
public:
    using handle_type = SSL_CTX*;
    static context create_client(const client_options& options = {}) {
        options.validate();
        ERR_clear_error();
        context ctx;
        ctx.ctx_.reset(SSL_CTX_new(TLS_client_method()));
        if (!ctx.ctx_) throw std::runtime_error("Cannot create TLS client context");
        auto* raw = ctx.handle();
        check_tls(SSL_CTX_set_min_proto_version(raw, TLS1_2_VERSION), "Cannot set minimum TLS version");
        SSL_CTX_set_verify(raw, SSL_VERIFY_PEER, nullptr);
        // A service must never display a passphrase prompt.
        SSL_CTX_set_default_passwd_cb(raw, [](char*, int, int, void*) -> int { return 0; });

        if (!options.ca_file.empty()) {
            check_tls(SSL_CTX_load_verify_locations(raw, options.ca_file.c_str(), nullptr),
                      "Cannot load ca_file");
        } else {
            check_tls(SSL_CTX_set_default_verify_paths(raw), "Cannot load default CA paths");
#if defined(_WIN32) && OPENSSL_VERSION_NUMBER >= 0x30200000L
            check_tls(SSL_CTX_load_verify_store(raw, "org.openssl.winstore:"),
                      "Cannot open Windows ROOT certificate store");
#endif
        }
        if (!options.cert_file.empty()) {
            check_tls(SSL_CTX_use_certificate_chain_file(raw, options.cert_file.c_str()),
                      "Cannot load cert_file");
            check_tls(SSL_CTX_use_PrivateKey_file(raw, options.key_file.c_str(), SSL_FILETYPE_PEM),
                      "Cannot load key_file for client certificate");
            check_tls(SSL_CTX_check_private_key(raw), "TLS client certificate and key do not match");
        }
        return ctx;
    }

    handle_type handle() const noexcept { return ctx_.get(); }
    operator handle_type() const noexcept { return handle(); }
    void set_verify_callback(int (*callback)(int, X509_STORE_CTX*)) {
        SSL_CTX_set_verify(handle(), SSL_VERIFY_PEER, callback);
    }
};
} // namespace e4ppx::openssl
