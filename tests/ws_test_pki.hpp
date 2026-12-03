#pragma once

#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>

namespace ws_test {

inline void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

template<auto Free>
struct deleter {
    template<class T>
    void operator()(T* ptr) const noexcept { Free(ptr); }
};

template<class T, auto Free>
using handle = std::unique_ptr<T, deleter<Free>>;

class temp_directory {
    std::filesystem::path path_;

public:
    temp_directory() {
        std::uint64_t id;
        require(RAND_bytes(reinterpret_cast<unsigned char*>(&id), sizeof(id)) == 1, "test PKI RNG");
        path_ = std::filesystem::current_path() / ("ws-test-" + std::to_string(id));
        require(std::filesystem::create_directory(path_), "create temporary test PKI");
    }
    temp_directory(const temp_directory&) = delete;
    ~temp_directory() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }
    std::string file(const char* name) const { return (path_ / name).string(); }
};

struct identity {
    handle<EVP_PKEY, EVP_PKEY_free> key;
    handle<X509, X509_free> cert;
};

inline identity issue(const char* name, long serial, const identity* issuer,
                      bool ca, const char* purpose = nullptr, const char* san = nullptr) {
    handle<EVP_PKEY_CTX, EVP_PKEY_CTX_free> gen{EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr)};
    require(gen && EVP_PKEY_keygen_init(gen.get()) == 1 &&
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(gen.get(), NID_X9_62_prime256v1) == 1,
            "initialize test EC key");
    EVP_PKEY* key = nullptr;
    require(EVP_PKEY_keygen(gen.get(), &key) == 1, "generate test EC key");
    identity id{{}, handle<X509, X509_free>{X509_new()}};
    id.key.reset(key);
    auto* cert = id.cert.get();
    require(cert && X509_set_version(cert, 2) == 1 &&
            ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) == 1 &&
            X509_gmtime_adj(X509_getm_notBefore(cert), -300) &&
            X509_gmtime_adj(X509_getm_notAfter(cert), 86400) &&
            X509_set_pubkey(cert, key) == 1, "initialize test certificate");
    handle<X509_NAME, X509_NAME_free> subject{X509_NAME_new()};
    require(subject && X509_NAME_add_entry_by_txt(subject.get(), "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>(name), -1, -1, 0) == 1 &&
            X509_set_subject_name(cert, subject.get()) == 1, "test certificate name");
    const auto& signer = issuer ? *issuer : id;
    require(X509_set_issuer_name(cert, X509_get_subject_name(signer.cert.get())) == 1, "test issuer");

    X509V3_CTX context{};
    X509V3_set_ctx(&context, signer.cert.get(), cert, nullptr, nullptr, 0);
    auto extension = [&](int nid, const char* value) {
        handle<X509_EXTENSION, X509_EXTENSION_free> ext{X509V3_EXT_conf_nid(nullptr, &context, nid, value)};
        require(ext && X509_add_ext(cert, ext.get(), -1) == 1, "test certificate extension");
    };
    extension(NID_basic_constraints, ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
    extension(NID_key_usage, ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature");
    extension(NID_subject_key_identifier, "hash");
    if (issuer) extension(NID_authority_key_identifier, "keyid:always");
    if (purpose) extension(NID_ext_key_usage, purpose);
    if (san) extension(NID_subject_alt_name, san);
    require(X509_sign(cert, signer.key.get(), EVP_sha256()) > 0, "sign test certificate");
    return id;
}

struct pki {
    temp_directory dir;
    identity root = issue("test root", 1, nullptr, true);
    identity intermediate = issue("test issuer", 2, &root, true);
    identity server = issue("localhost", 3, &intermediate, false, "serverAuth", "DNS:localhost,DNS:fallback.test,IP:127.0.0.1");
    identity other_name = issue("mismatch.test", 4, &intermediate, false, "serverAuth", "DNS:mismatch.test");
    identity client_issuer = issue("test client issuer", 7, &root, true);
    identity client = issue("test feeder", 5, &client_issuer, false, "clientAuth");
    identity other_root = issue("different test root", 6, nullptr, true);

    pki() {
        write_cert("ca.pem", root);
        write_cert("other-ca.pem", other_root);
        write_cert("client-chain.pem", client, &client_issuer);
        write_key("client-key.pem", client);
        write_key("other-key.pem", other_name);
        std::ofstream hosts(dir.file("hosts"));
        hosts << "127.0.0.1 localhost\n127.0.0.2 fallback.test\n127.0.0.1 fallback.test\n";
        hosts.close();
        require(!hosts.fail(), "write loopback hosts file");
    }

    void write_cert(const char* name, const identity& leaf, const identity* chain = nullptr) {
        handle<BIO, BIO_free> file{BIO_new_file(dir.file(name).c_str(), "wb")};
        require(file && PEM_write_bio_X509(file.get(), leaf.cert.get()) == 1, "write test certificate");
        if (chain) require(PEM_write_bio_X509(file.get(), chain->cert.get()) == 1, "write test intermediate");
    }

    void write_key(const char* name, const identity& leaf) {
        handle<BIO, BIO_free> file{BIO_new_file(dir.file(name).c_str(), "wb")};
        require(file && PEM_write_bio_PrivateKey(file.get(), leaf.key.get(), nullptr,
                nullptr, 0, nullptr, nullptr) == 1, "write test private key");
    }
};

} // namespace ws_test
