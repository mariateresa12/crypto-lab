/*
 * crypto_demo.cpp - Cryptographic inventory lab (OpenSSL 3.x, C++17)
 *
 * Usage:
 *   ./crypto_demo                         -> primitives demo
 *   ./crypto_demo server <cert> <key>     -> TLS server on port 4433
 */
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>

namespace {

using Bytes = std::vector<unsigned char>;

// Trap case: AES-256 key and IV hardcoded in the source.
// (A 32-char literal cannot initialize unsigned char[32] in C++, so the
// key is kept as text and viewed as bytes.)
constexpr char HARDCODED_KEY_TEXT[] = "0123456789abcdef0123456789abcdef";
static_assert(sizeof(HARDCODED_KEY_TEXT) - 1 == 32, "key must be 32 bytes");
const unsigned char *const HARDCODED_KEY =
    reinterpret_cast<const unsigned char *>(HARDCODED_KEY_TEXT);
constexpr std::size_t HARDCODED_KEY_LEN = 32;

const unsigned char STATIC_IV[16] = "fixed_iv_123456";

const unsigned char MSG[] = "secret message from crypto-lab";
constexpr std::size_t MSG_LEN = sizeof(MSG) - 1;

// ---------- RAII helpers ----------
template <auto Fn>
struct FnDeleter {
    template <typename T>
    void operator()(T *p) const { Fn(p); }
};

using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, FnDeleter<EVP_CIPHER_CTX_free>>;
using MdCtxPtr     = std::unique_ptr<EVP_MD_CTX, FnDeleter<EVP_MD_CTX_free>>;
using PkeyPtr      = std::unique_ptr<EVP_PKEY, FnDeleter<EVP_PKEY_free>>;
using PkeyCtxPtr   = std::unique_ptr<EVP_PKEY_CTX, FnDeleter<EVP_PKEY_CTX_free>>;
using RsaPtr       = std::unique_ptr<RSA, FnDeleter<RSA_free>>;
using BnPtr        = std::unique_ptr<BIGNUM, FnDeleter<BN_free>>;
using SslCtxPtr    = std::unique_ptr<SSL_CTX, FnDeleter<SSL_CTX_free>>;
using SslPtr       = std::unique_ptr<SSL, FnDeleter<SSL_free>>;
using BioPtr       = std::unique_ptr<BIO, FnDeleter<BIO_free_all>>;

// Throws a std::runtime_error that includes the OpenSSL error queue
[[noreturn]] void fail(const std::string &what)
{
    std::string msg = "Error in " + what;
    ERR_print_errors_cb(
        [](const char *s, std::size_t len, void *u) -> int {
            static_cast<std::string *>(u)->append("\n  ").append(s, len);
            return 1;
        },
        &msg);
    throw std::runtime_error(msg);
}

void print_hex(const std::string &label, const unsigned char *buf, std::size_t len)
{
    std::ostringstream hex;
    hex << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < len && i < 16; i++)
        hex << std::setw(2) << static_cast<unsigned>(buf[i]);

    std::cout << std::left << std::setw(28) << label << ' ' << hex.str()
              << (len > 16 ? "..." : "") << " (" << len << " bytes)\n";
}

void print_hex(const std::string &label, const Bytes &b)
{
    print_hex(label, b.data(), b.size());
}

// ---------- Hashes and key derivation ----------
Bytes digest(const EVP_MD *md, const char *name)
{
    Bytes out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    if (!md || !EVP_Digest(MSG, MSG_LEN, out.data(), &len, md, nullptr)) fail(name);
    out.resize(len);
    return out;
}

void demo_hashes()
{
    // Historical note: MD5 used to be used here; already migrated (trap comment)
    print_hex("SHA-256", digest(EVP_sha256(), "SHA-256"));
    print_hex("SHA3-256", digest(EVP_sha3_256(), "SHA3-256"));

    // Weak: MD5 and SHA-1
    print_hex("MD5 (weak)", digest(EVP_md5(), "MD5"));
    print_hex("SHA-1 (weak)", digest(EVP_sha1(), "SHA-1"));

    // HMAC-SHA256 with the hardcoded key
    Bytes mac(EVP_MAX_MD_SIZE);
    unsigned int mac_len = 0;
    if (!HMAC(EVP_sha256(), HARDCODED_KEY, static_cast<int>(HARDCODED_KEY_LEN),
              MSG, MSG_LEN, mac.data(), &mac_len)) fail("HMAC");
    mac.resize(mac_len);
    print_hex("HMAC-SHA256", mac);

    // PBKDF2-HMAC-SHA256 with a fixed salt
    const std::string salt = "fixed-salt";
    Bytes dk(32);
    if (!PKCS5_PBKDF2_HMAC("password", 8,
                           reinterpret_cast<const unsigned char *>(salt.data()),
                           static_cast<int>(salt.size()), 100000, EVP_sha256(),
                           static_cast<int>(dk.size()), dk.data())) fail("PBKDF2");
    print_hex("PBKDF2-SHA256", dk);
}

// ---------- Generic symmetric encryption ----------
Bytes encrypt(const EVP_CIPHER *cipher, const unsigned char *key, const unsigned char *iv)
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) fail("EVP_CIPHER_CTX_new");

    Bytes out(MSG_LEN + EVP_MAX_BLOCK_LENGTH);
    int len = 0, total = 0;
    if (!EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, key, iv)) fail("EncryptInit");
    if (!EVP_EncryptUpdate(ctx.get(), out.data(), &len, MSG, static_cast<int>(MSG_LEN)))
        fail("EncryptUpdate");
    total = len;
    if (!EVP_EncryptFinal_ex(ctx.get(), out.data() + len, &len)) fail("EncryptFinal");
    total += len;
    out.resize(static_cast<std::size_t>(total));
    return out;
}

void demo_symmetric()
{
    std::array<unsigned char, 32> key{};
    std::array<unsigned char, 12> iv{};
    std::array<unsigned char, 16> tag{};

    // AES-256-GCM with random key and IV (correct)
    if (RAND_bytes(key.data(), static_cast<int>(key.size())) != 1 ||
        RAND_bytes(iv.data(), static_cast<int>(iv.size())) != 1) fail("RAND");

    {
        CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
        if (!ctx) fail("EVP_CIPHER_CTX_new");
        Bytes out(MSG_LEN + EVP_MAX_BLOCK_LENGTH);
        int l1 = 0, l2 = 0;
        if (!EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.data(), iv.data()))
            fail("GCM init");
        if (!EVP_EncryptUpdate(ctx.get(), out.data(), &l1, MSG, static_cast<int>(MSG_LEN)))
            fail("GCM update");
        if (!EVP_EncryptFinal_ex(ctx.get(), out.data() + l1, &l2)) fail("GCM final");
        if (!EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG,
                                 static_cast<int>(tag.size()), tag.data())) fail("GCM tag");
        out.resize(static_cast<std::size_t>(l1 + l2));
        print_hex("AES-256-GCM", out);
        print_hex("AES-256-GCM tag", tag.data(), tag.size());
    }

    // ChaCha20-Poly1305
    print_hex("ChaCha20-Poly1305", encrypt(EVP_chacha20_poly1305(), key.data(), iv.data()));

    // AES-256-CBC with hardcoded key and static IV (trap)
    print_hex("AES-256-CBC (static IV)", encrypt(EVP_aes_256_cbc(), HARDCODED_KEY, STATIC_IV));

    // AES-128-ECB (weak: ECB mode)
    print_hex("AES-128-ECB (weak)", encrypt(EVP_aes_128_ecb(), HARDCODED_KEY, nullptr));
}

// ---------- Signing helper (md == nullptr for Ed25519) ----------
Bytes sign(EVP_PKEY *pkey, const EVP_MD *md, const char *what)
{
    MdCtxPtr mctx(EVP_MD_CTX_new());
    if (!mctx) fail("EVP_MD_CTX_new");
    std::size_t siglen = 0;
    if (!EVP_DigestSignInit(mctx.get(), nullptr, md, nullptr, pkey) ||
        !EVP_DigestSign(mctx.get(), nullptr, &siglen, MSG, MSG_LEN)) fail(what);
    Bytes sig(siglen);
    if (!EVP_DigestSign(mctx.get(), sig.data(), &siglen, MSG, MSG_LEN)) fail(what);
    sig.resize(siglen);
    return sig;
}

// ---------- RSA: modern EVP API and legacy API ----------
void demo_rsa()
{
    // RSA-2048 with the EVP API + SHA-256 signature
    PkeyPtr pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(2048)));
    if (!pkey) fail("RSA-2048 keygen");
    print_hex("RSA-2048 SHA-256 signature", sign(pkey.get(), EVP_sha256(), "RSA sign"));

    // RSA-1024 with the legacy RSA_* API (weak and deprecated)
    RsaPtr rsa(RSA_new());
    BnPtr e(BN_new());
    if (!rsa || !e || !BN_set_word(e.get(), RSA_F4) ||
        !RSA_generate_key_ex(rsa.get(), 1024, e.get(), nullptr)) fail("RSA-1024 legacy");
    std::cout << std::left << std::setw(28) << "RSA legacy (weak)" << ' '
              << RSA_bits(rsa.get()) << " bits\n";
}

// ---------- ECC: ECDSA, ECDH, X25519, Ed25519 ----------
void derive(EVP_PKEY *priv, EVP_PKEY *peer, const std::string &label)
{
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new(priv, nullptr));
    std::size_t slen = 0;
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0 ||
        EVP_PKEY_derive_set_peer(ctx.get(), peer) <= 0 ||
        EVP_PKEY_derive(ctx.get(), nullptr, &slen) <= 0) fail(label);

    Bytes secret(slen);
    if (EVP_PKEY_derive(ctx.get(), secret.data(), &slen) <= 0) fail(label);
    secret.resize(slen);
    print_hex(label, secret);
    OPENSSL_cleanse(secret.data(), secret.size());   // wipe the shared secret
}

void demo_ecc()
{
    // ECDH over P-256
    PkeyPtr a(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
    PkeyPtr b(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
    if (!a || !b) fail("EC keygen");
    derive(a.get(), b.get(), "ECDH P-256 secret");

    // ECDSA P-256 / SHA-256
    print_hex("ECDSA P-256 signature", sign(a.get(), EVP_sha256(), "ECDSA"));

    // X25519
    PkeyPtr x1(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"));
    PkeyPtr x2(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"));
    if (!x1 || !x2) fail("X25519 keygen");
    derive(x1.get(), x2.get(), "X25519 secret");

    // Ed25519 (signature without a prior digest)
    PkeyPtr ed(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"));
    if (!ed) fail("Ed25519 keygen");
    print_hex("Ed25519 signature", sign(ed.get(), nullptr, "Ed25519"));
}

// ---------- TLS server with an explicit policy ----------
[[noreturn]] void run_tls_server(const char *cert, const char *key)
{
    SslCtxPtr ctx(SSL_CTX_new(TLS_server_method()));
    if (!ctx) fail("SSL_CTX_new");

    // Allowed protocol versions
    SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION);

    // TLS 1.2 and TLS 1.3 cipher suites
    if (!SSL_CTX_set_cipher_list(ctx.get(),
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305")) fail("cipher_list");
    if (!SSL_CTX_set_ciphersuites(ctx.get(),
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256")) fail("ciphersuites");

    // Key exchange groups (with OpenSSL >= 3.5 X25519MLKEM768 can be added)
    if (!SSL_CTX_set1_groups_list(ctx.get(), "X25519:P-256:P-384")) fail("groups");

    if (SSL_CTX_use_certificate_chain_file(ctx.get(), cert) <= 0) fail("certificate");
    if (SSL_CTX_use_PrivateKey_file(ctx.get(), key, SSL_FILETYPE_PEM) <= 0) fail("private key");

    BioPtr acceptor(BIO_new_accept("4433"));
    if (!acceptor) fail("BIO_new_accept");
    BIO_set_bind_mode(acceptor.get(), BIO_BIND_REUSEADDR);
    if (BIO_do_accept(acceptor.get()) <= 0) fail("bind 4433");
    std::cout << "TLS server listening on port 4433\n";

    static const std::string response =
        "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\ncrypto-lab openssl\n";

    for (;;) {
        if (BIO_do_accept(acceptor.get()) <= 0) { ERR_print_errors_fp(stderr); continue; }
        BIO *client = BIO_pop(acceptor.get());

        SslPtr ssl(SSL_new(ctx.get()));
        if (!ssl) { BIO_free_all(client); ERR_print_errors_fp(stderr); continue; }
        SSL_set_bio(ssl.get(), client, client);   // the SSL object now owns the BIO

        if (SSL_accept(ssl.get()) > 0) {
            std::cout << "Connection: " << SSL_get_version(ssl.get()) << " / "
                      << SSL_get_cipher_name(ssl.get()) << '\n';
            SSL_write(ssl.get(), response.data(), static_cast<int>(response.size()));
            SSL_shutdown(ssl.get());
        } else {
            ERR_print_errors_fp(stderr);
        }
    }
}

}  // namespace

int main(int argc, char **argv)
{
    try {
        if (argc == 4 && std::strcmp(argv[1], "server") == 0)
            run_tls_server(argv[2], argv[3]);

        std::cout << "== " << OpenSSL_version(OPENSSL_VERSION) << " ==\n";
        demo_hashes();
        demo_symmetric();
        demo_rsa();
        demo_ecc();
    } catch (const std::exception &ex) {
        std::cerr << ex.what() << '\n';
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}