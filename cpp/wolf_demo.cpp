/*
 * wolf_demo.cpp - Cryptographic inventory lab (wolfSSL / wolfCrypt, C++17)
 *
 * Usage:
 *   ./wolf_demo                                   -> primitives demo
 *   ./wolf_demo client <ip> <host> <ca.crt>       -> TLS 1.3 client to port 443
 */
#include <wolfssl/options.h>          /* must always come first */
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>

namespace {

// Trap case: AES-128 key hardcoded in the source.
// (A 16-char literal cannot initialize byte[16] in C++, so it is kept as
// text and viewed as bytes.)
constexpr char HARDCODED_KEY_TEXT[] = "0123456789abcdef";
static_assert(sizeof(HARDCODED_KEY_TEXT) - 1 == 16, "key must be 16 bytes");
const byte *const HARDCODED_KEY = reinterpret_cast<const byte *>(HARDCODED_KEY_TEXT);
constexpr word32 HARDCODED_KEY_LEN = 16;

// 31 characters + NUL terminator = 32 bytes, a multiple of the AES block size
const byte MSG[32] = "secret message from crypto-lab!";

void check(int ret, const std::string &what)
{
    if (ret != 0)
        throw std::runtime_error("Error in " + what + ": " + std::to_string(ret) +
                                 " (" + wc_GetErrorString(ret) + ")");
}

void print_hex(const std::string &label, const byte *buf, word32 len)
{
    std::ostringstream hex;
    hex << std::hex << std::setfill('0');
    for (word32 i = 0; i < len && i < 16; i++)
        hex << std::setw(2) << static_cast<unsigned>(buf[i]);

    std::cout << std::left << std::setw(24) << label << ' ' << hex.str()
              << (len > 16 ? "..." : "") << " (" << len << " bytes)\n";
}

// ---------- RAII wrappers for wolfCrypt objects ----------
class Rng {
public:
    Rng() { check(wc_InitRng(&rng_), "wc_InitRng"); }
    ~Rng() { wc_FreeRng(&rng_); }
    Rng(const Rng &) = delete;
    Rng &operator=(const Rng &) = delete;
    WC_RNG *get() { return &rng_; }
private:
    WC_RNG rng_;
};

class AesCtx {
public:
    AesCtx() { check(wc_AesInit(&aes_, nullptr, INVALID_DEVID), "AesInit"); }
    ~AesCtx() { wc_AesFree(&aes_); }
    AesCtx(const AesCtx &) = delete;
    AesCtx &operator=(const AesCtx &) = delete;
    Aes *get() { return &aes_; }
private:
    Aes aes_;
};

class EccKey {
public:
    EccKey() { check(wc_ecc_init(&key_), "ecc_init"); }
    ~EccKey() { wc_ecc_free(&key_); }
    EccKey(const EccKey &) = delete;
    EccKey &operator=(const EccKey &) = delete;
    ecc_key *get() { return &key_; }
private:
    ecc_key key_;
};

void demo_crypto()
{
    Rng rng;

    // SHA-256
    std::array<byte, WC_SHA256_DIGEST_SIZE> hash{};
    check(wc_Sha256Hash(MSG, sizeof(MSG), hash.data()), "SHA-256");
    print_hex("SHA-256", hash.data(), hash.size());

    // AES-256-GCM with random key and IV
    std::array<byte, 32> key{};
    std::array<byte, 12> iv{};
    std::array<byte, 16> tag{};
    std::array<byte, sizeof(MSG)> out{};
    check(wc_RNG_GenerateBlock(rng.get(), key.data(), key.size()), "RNG key");
    check(wc_RNG_GenerateBlock(rng.get(), iv.data(), iv.size()), "RNG iv");
    {
        AesCtx aes;
        check(wc_AesGcmSetKey(aes.get(), key.data(), key.size()), "AesGcmSetKey");
        check(wc_AesGcmEncrypt(aes.get(), out.data(), MSG, sizeof(MSG), iv.data(), iv.size(),
                               tag.data(), tag.size(), nullptr, 0), "AES-GCM");
        print_hex("AES-256-GCM", out.data(), out.size());
    }

    // AES-128-CBC with hardcoded key and zero IV (trap)
    {
        const std::array<byte, AES_BLOCK_SIZE> zero_iv{};
        AesCtx aes;
        check(wc_AesSetKey(aes.get(), HARDCODED_KEY, HARDCODED_KEY_LEN, zero_iv.data(),
                           AES_ENCRYPTION), "AesSetKey");
        check(wc_AesCbcEncrypt(aes.get(), out.data(), MSG, sizeof(MSG)), "AES-CBC");
        print_hex("AES-128-CBC (zero IV)", out.data(), out.size());
    }

    // ECC P-256: key generation, ECDSA and ECDH
    EccKey k1, k2;
    check(wc_ecc_make_key(rng.get(), 32, k1.get()), "ecc_make_key k1");   // 32 bytes = P-256
    check(wc_ecc_make_key(rng.get(), 32, k2.get()), "ecc_make_key k2");

    std::array<byte, ECC_MAX_SIG_SIZE> sig{};
    word32 siglen = static_cast<word32>(sig.size());
    int verified = 0;
    check(wc_ecc_sign_hash(hash.data(), static_cast<word32>(hash.size()), sig.data(), &siglen,
                           rng.get(), k1.get()), "ECDSA sign");
    check(wc_ecc_verify_hash(sig.data(), siglen, hash.data(), static_cast<word32>(hash.size()),
                             &verified, k1.get()), "ECDSA verify");
    print_hex("ECDSA P-256 signature", sig.data(), siglen);
    std::cout << std::left << std::setw(24) << "ECDSA verification" << ' '
              << (verified ? "OK" : "FAILED") << '\n';

    std::array<byte, 32> secret{};
    word32 slen = static_cast<word32>(secret.size());
    check(wc_ecc_set_rng(k1.get(), rng.get()), "ecc_set_rng");
    check(wc_ecc_shared_secret(k1.get(), k2.get(), secret.data(), &slen), "ECDH");
    print_hex("ECDH P-256 secret", secret.data(), slen);
}

// ---------- TLS 1.3 client ----------
using WolfCtxPtr = std::unique_ptr<WOLFSSL_CTX, decltype(&wolfSSL_CTX_free)>;
using WolfPtr    = std::unique_ptr<WOLFSSL, decltype(&wolfSSL_free)>;

struct WolfInit {                       // wolfSSL_Init / wolfSSL_Cleanup guard
    WolfInit() { wolfSSL_Init(); }
    ~WolfInit() { wolfSSL_Cleanup(); }
};

struct Socket {                         // closes the descriptor on scope exit
    int fd;
    explicit Socket(int f) : fd(f) {}
    ~Socket() { if (fd >= 0) close(fd); }
    Socket(const Socket &) = delete;
    Socket &operator=(const Socket &) = delete;
};

void run_tls_client(const std::string &ip, const std::string &host, const std::string &cafile)
{
    WolfInit init;
    WolfCtxPtr ctx(wolfSSL_CTX_new(wolfTLSv1_3_client_method()), &wolfSSL_CTX_free);
    if (!ctx) throw std::runtime_error("CTX_new failed");

    if (wolfSSL_CTX_load_verify_locations(ctx.get(), cafile.c_str(), nullptr) != WOLFSSL_SUCCESS)
        throw std::runtime_error("Could not load CA " + cafile);
    wolfSSL_CTX_set_cipher_list(ctx.get(), "TLS13-AES256-GCM-SHA384:TLS13-CHACHA20-POLY1305-SHA256");

    Socket sock(socket(AF_INET, SOCK_STREAM, 0));
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(443);
    if (sock.fd < 0 || inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) != 1 ||
        connect(sock.fd, reinterpret_cast<sockaddr *>(&sa), sizeof(sa)) != 0) {
        perror("connect");
        throw std::runtime_error("connection to " + ip + ":443 failed");
    }

    WolfPtr ssl(wolfSSL_new(ctx.get()), &wolfSSL_free);
    if (!ssl) throw std::runtime_error("wolfSSL_new failed");
    wolfSSL_set_fd(ssl.get(), sock.fd);
    wolfSSL_UseSNI(ssl.get(), WOLFSSL_SNI_HOST_NAME, host.c_str(), static_cast<word16>(host.size()));
    wolfSSL_check_domain_name(ssl.get(), host.c_str());

    int ret = wolfSSL_connect(ssl.get());
    if (ret != WOLFSSL_SUCCESS) {
        char err[80];
        throw std::runtime_error(std::string("Handshake failed: ") +
            wolfSSL_ERR_error_string(wolfSSL_get_error(ssl.get(), ret), err));
    }
    std::cout << "Connected: " << wolfSSL_get_version(ssl.get()) << " / "
              << wolfSSL_get_cipher_name(ssl.get()) << '\n';

    const std::string req =
        "GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
    wolfSSL_write(ssl.get(), req.data(), static_cast<int>(req.size()));

    char buf[512];
    int n = wolfSSL_read(ssl.get(), buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        std::cout << buf << '\n';
    }
    wolfSSL_shutdown(ssl.get());
}

}  // namespace

int main(int argc, char **argv)
{
    try {
        if (argc == 5 && std::strcmp(argv[1], "client") == 0) {
            run_tls_client(argv[2], argv[3], argv[4]);
            return EXIT_SUCCESS;
        }
        std::cout << "== wolfSSL " << LIBWOLFSSL_VERSION_STRING << " ==\n";
        demo_crypto();
    } catch (const std::exception &ex) {
        std::cerr << ex.what() << '\n';
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}