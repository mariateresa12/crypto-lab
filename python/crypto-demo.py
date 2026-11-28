#!/usr/bin/env python3
"""
Cryptographic inventory lab: cryptography + pyjks (+ optional liboqs).

Usage:
  python crypto_demo.py                     -> primitives + generates keystores
  python crypto_demo.py serve keystore.p12  -> HTTPS server on port 9443
"""
import datetime
import hashlib
import hmac
import http.server
import os
import ssl
import sys
import tempfile
import shutil
import subprocess

from cryptography import x509
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives import hashes, padding as sympad, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

# Trap case: key and password hardcoded in the source
HARDCODED_AES_KEY = b"0123456789abcdef"
KEYSTORE_PASSWORD = "changeit"

DATA = "secret message from crypto-lab".encode("utf-8")

def jceks_with_keytool() -> bool:
    """pyjks cannot create secret-key entries, so delegate to keytool (JDK)."""
    keytool = shutil.which("keytool")
    if not keytool:
        print("keytool not found: skipping secrets.jceks")
        return False
    if os.path.exists("secrets.jceks"):
        os.remove("secrets.jceks")
    subprocess.run(
        [keytool, "-genseckey", "-alias", "aes-lab", "-keyalg", "AES", "-keysize", "128",
         "-storetype", "JCEKS", "-keystore", "secrets.jceks",
         "-storepass", KEYSTORE_PASSWORD, "-keypass", KEYSTORE_PASSWORD],
        check=True, capture_output=True)
    return True

def show(label: str, data: bytes) -> None:
    hex16 = data[:16].hex()
    more = "..." if len(data) > 16 else ""
    print(f"{label:<28} {hex16}{more} ({len(data)} bytes)")


# ---------- Hashes, HMAC and PBKDF2 ----------
def hashes_demo() -> None:
    # Note: the previous version used MD5 here (trap comment, no real usage)
    show("SHA-256", hashlib.sha256(DATA).digest())
    show("SHA3-256", hashlib.sha3_256(DATA).digest())
    show("SHA-1 (weak)", hashlib.sha1(DATA).digest())

    show("HMAC-SHA256", hmac.new(HARDCODED_AES_KEY, DATA, hashlib.sha256).digest())

    dk = hashlib.pbkdf2_hmac("sha256", b"password", b"fixed-salt", 100_000, dklen=32)
    show("PBKDF2-SHA256", dk)


# ---------- Symmetric encryption ----------
def _pkcs7(data: bytes, block_bits: int) -> bytes:
    p = sympad.PKCS7(block_bits).padder()
    return p.update(data) + p.finalize()


def symmetric() -> None:
    key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    show("AES-256-GCM", AESGCM(key).encrypt(iv, DATA, None))

    # Trap case: AES in ECB mode (in Java it was implicit via Cipher.getInstance("AES"))
    enc = Cipher(algorithms.AES(HARDCODED_AES_KEY), modes.ECB()).encryptor()
    show("AES (implicit ECB)", enc.update(_pkcs7(DATA, 128)) + enc.finalize())

    # Weak: DES (TripleDES with an 8-byte key is equivalent to single DES)
    enc = Cipher(TripleDES(os.urandom(8)), modes.ECB()).encryptor()
    show("DES-ECB (weak)", enc.update(_pkcs7(DATA, 64)) + enc.finalize())

    # Weak: 3DES in CBC mode
    enc = Cipher(TripleDES(os.urandom(24)), modes.CBC(os.urandom(8))).encryptor()
    show("3DES-CBC (weak)", enc.update(_pkcs7(DATA, 64)) + enc.finalize())


# ---------- RSA ----------
def rsa_demo() -> rsa.RSAPrivateKey:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()

    show("RSA-2048 signature", priv.sign(DATA, padding.PKCS1v15(), hashes.SHA256()))

    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    show("RSA-OAEP encryption", pub.encrypt(DATA, oaep))

    # Weak: PKCS#1 v1.5 padding for encryption
    show("RSA-PKCS1v1.5 (weak)", pub.encrypt(DATA, padding.PKCS1v15()))
    return priv


# ---------- ECC: ECDSA and ECDH ----------
def ecc() -> None:
    a = ec.generate_private_key(ec.SECP256R1())
    b = ec.generate_private_key(ec.SECP256R1())

    show("ECDSA P-256 signature", a.sign(DATA, ec.ECDSA(hashes.SHA256())))
    show("ECDH P-256 secret", a.exchange(ec.ECDH(), b.public_key()))


# ---------- Ed25519, ChaCha20-Poly1305 and PQC ----------
def modern() -> None:
    ed = ed25519.Ed25519PrivateKey.generate()
    show("Ed25519 signature", ed.sign(DATA))

    chacha = ChaCha20Poly1305(ChaCha20Poly1305.generate_key())
    show("ChaCha20-Poly1305", chacha.encrypt(os.urandom(12), DATA, None))

    # Post-quantum (liboqs; names may be "ML-KEM-768"/"ML-DSA-65"
    # or "Kyber768"/"Dilithium3" depending on the liboqs version)
    try:
        import oqs
        with oqs.KeyEncapsulation("ML-KEM-768") as kem:
            show("ML-KEM-768 public key", kem.generate_keypair())
        with oqs.Signature("ML-DSA-65") as sig:
            sig.generate_keypair()
            show("ML-DSA-65 signature", sig.sign(DATA))
    except Exception as e:  # liboqs not installed or algorithm unavailable
        print(f"PQC skipped ({type(e).__name__}: {e})")


# ---------- X.509 certificate and keystores ----------
def keystores(priv: rsa.RSAPrivateKey) -> None:
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "java.lab.local"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Crypto Lab"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365))
            .sign(priv, hashes.SHA256()))

    pwd = KEYSTORE_PASSWORD.encode()

    # PKCS#12
    p12 = pkcs12.serialize_key_and_certificates(
        b"lab", priv, cert, None, serialization.BestAvailableEncryption(pwd))
    with open("keystore.p12", "wb") as f:
        f.write(p12)
    generated = ["keystore.p12"]

    # JKS and JCEKS via pyjks
    try:
        import jks
        key_der = priv.private_bytes(serialization.Encoding.DER,
                                     serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
        cert_der = cert.public_bytes(serialization.Encoding.DER)

        entry = jks.PrivateKeyEntry.new("lab", [cert_der], key_der, "pkcs8")
        jks.KeyStore.new("jks", [entry]).save("keystore.jks", KEYSTORE_PASSWORD)
        generated.append("keystore.jks")

        if jceks_with_keytool():
            generated.append("secrets.jceks")
    except ImportError:
        print("pyjks not installed: skipping keystore.jks and secrets.jceks")

    # BCFKS: no Python support exists; it requires Java/Bouncy Castle (keytool/BCFIPS).
    print("Keystores generated:", ", ".join(generated))


# ---------- HTTPS server backed by PKCS#12 ----------
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"crypto-lab python\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(keystore_path: str) -> None:
    with open(keystore_path, "rb") as f:
        key, cert, extra = pkcs12.load_key_and_certificates(f.read(), KEYSTORE_PASSWORD.encode())

    # ssl requires PEM: dump to temporary files and delete them once loaded
    with tempfile.TemporaryDirectory() as tmp:
        pem = os.path.join(tmp, "chain.pem")
        with open(pem, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
            f.write(cert.public_bytes(serialization.Encoding.PEM))
            for c in extra or []:
                f.write(c.public_bytes(serialization.Encoding.PEM))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pem)

    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    # Only affects TLS 1.2; Python cannot restrict TLS 1.3 cipher suites
    ctx.set_ciphers("ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256")

    server = http.server.HTTPServer(("0.0.0.0", 9443), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(f"Python HTTPS server listening on port 9443 ({keystore_path})")
    server.serve_forever()


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "serve":
        serve(sys.argv[2] if len(sys.argv) > 2 else "keystore.p12")
        return
    hashes_demo()
    symmetric()
    priv = rsa_demo()
    ecc()
    modern()
    keystores(priv)


if __name__ == "__main__":
    main()