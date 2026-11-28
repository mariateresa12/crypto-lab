package lab;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;
import java.util.HexFormat;

/**
 * Laboratorio de inventario criptográfico: JCA/JCE nativo + Bouncy Castle.
 *
 * Uso:
 *   java -jar crypto-demo.jar                    -> primitivas + genera keystores
 *   java -jar crypto-demo.jar serve keystore.p12 -> servidor HTTPS en el puerto 9443
 */
public class CryptoDemo {

    // Caso trampa: clave y contraseña escritas en el código
    private static final byte[] HARDCODED_AES_KEY = "0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    private static final char[] KEYSTORE_PASSWORD = "changeit".toCharArray();

    private static final byte[] DATA = "mensaje secreto de crypto-lab".getBytes(StandardCharsets.UTF_8);
    private static final SecureRandom RNG = new SecureRandom();

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());

        if (args.length > 0 && args[0].equals("serve")) {
            serve(args.length > 1 ? args[1] : "keystore.p12");
            return;
        }
        hashes();
        symmetric();
        KeyPair rsa = rsa();
        ecc();
        bouncyCastle();
        keystores(rsa);
    }

    // ---------- Hashes, HMAC y PBKDF2 ----------
    static void hashes() throws Exception {
        // Nota: la versión anterior usaba MD5 aquí (comentario trampa, no hay uso real)
        print("SHA-256", MessageDigest.getInstance("SHA-256").digest(DATA));
        print("SHA3-256", MessageDigest.getInstance("SHA3-256").digest(DATA));
        print("SHA-1 (débil)", MessageDigest.getInstance("SHA-1").digest(DATA));

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(HARDCODED_AES_KEY, "HmacSHA256"));
        print("HMAC-SHA256", mac.doFinal(DATA));

        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] dk = f.generateSecret(new PBEKeySpec("password".toCharArray(),
                "salt-fija".getBytes(StandardCharsets.UTF_8), 100_000, 256)).getEncoded();
        print("PBKDF2-SHA256", dk);
    }

    // ---------- Cifrado simétrico ----------
    static void symmetric() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey key = kg.generateKey();

        byte[] iv = new byte[12];
        RNG.nextBytes(iv);
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        print("AES-256-GCM", gcm.doFinal(DATA));

        // Caso trampa: "AES" sin modo -> AES/ECB/PKCS5Padding por defecto en SunJCE
        Cipher implicit = Cipher.getInstance("AES");
        implicit.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(HARDCODED_AES_KEY, "AES"));
        print("AES (ECB implícito)", implicit.doFinal(DATA));

        // Débil: DES
        SecretKey des = KeyGenerator.getInstance("DES").generateKey();
        Cipher desCipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        desCipher.init(Cipher.ENCRYPT_MODE, des);
        print("DES-ECB (débil)", desCipher.doFinal(DATA));

        // Débil: 3DES (DESede) en CBC
        SecretKey tdes = KeyGenerator.getInstance("DESede").generateKey();
        byte[] iv8 = new byte[8];
        RNG.nextBytes(iv8);
        Cipher tdesCipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        tdesCipher.init(Cipher.ENCRYPT_MODE, tdes, new IvParameterSpec(iv8));
        print("3DES-CBC (débil)", tdesCipher.doFinal(DATA));
    }

    // ---------- RSA ----------
    static KeyPair rsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        KeyPair kp = g.generateKeyPair();

        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(kp.getPrivate());
        s.update(DATA);
        print("RSA-2048 firma", s.sign());

        Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        oaep.init(Cipher.ENCRYPT_MODE, kp.getPublic());
        print("RSA-OAEP cifrado", oaep.doFinal(DATA));

        // Débil: padding PKCS#1 v1.5 para cifrado
        Cipher pkcs1 = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        pkcs1.init(Cipher.ENCRYPT_MODE, kp.getPublic());
        print("RSA-PKCS1v1.5 (débil)", pkcs1.doFinal(DATA));
        return kp;
    }

    // ---------- ECC: ECDSA y ECDH ----------
    static void ecc() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair a = g.generateKeyPair();
        KeyPair b = g.generateKeyPair();

        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(a.getPrivate());
        s.update(DATA);
        print("ECDSA P-256 firma", s.sign());

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(a.getPrivate());
        ka.doPhase(b.getPublic(), true);
        print("ECDH P-256 secreto", ka.generateSecret());
    }

    // ---------- Bouncy Castle: Ed25519, ChaCha20-Poly1305 y PQC ----------
    static void bouncyCastle() throws Exception {
        KeyPair ed = KeyPairGenerator.getInstance("Ed25519", "BC").generateKeyPair();
        Signature eds = Signature.getInstance("Ed25519", "BC");
        eds.initSign(ed.getPrivate());
        eds.update(DATA);
        print("Ed25519 firma (BC)", eds.sign());

        SecretKey chachaKey = KeyGenerator.getInstance("ChaCha20", "BC").generateKey();
        byte[] nonce = new byte[12];
        RNG.nextBytes(nonce);
        Cipher chacha = Cipher.getInstance("ChaCha20-Poly1305", "BC");
        chacha.init(Cipher.ENCRYPT_MODE, chachaKey, new IvParameterSpec(nonce));
        print("ChaCha20-Poly1305 (BC)", chacha.doFinal(DATA));

        // Post-cuántico (Bouncy Castle >= 1.79)
        KeyPair kem = KeyPairGenerator.getInstance("ML-KEM-768", "BC").generateKeyPair();
        print("ML-KEM-768 clave pública", kem.getPublic().getEncoded());

        KeyPair dsa = KeyPairGenerator.getInstance("ML-DSA-65", "BC").generateKeyPair();
        Signature mldsa = Signature.getInstance("ML-DSA-65", "BC");
        mldsa.initSign(dsa.getPrivate());
        mldsa.update(DATA);
        print("ML-DSA-65 firma", mldsa.sign());
    }

    // ---------- Certificado X.509 y keystores ----------
    static void keystores(KeyPair rsa) throws Exception {
        X500Name name = new X500Name("CN=java.lab.local, O=Crypto Lab, C=ES");
        Date from = new Date();
        Date to = new Date(from.getTime() + 365L * 24 * 3600 * 1000);

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                name, BigInteger.valueOf(System.currentTimeMillis()), from, to, name, rsa.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider("BC").build(rsa.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter()
                .setProvider("BC").getCertificate(builder.build(signer));
        Certificate[] chain = {cert};

        writeKeyStore(KeyStore.getInstance("PKCS12"), "keystore.p12", rsa, chain);
        writeKeyStore(KeyStore.getInstance("JKS"), "keystore.jks", rsa, chain);
        writeKeyStore(KeyStore.getInstance("BCFKS", "BC"), "keystore.bcfks", rsa, chain);

        // JCEKS con una clave secreta AES (la escrita en el código)
        KeyStore jceks = KeyStore.getInstance("JCEKS");
        jceks.load(null, null);
        jceks.setEntry("aes-lab", new KeyStore.SecretKeyEntry(new SecretKeySpec(HARDCODED_AES_KEY, "AES")),
                new KeyStore.PasswordProtection(KEYSTORE_PASSWORD));
        try (OutputStream out = new FileOutputStream("secrets.jceks")) {
            jceks.store(out, KEYSTORE_PASSWORD);
        }
        System.out.println("Keystores generados: keystore.p12, keystore.jks, keystore.bcfks, secrets.jceks");
    }

    static void writeKeyStore(KeyStore ks, String file, KeyPair kp, Certificate[] chain) throws Exception {
        ks.load(null, null);
        ks.setKeyEntry("lab", kp.getPrivate(), KEYSTORE_PASSWORD, chain);
        try (OutputStream out = new FileOutputStream(file)) {
            ks.store(out, KEYSTORE_PASSWORD);
        }
    }

    // ---------- Servidor HTTPS respaldado por PKCS#12 ----------
    static void serve(String keystorePath) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(keystorePath)) {
            ks.load(in, KEYSTORE_PASSWORD);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
        kmf.init(ks, KEYSTORE_PASSWORD);

        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, null);

        HttpsServer server = HttpsServer.create(new InetSocketAddress(9443), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(ctx) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters sp = ctx.getDefaultSSLParameters();
                sp.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
                sp.setCipherSuites(new String[]{
                        "TLS_AES_256_GCM_SHA384",
                        "TLS_AES_128_GCM_SHA256",
                        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"});
                params.setSSLParameters(sp);
            }
        });
        server.createContext("/", exchange -> {
            byte[] body = "crypto-lab java\n".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
        System.out.println("Servidor HTTPS Java escuchando en el puerto 9443 (" + keystorePath + ")");
    }

    static void print(String label, byte[] data) {
        String hex = HexFormat.of().formatHex(data, 0, Math.min(16, data.length));
        System.out.printf("%-28s %s%s (%d bytes)%n", label, hex, data.length > 16 ? "..." : "", data.length);
    }
}
