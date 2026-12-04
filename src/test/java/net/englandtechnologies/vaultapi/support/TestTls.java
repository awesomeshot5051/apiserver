package net.englandtechnologies.vaultapi.support;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.Base64;

/**
 * A throwaway self-signed certificate (made with the JDK's keytool) in the PEM form the server
 * reads. The server refuses to start without one, so the integration tests need it even though
 * they never open a real TLS connection.
 */
public final class TestTls {

    private static Path directory;

    private TestTls() {
    }

    public static synchronized Path directory() {
        if (directory == null) {
            try {
                directory = Files.createTempDirectory("etvg-tls");
                directory.toFile().deleteOnExit();
                Path store = directory.resolve("test.p12");
                Process p = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                        "-genkeypair", "-alias", "t", "-keyalg", "RSA", "-keysize", "2048", "-validity", "2",
                        "-dname", "CN=localhost", "-storetype", "PKCS12", "-keystore", store.toString(),
                        "-storepass", "changeit", "-keypass", "changeit").redirectErrorStream(true).start();
                String out = new String(p.getInputStream().readAllBytes());
                if (p.waitFor() != 0) {
                    throw new IOException("keytool failed: " + out);
                }
                KeyStore ks = KeyStore.getInstance("PKCS12");
                try (InputStream in = Files.newInputStream(store)) {
                    ks.load(in, "changeit".toCharArray());
                }
                Certificate cert = ks.getCertificate("t");
                PrivateKey key = (PrivateKey) ks.getKey("t", "changeit".toCharArray());
                Files.writeString(directory.resolve("fullchain.pem"), pem("CERTIFICATE", cert.getEncoded()));
                Files.writeString(directory.resolve("privkey.pem"), pem("PRIVATE KEY", key.getEncoded()));
            } catch (Exception e) {
                throw new IllegalStateException("Could not create the test certificate: " + e.getMessage(), e);
            }
        }
        return directory;
    }

    private static String pem(String type, byte[] der) {
        return "-----BEGIN " + type + "-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der)
                + "\n-----END " + type + "-----\n";
    }
}
