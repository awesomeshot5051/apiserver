package net.englandtechnologies.vaultapi.sessionBinding;

import net.englandtechnologies.vaultapi.auth.Ed25519Verifier;
import net.englandtechnologies.vaultapi.auth.LoginTranscript;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Values built by the CLIENT (Tink, in the client repo's vault-core) must be accepted by THIS server's real
 * {@link DpopProofParser}, {@link LoginTranscript#decode} and {@link Ed25519Verifier}. The literals below are copied from the
 * client's {@code login-v2-vectors.properties}, which the client's Java tests and the independent Python script
 * {@code verify_login_v2.py} (OpenSSL, libargon2) all reproduce byte for byte.
 *
 * <p>The second test feeds a larger corpus that the client writes to {@code vault-core/build/client-proofs.txt}. It runs when
 * the environment variable {@code ETVG_CLIENT_PROOFS} names that file, and is skipped otherwise (a plain {@code ./gradlew test}
 * here does not need the client repo).</p>
 */
class ClientBuiltProofsTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final byte[] SIGN_PUBLIC_KEY = HEX.parseHex("bcb407d09bcfb6eb3c139750d24c7b1ed1ce7c3134043826a879aa9efa6106b6");
    private static final String INSTALL_THUMBPRINT = "FtIu-VbGrfe_KB6CH7GNwODB72MNxj_ml11dEvO-7kk";
    private static final String LOGIN_UNBOUND = "0000000d657476672d6c6f67696e2d7632000000040000000100000003736967000000106170692e6578616d706c652e7465737400000005616c69636500000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000020bcb407d09bcfb6eb3c139750d24c7b1ed1ce7c3134043826a879aa9efa6106b60000000000000010000102030405060708090a0b0c0d0e0f0000000400000001000000040000000100000004000020000000000400000001";
    private static final String LOGIN_UNBOUND_SIGNATURE = "ae4cdcfe9c04faa02b7daba50e2a05225609516be2e7e9a79ddb2bcd96961938bcefad1cdf352b22626cfbe15c28089c26f4ed8dc008df5e80feb60b4b1af706";
    private static final String LOGIN_BOUND = "0000000d657476672d6c6f67696e2d7632000000040000000100000003736967000000106170692e6578616d706c652e7465737400000005616c69636500000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000020bcb407d09bcfb6eb3c139750d24c7b1ed1ce7c3134043826a879aa9efa6106b60000002b467449752d5662477266655f4b4236434837474e774f444237324d4e786a5f6d6c31316445764f2d376b6b00000010000102030405060708090a0b0c0d0e0f0000000400000001000000040000000100000004000020000000000400000001";
    private static final String LOGIN_BOUND_SIGNATURE = "a2c955d68f765205ee46b76108b2b58e67733e2dcb18a1c2cff16594b5159e7102f5063935251de22fa666552f0226da312b37b53db5a768632d6b783cbe540a";
    private static final String PROOF = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVkRFNBIiwiandrIjp7Imt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiMTFxWUFZS3hDcmZWU183VHlXUUhPZzdoY3ZQYXBpTWxyd0lhYVBjSFVSbyJ9fQ.eyJqdGkiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R3IiwiaHRtIjoiUFVUIiwiaHR1IjoiaHR0cHM6Ly9ldHZnLnRlc3QvdjEvdmF1bHQvc2xvdHMiLCJpYXQiOjE3OTcyMDAwMDAsIm5vbmNlIjoiQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUEiLCJhdGgiOiJQRWFlbld4WWRkTjZRX05UMVBpT1lmejRFc1p1N2pSWFJscEFzTnBCVS1BIiwiY2RnIjoiVUVHX0gzRTk4Z1I0UTFQb0wycEtVMWt4eTJUeDlMU2xycV84dHlDUml5SSJ9.HMvDlwwX7qQSAfeVizt3pFLmDeUzo2ZGfozUoxR41LabbJMAXFzIg6-1fUhYcvMiB15p23OusuxztAPV1AgEBA";
    private static final String PROOF_BARE = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVkRFNBIiwiandrIjp7Imt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiMTFxWUFZS3hDcmZWU183VHlXUUhPZzdoY3ZQYXBpTWxyd0lhYVBjSFVSbyJ9fQ.eyJqdGkiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R3IiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cHM6Ly9ldHZnLnRlc3QvdjEvaGVhbHRoIiwiaWF0IjoxNzk3MjAwMDAwfQ.2vH5ppDVR_B2gAMg3YUXg2PkRIutDwhTE-BKjOJDqO3yc_Vfi3C9AqwvPOim8yyBqaKJHaLbFt-aTBxVsbUkCw";

    @Test
    void theClientsLoginTranscriptsDecodeWithTheServersDecoderAndTheirSignaturesVerify() {
        for (String[] pair : new String[][]{{LOGIN_UNBOUND, LOGIN_UNBOUND_SIGNATURE, ""}, {LOGIN_BOUND, LOGIN_BOUND_SIGNATURE, INSTALL_THUMBPRINT}}) {
            byte[] encoded = HEX.parseHex(pair[0]);
            LoginTranscript transcript = LoginTranscript.decode(encoded);
            assertEquals(LoginTranscript.Purpose.LOGIN, transcript.purpose());
            assertEquals("api.example.test", transcript.serverId());
            assertEquals("alice", transcript.username());
            assertEquals(pair[2], transcript.installThumbprint());
            assertEquals(1, transcript.kdf().version());
            assertEquals(8192, transcript.kdf().memoryKib());
            assertArrayEquals(SIGN_PUBLIC_KEY, transcript.publicKey());
            assertArrayEquals(encoded, transcript.encode());
            assertTrue(Ed25519Verifier.verify(SIGN_PUBLIC_KEY, encoded, HEX.parseHex(pair[1])));
        }
    }

    @Test
    void theClientsSignatureDoesNotVerifyOverAnyOtherTranscript() {
        assertFalse(Ed25519Verifier.verify(SIGN_PUBLIC_KEY, HEX.parseHex(LOGIN_BOUND), HEX.parseHex(LOGIN_UNBOUND_SIGNATURE)));
        assertFalse(Ed25519Verifier.verify(SIGN_PUBLIC_KEY, HEX.parseHex(LOGIN_UNBOUND), HEX.parseHex(LOGIN_BOUND_SIGNATURE)));
    }

    @Test
    void theServersParserAcceptsTheProofTheClientBuilt() throws Exception {
        DpopProofParser.Proof proof = DpopProofParser.parse(PROOF);
        assertEquals("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", proof.thumbprint(), "RFC 8037 appendix A.3");
        assertEquals("AAECAwQFBgcICQoLDA0ODw", proof.jti());
        assertEquals("PUT", proof.htm());
        assertEquals("https://etvg.test/v1/vault/slots", proof.htu());
        assertEquals(1797200000L, proof.iat());
        assertEquals("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", proof.nonce());
        assertEquals(DpopProofParser.digest("token".getBytes(StandardCharsets.US_ASCII)), proof.ath());
        assertEquals(DpopProofParser.digest("{\"x\":1}".getBytes(StandardCharsets.UTF_8)), proof.cdg());

        DpopProofParser.Proof bare = DpopProofParser.parse(PROOF_BARE);
        assertEquals("GET", bare.htm());
        assertNull(bare.nonce());
        assertNull(bare.ath());
        assertNull(bare.cdg());
    }

    @Test
    void everyProofInTheClientsCorpusIsAcceptedWithEveryClaimEqual() throws Exception {
        String location = System.getenv("ETVG_CLIENT_PROOFS");
        assumeTrue(location != null && !location.isBlank(), "ETVG_CLIENT_PROOFS is not set");
        List<String> lines = Files.readAllLines(Path.of(location));
        assertTrue(lines.size() >= 300, "the corpus has " + lines.size() + " proofs");
        for (String line : lines) {
            String[] f = line.split("\t", -1);
            assertEquals(7, f.length);
            DpopProofParser.Proof proof = DpopProofParser.parse(f[0]);
            assertEquals(f[1], proof.htm());
            assertEquals(f[2], proof.htu());
            assertEquals(f[3].equals("-") ? null : f[3], proof.nonce());
            assertEquals(f[4].equals("-") ? null : f[4], proof.ath());
            assertEquals(f[5].equals("-") ? null : f[5], proof.cdg());
            assertEquals(f[6], proof.thumbprint());
        }
    }
}
