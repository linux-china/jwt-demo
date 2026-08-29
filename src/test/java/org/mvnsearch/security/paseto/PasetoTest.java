package org.mvnsearch.security.paseto;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.paseto4j.commons.PrivateKey;
import org.paseto4j.commons.PublicKey;
import org.paseto4j.commons.SecretKey;
import org.paseto4j.commons.Version;
import org.paseto4j.version4.Paseto;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;


public class PasetoTest {

    @BeforeAll
    public static void setUp() throws Exception {
        // paseto4j v4 signs/verifies with Signature.getInstance("Ed25519", "BC")
        Security.addProvider(new BouncyCastleProvider());
    }

    @Test
    public void testGenerate() throws Exception {
        final String TOKEN = "{\"data\":\"this is a signed message\",\"expires\":\"2027-01-01T00:00:00+00:00\"}";
        final String FOOTER = "mvnsearch.org";
        byte[] secretKey = UUID.randomUUID().toString().replace("-", "").getBytes();
        // local mode
        var encryptedToken = Paseto.encrypt(new SecretKey(secretKey, Version.V4), TOKEN, FOOTER);
        System.out.println(encryptedToken);
        //Paseto.decrypt(new SecretKey(secretKey, Version.V4), encryptedToken, FOOTER);
    }

    @Test
    public void testSign() throws Exception {
        final String TOKEN = "{\"data\":\"this is a signed message\",\"expires\":\"2027-01-01T00:00:00+00:00\"}";
        final String FOOTER = "mvnsearch.org";
        // generate private/public Ed25519 key pair
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("Ed25519", "BC");
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        var privateKey = new PrivateKey(keyPair.getPrivate(), Version.V4);
        var publicKey = new PublicKey(keyPair.getPublic(), Version.V4);
        // public mode: sign with private key, then verify with public key
        var signedToken = Paseto.sign(privateKey, TOKEN, FOOTER);
        System.out.println(signedToken);
        assertEquals(TOKEN, Paseto.parse(publicKey, signedToken, FOOTER));
    }
}
