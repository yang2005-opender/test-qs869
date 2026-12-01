package qa.qs869.rsa;

import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.crypto.Cipher;

public class RsaPaddingRoleSamples {

    public void rsaEncryptPkcs1() throws Exception {
        // expected: RSA encryption PKCS#1 v1.5 -> RSA-OAEP (immediate) -> ML-KEM-768 -> ML-KEM-768 + RSA-3072
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        cipher.init(Cipher.ENCRYPT_MODE, kpg.generateKeyPair().getPublic());
    }

    public void rsaEncryptNoPadding() throws Exception {
        // expected: RSA encryption no padding / raw -> RSA-OAEP (immediate) -> ML-KEM-768 -> ML-KEM-768 + RSA-3072
        Cipher cipher = Cipher.getInstance("RSA/ECB/NoPadding");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        cipher.init(Cipher.ENCRYPT_MODE, kpg.generateKeyPair().getPublic());
    }

    public void rsaEncryptOaep() throws Exception {
        // expected: RSA encryption padding OK -> ML-KEM-768 -> ML-KEM-768 + RSA-3072 (no immediate)
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        cipher.init(Cipher.ENCRYPT_MODE, kpg.generateKeyPair().getPublic());
    }

    public void rsaSignPkcs1() throws Exception {
        // expected: RSA signature PKCS#1 v1.5 -> RSA-PSS (immediate) -> ML-DSA-65 -> ML-DSA-65 + RSA-3072
        Signature sig = Signature.getInstance("SHA256withRSA");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        sig.initSign(kpg.generateKeyPair().getPrivate());
    }

    public void rsaSignPss() throws Exception {
        // expected: RSA signature padding OK -> ML-DSA-65 -> ML-DSA-65 + RSA-3072 (no immediate)
        Signature sig = Signature.getInstance("RSASSA-PSS");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        sig.initSign(kpg.generateKeyPair().getPrivate());
    }
}
