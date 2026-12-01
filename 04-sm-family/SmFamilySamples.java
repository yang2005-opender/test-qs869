package qa.qs869.sm;

import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

public class SmFamilySamples {

    public void sm4BlockCipher() throws Exception {
        // expected: SM4 (128) -> AES-256
        KeyGenerator kg = KeyGenerator.getInstance("SM4");
        kg.init(128);
        Cipher cipher = Cipher.getInstance("SM4/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, kg.generateKey());
    }

    public void sm2SignAndEncrypt() throws Exception {
        // expected: SM2 (256) signing -> ML-DSA-65; encryption/key exchange -> ML-KEM-768
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("SM2");
        kpg.initialize(new ECGenParameterSpec("sm2p256v1"));
        Signature sig = Signature.getInstance("SM3withSM2");
        sig.initSign(kpg.generateKeyPair().getPrivate());

        Cipher enc = Cipher.getInstance("SM2");
        enc.init(Cipher.ENCRYPT_MODE, kpg.generateKeyPair().getPublic());
    }
}
