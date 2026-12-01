package qa.qs869.fallback;

import java.security.AlgorithmParameterGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

public class CatalogFallbackSamples {

    public void md2Digest() throws Exception {
        // expected: MD2 -> SHA-256
        MessageDigest md = MessageDigest.getInstance("MD2");
        md.update("sample".getBytes());
    }

    public void seedCipher() throws Exception {
        // expected: SEED-128 -> AES-256
        KeyGenerator kg = KeyGenerator.getInstance("SEED");
        kg.init(128);
        Cipher cipher = Cipher.getInstance("SEED/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, kg.generateKey());
    }

    public void elGamalCipher() throws Exception {
        // expected: ElGamal -> ML-KEM
        AlgorithmParameterGenerator apg = AlgorithmParameterGenerator.getInstance("ElGamal");
        apg.init(1024);
        Cipher cipher = Cipher.getInstance("ElGamal/ECB/PKCS1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, apg.generateParameters());
    }
}
