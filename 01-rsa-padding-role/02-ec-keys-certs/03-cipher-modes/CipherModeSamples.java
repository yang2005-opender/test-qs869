package qa.qs869.cipher;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

public class CipherModeSamples {

    public void tripleDesEcb() throws Exception {
        // expected: block cipher in ECB -> AES-256-GCM (immediate)
        Cipher cipher = Cipher.getInstance("DESede/ECB/PKCS5Padding");
        KeyGenerator kg = KeyGenerator.getInstance("DESede");
        cipher.init(Cipher.ENCRYPT_MODE, kg.generateKey());
    }

    public void aesCbcAndGcm() throws Exception {
        // control samples for comparison
        Cipher cbc = Cipher.getInstance("AES/CBC/PKCS5Padding");
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(128);
        var key = kg.generateKey();
        cbc.init(Cipher.ENCRYPT_MODE, key);
        gcm.init(Cipher.ENCRYPT_MODE, key);
    }
}
