package qa.qs869.weakhash;

import java.security.KeyPairGenerator;
import java.security.Signature;

public class WeakHashSignatureSamples {

    public void sha1WithRsa() throws Exception {
        // expected: SHA-1 in signature -> SHA-256 (immediate), added on top of asset's own rule
        Signature sig = Signature.getInstance("SHA1withRSA");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        sig.initSign(kpg.generateKeyPair().getPrivate());
    }

    public void md5WithRsa() throws Exception {
        // expected: MD5 in signature -> SHA-256 (immediate), added on top of asset's own rule
        Signature sig = Signature.getInstance("MD5withRSA");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        sig.initSign(kpg.generateKeyPair().getPrivate());
    }
}
