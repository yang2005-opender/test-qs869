package qa.qs869.ec;

import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.KeyAgreement;

public class EcKeysAndCertSamples {

    public void ecKeyAgreementP256() throws Exception {
        // expected: EC key exchange P-256 -> ML-KEM-768 -> ECDH-P256 + ML-KEM-768
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(kpg.generateKeyPair().getPrivate());
    }

    public void ecKeyAgreementP384() throws Exception {
        // expected: EC key exchange P-384 -> ML-KEM-1024 -> ECDH-P384 + ML-KEM-1024
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp384r1"));
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(kpg.generateKeyPair().getPrivate());
    }

    public void ecKeyAgreementP521() throws Exception {
        // expected: EC key exchange P-521 -> ML-KEM-1024 / rounds down to P-384 rule
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp521r1"));
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(kpg.generateKeyPair().getPrivate());
    }

    public void ecSignP256AndP384() throws Exception {
        // expected: EC signing P-256 -> ML-DSA-44; P-384 -> ML-DSA-65 (with ECDSA hybrid)
        KeyPairGenerator kpg256 = KeyPairGenerator.getInstance("EC");
        kpg256.initialize(new ECGenParameterSpec("secp256r1"));
        Signature sig256 = Signature.getInstance("SHA256withECDSA");
        sig256.initSign(kpg256.generateKeyPair().getPrivate());

        KeyPairGenerator kpg384 = KeyPairGenerator.getInstance("EC");
        kpg384.initialize(new ECGenParameterSpec("secp384r1"));
        Signature sig384 = Signature.getInstance("SHA384withECDSA");
        sig384.initSign(kpg384.generateKeyPair().getPrivate());
    }
}
