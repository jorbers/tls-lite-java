package src.utils;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;

public class KeyAndCertUtils {
    /*
     * Loads certificate (X.509, standard format)
     * Used to verify identity of client/server (ensure certificate is signed by trusted CA)
     
     * @param filePath - String that is path to .pem file 
     * @return Certificate object 
     */
    public static Certificate loadCertificate (String filePath) 
            throws CertificateException, FileNotFoundException, IOException {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        try (FileInputStream fis = new FileInputStream(filePath)) {
            return cf.generateCertificate(fis);
        }
    }

    /*
    * Verifies that a given certificate is signed by a trusted CA certificate.
    
    * @param cert - The certificate to verify (client or server certificate)
    * @param caCert - The CA certificate used to verify the signature
    * @return true if the certificate is valid and signed by the CA, false otherwise
    */
    public static boolean verifyCertificate(Certificate cert, Certificate caCert) {
        try {
            PublicKey caPublicKey = caCert.getPublicKey();
            cert.verify(caPublicKey);
            // No exception means the certificate is valid
            return true;
        } catch (Exception e) {
            // If verification fails, print error and return false
            System.err.println("Certificate verification failed: " + e.getMessage());
            return false;
        }
    }

    /*
     * Loads keystore file 
     * Used for server's .p12 keystore file - containing RSA private key and trusted certificate
     * Used for client's .jks truststore (?) - containing trusted certificate (server's signed certificate)
     
     * @param filePath - path to keystore file 
     * @param password - password to unlock keystore
     * @param type - type of keystore ("PKCS12" or "JKS")
     * @return KeyStore object loaded with keys and/or trusted certificates
     */
    public static KeyStore createKeyStore (String filePath, String password, String type) 
            throws NoSuchAlgorithmException, CertificateException, IOException, KeyStoreException {
        KeyStore ks = KeyStore.getInstance(type);
        try (FileInputStream fis = new FileInputStream(filePath)){
             ks.load(fis, password.toCharArray());
        }
        return ks;
    }

    /*
     * Loads RSA private key from .der binary file (encoded)
     * Used during TLS handshake to exchange signed DH public keys (to authenticate certificate/key pair)
     
     * @param filePath - path to .der file that contains private key 
     * @return PrivateKey object representing a RSA private key  
     */
    public static PrivateKey loadRSAPrivateKey (String filePath) 
            throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
        Path fp = Path.of(filePath);
        byte[] fileBytes = Files.readAllBytes(fp);
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(fileBytes);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePrivate(spec);
    }

    /*
     * Extracts RSA public key from given certificate 
     * Used to verify digital signatures (made with RSA private key)
     
     * @param cert Certificate object which contains public key 
     * @return PublicKey object representing a RSA public key 
     */
    public static PublicKey loadRSAPublicKey (Certificate cert) {
        return cert.getPublicKey();
    }

    /*
     * Signs DH public key using RSA private key 
     * Used to authenticate sender's DH public key 
     * to prevent MITM attacks by ensuring the integrity of exchanged key
     
     * @param DHpubKey - the DH public key to be signed 
     * @param myRSAprivKey - the RSA private key used to generate signature 
     * @return A byte array containing the RSA signature of the DH public key
     */
    public static byte[] signDHPublicKey(BigInteger DHpubKey, PrivateKey myRSAprivKey) 
            throws NoSuchAlgorithmException, InvalidKeyException, SignatureException {
        
        Signature rsaSignature = Signature.getInstance("SHA256withRSA");
        rsaSignature.initSign(myRSAprivKey);
        rsaSignature.update(DHpubKey.toByteArray());
        byte[] signature = rsaSignature.sign();
        return signature;
    }

    /*
     * Verifies signature of DH public key using RSA public key 
     * Ensure that DH key received was signed by expected party 
     * to verify the authenticity and integrity of key being exchanged
     * 
     * @param DHpubKey - DH public key whose signature needs to be verified (their DHpub key)
     * @param signatureToVerify - RSA signature that needs verififying 
     * @param RSApubKey - The RSA public key that corresponds to the private key that signed the DH public key
     * @return true if signature is successfully verified, false if not 
     */
    public static boolean verifyDHPublicKey(BigInteger theirDHpubKey, byte[] signatureToVerify, PublicKey theirRSApubKey) 
            throws InvalidKeyException, NoSuchAlgorithmException, SignatureException {
        
        Signature rsaVerify = Signature.getInstance("SHA256withRSA");
        rsaVerify.initVerify(theirRSApubKey);
        rsaVerify.update(theirDHpubKey.toByteArray());
        boolean isVerified = rsaVerify.verify(signatureToVerify);
        return isVerified;
    }
}
