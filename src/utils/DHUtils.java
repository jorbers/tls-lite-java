package src.utils;
import java.math.BigInteger;
import java.security.SecureRandom;

public class DHUtils {
    // Group 14 from RFC 3526: 2048-bit MODP Group
    static String hexP = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
        "670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF";
    public static final BigInteger DH_P = new BigInteger(hexP, 16);
    public static final BigInteger DH_G = BigInteger.valueOf(2);

    /*
     * Generates a secure random DH private key such that 0 < key < p aka [1, p-1]
     
     * @param bitLength - bit length (returned from p.bitLength())
     * @param random - SecureRandom instance for crypto randomness
     * @return A secure DH private key as a BigInteger object 
     */
    public static BigInteger generateDHPrivateKey (int bitLength, SecureRandom random) {
        BigInteger pk;
        do {
            pk = new BigInteger(bitLength, random);
        } while (pk.compareTo(BigInteger.ONE) < 0 || pk.compareTo(DH_P) >= 0);
        return pk; 
        
    }

    /*
     * Computes DH public key derived g^DHpriv mod p
     
     * @param g - Generator (or base), small integer 
     * @param privKey - The corresponding DH private key
     * @param p - Prime number 
     * @return DH public key as a BigInteger object  
     */
    public static BigInteger computeDHPublicKey (BigInteger g, BigInteger privKey, BigInteger p) {
        return g.modPow(privKey, p);
    }

    /*
     * Computes shared secret using other's public key derived otherPub^ownPriv mod p
     
     * @param otherPublic - DH public key received by other party 
     * @param ownPrivate - This party's own DH private key
     * @param p - prime modulus shared by both parties
     * @return DH shared secret as a BigInteger
     */
    public static BigInteger computeSharedSecret (BigInteger otherPublic, BigInteger ownPrivate, BigInteger p) {
        return otherPublic.modPow(ownPrivate, p);
    }

}
