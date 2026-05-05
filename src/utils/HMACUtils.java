package src.utils;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class HMACUtils {
    
    public static byte[] generatePRK(byte[] sharedSecret, byte[] nonce) throws InvalidKeyException, NoSuchAlgorithmException {
        Mac hmac = Mac.getInstance("HmacSHA256");
        SecretKeySpec ks = new SecretKeySpec(nonce, "HmacSHA256");
        hmac.init(ks);
        return hmac.doFinal(sharedSecret);
    }

    public static byte[] appendByteToTag(String tag) {
        byte[] tagToBytes = tag.getBytes();
        ByteBuffer tagByteBuffer = ByteBuffer.allocate(tagToBytes.length + 1);
        tagByteBuffer.put(tagToBytes);
        tagByteBuffer.put((byte) 1);
        return tagByteBuffer.array();
    }

    public static byte[] hkdfExpand(byte[] input, String tag) throws NoSuchAlgorithmException, InvalidKeyException {
        Mac hmac = Mac.getInstance("HmacSHA256");
        SecretKeySpec ks = new SecretKeySpec(input, "HmacSHA256");
        hmac.init(ks);
        byte[] data = appendByteToTag(tag);
        byte[] okm = hmac.doFinal(data);
        return Arrays.copyOfRange(okm, 0, 16);
    }

    /*
    * Generates 6 session keys from the PRK using HKDF.
    
    * @param clientNonce The nonce sent by the client at the beginning of the handshake.
    * @param sharedSecret The shared secret derived using Diffie-Hellman.
    * @return A SecretKeys object containing all the generated keys.
    */
    public static SecretKeys makeSecretKeys(byte[] prk) throws Exception {

        // Derive 6 keys using HKDF
        byte[] serverEncrypt = hkdfExpand(prk, "server encrypt");
        byte[] clientEncrypt = hkdfExpand(serverEncrypt, "client encrypt");
        byte[] serverMAC = hkdfExpand(clientEncrypt, "server MAC");
        byte[] clientMAC = hkdfExpand(serverMAC, "client MAC");
        byte[] serverIV = hkdfExpand(clientMAC, "server IV");
        byte[] clientIV = hkdfExpand(serverIV, "client IV");

        // Return a SecretKeys object
        return new SecretKeys(serverEncrypt, clientEncrypt, serverMAC, clientMAC, serverIV, clientIV);
    }

    /*
     * Generates HMAC using the specified key and message.
     
     * @param message The data over which HMAC is computed.
     * @param key     The key used to compute the HMAC.
     * @return The HMAC as a byte array.
     */
    public static byte[] generateHMAC(byte[] message, SecretKey key) throws NoSuchAlgorithmException, InvalidKeyException {
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(key);
        return hmac.doFinal(message);
    }

    // Method to send an encrypted message with HMAC
    public static void sendEncryptedMessage(ObjectOutputStream oos, String message, String sender, String recipient,
                                            SecretKey encryptKey, SecretKey macKey, IvParameterSpec iv) throws Exception {
        byte[] msgBytes = message.getBytes();
        // Generate HMAC using corresponding MAC key 
        byte[] msgHMAC = HMACUtils.generateHMAC(msgBytes, macKey);
        // Add HMAC onto the end of msgBytes 
        byte[] msgWithHMAC = HMACUtils.concatenate(msgBytes, msgHMAC);
        // Encrypt HMAC and message with corresponding key and IV(Enc(msg+HMAC))
        byte[] encryptedMessage = AESUtils.encrypt(msgWithHMAC, encryptKey, iv);
        HMACUtils.sendMessage(oos, encryptedMessage);
        System.out.printf("🔒 %s sent encrypted message to %s. \n", sender, recipient);
    }

    // Concatenates two byte arrays
    public static byte[] concatenate(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }

    /*
     * Used to securely receive and decrypt message 
     * after handshake by verifying HMAC to ensure message integrity
     */
    public static String receiveAndDecryptMessage(ObjectInputStream ois, 
                            SecretKey decryptKey, SecretKey macKey, IvParameterSpec iv) throws Exception {
        byte[] encryptedMessage = (byte[]) ois.readObject();

        // Decrypt the message using AES 128
        byte[] decryptedMessageWithHMAC = AESUtils.decrypt(encryptedMessage, decryptKey, iv);

        // Split into message + HMAC
        int hmacLength = 32; // HMAC using SHA256 produces 32 bytes
        byte[] msgBytes = new byte[decryptedMessageWithHMAC.length - hmacLength]; // To hold plaintext msg
        byte[] receivedHMAC = new byte[hmacLength]; // To hold the HMAC extracted from end of decrypted msg

        // Copy ONLY the message part -> into msgBytes
        System.arraycopy(decryptedMessageWithHMAC, 0, msgBytes, 0, msgBytes.length);
        // Copy HMAC (the last 32 bytes)into receivedHMAC 
        System.arraycopy(decryptedMessageWithHMAC, msgBytes.length, receivedHMAC, 0, hmacLength);

        // Generate expected HMAC based on the msg received
        byte[] expectedHMAC = HMACUtils.generateHMAC(msgBytes, macKey);

        if (!MessageDigest.isEqual(expectedHMAC, receivedHMAC)) {
            throw new SecurityException("HMAC verification failed. Message integrity compromised.");
        }

        // Return the original plaintext message
        return new String(msgBytes);
    }


    /*
     * Used to send encrypted messages AFTER handshake 
     * Does not add message to transcript 
     */
    public static void sendMessage(ObjectOutputStream oos, byte[] msg) throws IOException {
        oos.writeObject(msg);
        oos.flush();
    }

}
