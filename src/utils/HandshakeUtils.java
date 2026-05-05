package src.utils;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.List;

public class HandshakeUtils {
    // Shared variables to keep track of message history 
    private static List<Object> handshakeTranscript = new ArrayList<>();

    /*
     * Generates a secure random nonce of the specified length
     * Used for the nonce sent by the client at the start of the handshake 
     *
     * Nonce (number used once) prevents replay attacks and ensures
     * that handshake messages cannot be reused by an attacker 
     *
     * @param numBytes - length of the nonce in bytes
     * @return A byte array containing the generated nonce
     */
    public static byte[] generateNonce(int numBytes) {
        byte[] nonce = new byte[numBytes];
        new SecureRandom().nextBytes(nonce); 
        return nonce;
    }

    public static void addToTranscript(Object obj) {
        handshakeTranscript.add(obj);
    }

    public static List<Object> getTranscript() {
        return handshakeTranscript;
    } 

    // Call this method when starting a new handshake 
    public static void resetTranscript() {
        handshakeTranscript.clear();
    }

    /*
    * Converts the handshake transcript to a byte array
    
    * @return byte[] representing the handshake transcript
    */
    public static byte[] getTranscriptBytes() 
            throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
            for (Object obj : handshakeTranscript) {
                oos.writeObject(obj);
            }
        }
        return baos.toByteArray();
    }

    /*
     * Sends an object to a receiver via an ObjectOutputStream
     * Adds object to handshakeTranscript
     
     * @param oos - ObjectOutputStream connected to the sender  
     * @param obj - Object to send 
     */
    public static void sendAndAddToTranscript(ObjectOutputStream oos, Object obj) 
            throws IOException {
        oos.writeObject(obj);
        addToTranscript(obj);
        oos.flush();
    }

    /*
     * Reads an object from an ObjectInputStream.
      
     * @param ois The ObjectInputStream connected to the sender.
     * @return The received object.
     */
    public static Object readObject(ObjectInputStream ois) 
            throws IOException, ClassNotFoundException {
        Object obj = ois.readObject();
        addToTranscript(obj);
        return obj;
    }

    /*
     * Sends the sender's handshake data to the receiver.
     * Includes:
     * - Sender's certificate
     * - Sender's DH public key
     * - Signed DH public key
     
     * @param oos - ObjectOutputStream to the sender
     * @param cert - Sender's certificate
     * @param dhPublicKey - Sender's DH public key
     * @param signedDHPubKey - Signed DH public key
     */
    public static void sendHandshake(ObjectOutputStream oos, Certificate cert, BigInteger dhPublicKey, byte[] signedDHPubKey) throws IOException {
        sendAndAddToTranscript(oos, cert);            // Send certificate
        sendAndAddToTranscript(oos, dhPublicKey);     // Send DH public key
        sendAndAddToTranscript(oos, signedDHPubKey);  // Send signed DH public key
        // oos.flush();                         // Flush once after sending all objects
    }

    /*
     * Reads the handshake data sent by the other party.
      
     * @param ois The ObjectInputStream connected to the receiver
     * @return An array containing:
     *         [0] - Certificate
     *         [1] - DH public key (BigInteger)
     *         [2] - Signed DH public key (byte[])
     */
    public static Object[] readHandshake(ObjectInputStream ois) 
            throws IOException, ClassNotFoundException {
        Certificate cert = (Certificate) readObject(ois);
        BigInteger dhPublicKey = (BigInteger) readObject(ois);
        byte[] signedDHPubKey = (byte[]) readObject(ois);
        return new Object[] {cert, dhPublicKey, signedDHPubKey};
    }

}
