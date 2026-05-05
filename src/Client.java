package src;

import java.io.*;
import java.net.Socket;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.math.BigInteger;
import src.utils.*;

public class Client {

    public static void main(String[] args) {
        String serverHost = "localhost";
        int serverPort = 5679;

        try {
            // Step 1: Connect to the server
            System.out.println("Connecting to server...");
            Socket socket = new Socket(serverHost, serverPort);

            OutputStream clientSend = socket.getOutputStream();
            InputStream clientReceive = socket.getInputStream();
            ObjectOutputStream oos = new ObjectOutputStream(clientSend);
            ObjectInputStream ois = new ObjectInputStream(clientReceive);

            // Step 2: Load signed client cert and RSApriv
            Certificate clientCert = KeyAndCertUtils.loadCertificate("certs/CASignedClientCertificate.pem");
            PrivateKey clientRSAPriv = KeyAndCertUtils.loadRSAPrivateKey("certs/clientPrivateKey.der");

            // Step 3: Generate client's DH key pair
            SecureRandom random = new SecureRandom();
            BigInteger clientDHPriv = DHUtils.generateDHPrivateKey(DHUtils.DH_P.bitLength(), random);
            BigInteger clientDHPub = DHUtils.computeDHPublicKey(DHUtils.DH_G, clientDHPriv, DHUtils.DH_P);

            // Step 4: Sign DHpub with RSApriv
            byte[] signedClientDHPub = KeyAndCertUtils.signDHPublicKey(clientDHPub, clientRSAPriv);

            // Step 5: Generate and send nonce to server (update transcript)
            byte[] clientNonce = HandshakeUtils.generateNonce(32);
            HandshakeUtils.sendAndAddToTranscript(oos, clientNonce); 

            // Step 6: Receive server's handshake (update transcript)
            System.out.println("Receiving server's handshake...");
            Object[] serverHandshake = HandshakeUtils.readHandshake(ois);
            Certificate serverCert = (Certificate) serverHandshake[0];
            BigInteger serverDHPub = (BigInteger) serverHandshake[1];
            byte[] signedServerDHPub = (byte[]) serverHandshake[2];

            // System.out.println("client's transcript after receiving server's handshake"); 
            // DebugUtils.currentTranscript("(C)"); 

            // Step 7: Send client's handshake
            System.out.println("Sending client's handshake...");
            HandshakeUtils.sendHandshake(oos, clientCert, clientDHPub, signedClientDHPub);

            // System.out.println("client's transcript after sending handshake"); 
            // DebugUtils.currentTranscript("(C)"); 

            // Step 8: Verify server's DH public key signature
            if (!KeyAndCertUtils.verifyDHPublicKey(serverDHPub, signedServerDHPub, serverCert.getPublicKey())) {
                throw new SecurityException("Server DH public key verification failed.");
            }

            // Step 9: Compute shared secret
            BigInteger sharedSecret = DHUtils.computeSharedSecret(serverDHPub, clientDHPriv, DHUtils.DH_P);
            // System.out.println("Shared secret: " + sharedSecret);

            // Step 10: Generate PRK, used it to compute/derive 6 session keys
            byte[] prk = HMACUtils.generatePRK(sharedSecret.toByteArray(), clientNonce);
            SecretKeys sessionKeys = HMACUtils.makeSecretKeys(prk);
            //System.out.println("Client PRK (Hex): " + DebugUtils.bytesToHex(prk)); // convert to hex for a readable string
            // System.out.println("(C) - Server Encrypt Key: " + DebugUtils.bytesToHex(sessionKeys.serverEncrypt));
            // System.out.println("(C) - Client Encrypt Key: " + DebugUtils.bytesToHex(sessionKeys.clientEncrypt));
            // System.out.println("(C) - Server MAC Key: " + DebugUtils.bytesToHex(sessionKeys.serverMAC));
            // System.out.println("(C) - Client MAC Key: " + DebugUtils.bytesToHex(sessionKeys.clientMAC));

            // Step 11: Receive and verify server's HMAC (BEFORE adding to transcript)
            byte[] transcriptBytes = HandshakeUtils.getTranscriptBytes(); // transcript DOES NOT include server's HMAC            
            byte[] receivedServerHMAC = (byte[]) ois.readObject(); // DO NOT add to transcript until it's been verified 
            byte[] expectedServerHMAC = HMACUtils.generateHMAC(transcriptBytes, sessionKeys.serverMAC);

            if (!DebugUtils.compareHMACs(expectedServerHMAC, receivedServerHMAC)) {
                System.err.println("Server HMAC received does not match expected");
                throw new SecurityException("HMAC validation failed.");
            }
            HandshakeUtils.addToTranscript(receivedServerHMAC); // Add to transcript after HMAC has been verified
            System.out.println("Server HMAC verified, secure connection established.");

            // Step 12: Send HMAC over handshake transcript
            byte[] clientHMAC = HMACUtils.generateHMAC(transcriptBytes, sessionKeys.clientMAC);
            HandshakeUtils.sendAndAddToTranscript(oos, clientHMAC);
            // Use DebugUtils for comparing values
            //System.out.println("Client's transcript after adding/computing HMACS");
            //DebugUtils.currentTranscript("(C)");
            DebugUtils.compareHMACs(expectedServerHMAC, receivedServerHMAC);

            System.out.println("Client handshake complete. Secure connection established.\n");

            System.out.println("================================");
            System.out.println("= Start of Encrypted Messaging =");
            System.out.println("================================");

            // Step 13: Send encrypted message to server
            String clientMessage = "Hello, this is Client. We're are now able to securely exchange messages.";
            HMACUtils.sendEncryptedMessage(oos, clientMessage, "Client", "Server",
                        sessionKeys.clientEncrypt, sessionKeys.clientMAC, sessionKeys.clientIV);

            // Step 14: Receive and decrypt response from server 
            String response = HMACUtils.receiveAndDecryptMessage(ois, sessionKeys.serverEncrypt, sessionKeys.serverMAC, sessionKeys.serverIV);
            System.out.println("--> Message received and decrypted by client ");
            System.out.println("🔑" + response);
            
            socket.close();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
