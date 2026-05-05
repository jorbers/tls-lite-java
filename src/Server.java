package src;

import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.math.BigInteger;
import src.utils.*;

public class Server {

    public static void main(String[] args) {
        int serverPort = 5679;

        try {
            // Step 1: Start server and listen for client connection
            ServerSocket serverSocket = new ServerSocket(serverPort);
            System.out.println("Server listening on port " + serverPort);

            // Step 2: Accept client connection
            Socket socket = serverSocket.accept();
            System.out.println("Client connected...");
            
            OutputStream serverSend = socket.getOutputStream();
            InputStream serverReceive = socket.getInputStream();
            ObjectOutputStream oos = new ObjectOutputStream(serverSend);
            ObjectInputStream ois = new ObjectInputStream(serverReceive);

            // Step 3: Load signed server certs and RSAkey
            System.out.println("Loading server certificates and keys...");
            Certificate serverCert = KeyAndCertUtils.loadCertificate("certs/CASignedServerCertificate.pem");
            PrivateKey serverRSAPriv = KeyAndCertUtils.loadRSAPrivateKey("certs/serverPrivateKey.der");

            // Step 4: Generate server's DH key pair
            SecureRandom random = new SecureRandom();
            BigInteger serverDHPriv = DHUtils.generateDHPrivateKey(DHUtils.DH_P.bitLength(), random);
            BigInteger serverDHPub = DHUtils.computeDHPublicKey(DHUtils.DH_G, serverDHPriv, DHUtils.DH_P);

            // Step 5: Sign DHpub with RSApriv
            byte[] signedServerDHPub = KeyAndCertUtils.signDHPublicKey(serverDHPub, serverRSAPriv);

            // Step 6: Receive nonce from client (update transcript)
            byte[] receivedNonce = (byte[]) HandshakeUtils.readObject(ois);

            // Step 7: Send server's handshake
            System.out.println("Sending handshake to client...");
            HandshakeUtils.sendHandshake(oos, serverCert, serverDHPub, signedServerDHPub);

            // System.out.println("Server's transcript after sending handshake"); 
            // DebugUtils.currentTranscript("(S)");

            // Step 8: Receive client's handshake
            System.out.println("Receiving client's handshake...");
            Object[] clientHandshake = HandshakeUtils.readHandshake(ois);
            Certificate clientCert = (Certificate) clientHandshake[0];
            BigInteger clientDHPub = (BigInteger) clientHandshake[1];
            byte[] signedClientDHPub = (byte[]) clientHandshake[2];

            // System.out.println("Server's transcript after receiving client's handshake"); 
            // DebugUtils.currentTranscript("(S)");

            // Step 9: Verify client's DH public key signature
            if (!KeyAndCertUtils.verifyDHPublicKey(clientDHPub, signedClientDHPub, clientCert.getPublicKey())) {
                throw new SecurityException("Client DH public key verification failed.");
            }

            // Step 10: Compute shared secret
            BigInteger sharedSecret = DHUtils.computeSharedSecret(clientDHPub, serverDHPriv, DHUtils.DH_P);
            // System.out.println("Shared secret: " + sharedSecret);

            // Step 11: Generate PRK and session keys
            byte[] prk = HMACUtils.generatePRK(sharedSecret.toByteArray(), receivedNonce);
            // System.out.println("Server PRK (Hex): " + DebugUtils.bytesToHex(prk)); // convert to hex for a readable string
            SecretKeys sessionKeys = HMACUtils.makeSecretKeys(prk);
            // System.out.println("(S) - Server Encrypt Key: " + DebugUtils.bytesToHex(sessionKeys.serverEncrypt));
            // System.out.println("(S) - Client Encrypt Key: " + DebugUtils.bytesToHex(sessionKeys.clientEncrypt));
            // System.out.println("(S) - Server MAC Key: " + DebugUtils.bytesToHex(sessionKeys.serverMAC));
            // System.out.println("(S) - Client MAC Key: " + DebugUtils.bytesToHex(sessionKeys.clientMAC));

            // Step 12: Compute HMAC over handshake transcript and send 
            // SERVER SENDS HMAC FIRST before client (transcript will not include server's HMAC)
            byte[] transcriptBytes = HandshakeUtils.getTranscriptBytes(); // transcript DOES NOT include server's HMAC            
            byte[] serverHMAC = HMACUtils.generateHMAC(transcriptBytes, sessionKeys.serverMAC); 
            HandshakeUtils.sendAndAddToTranscript(oos, serverHMAC);

            // Step 13: Receive and verify client's HMAC
            byte[] receivedClientHMAC = (byte[]) ois.readObject();
            byte[] expectedClientHMAC = HMACUtils.generateHMAC(transcriptBytes, sessionKeys.clientMAC);
            
            if (!DebugUtils.compareHMACs(expectedClientHMAC, receivedClientHMAC)) {
                System.err.println("Client HMAC received does not match expected");
                throw new SecurityException("HMAC validation failed.");
            }
            // System.out.println("Server's transcript after adding/computing HMACS");
            // DebugUtils.currentTranscript("(S)");
            HandshakeUtils.addToTranscript(receivedClientHMAC); // Add to transcript only after verifying 
            System.out.println("Client HMAC verified, secure connection established.");

            System.out.println("Server handshake complete. Secure connection established.\n");
            
            System.out.println("================================");
            System.out.println("= Start of Encrypted Messaging =");
            System.out.println("================================");

            // Step 14: Receive encrypted message from client
            String clientMessage = HMACUtils.receiveAndDecryptMessage(ois, 
                                    sessionKeys.clientEncrypt, sessionKeys.clientMAC, sessionKeys.clientIV);
            System.out.println("--> Message received and decrypted by server ");
            System.out.println("🔑" + clientMessage);


            // Step 15: Send encrypted message back to client 
            String serverMessage = "Hello, Client, this is Server. Something about a clocktower yadda yadda.";
            HMACUtils.sendEncryptedMessage(oos, serverMessage, "Server", "Client", sessionKeys.serverEncrypt, sessionKeys.serverMAC, sessionKeys.serverIV);


            socket.close();
            serverSocket.close();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}