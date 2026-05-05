package src.utils;

import java.math.BigInteger;
import java.security.cert.Certificate;
import java.util.Arrays;
import java.util.List;

public class DebugUtils {
    
    public static boolean compareByteArrays (byte[] first, byte[] second) {
        boolean result = Arrays.equals(first, second);
        if ( !result ) {
            System.out.println("====[ERROR] - Byte arrays are not a match ====");
            System.out.println("Expected: " + bytesToHex(first));
            System.out.println("Actual: " + bytesToHex(second));
        }
        return result;
    }

    public static boolean compareBigIntegers (BigInteger first, BigInteger second) {
        boolean result = first.equals(second);
        if ( !result ) {
            System.out.println("==== [ERROR] - BigIntegers are not a match ====");
            System.out.println("Expected: " + bytesToHex(first.toByteArray()));
            System.out.println("Actual: " + bytesToHex(second.toByteArray()));
        }
        return result;
    }

    // Compare two transcripts and print detailed differences
    public static boolean compareTranscripts(byte[] clientTranscript, byte[] serverTranscript) {
        boolean result = Arrays.equals(clientTranscript, serverTranscript);
        if (!result) {
            System.err.println("==== [ERROR] - Transcripts are not a match ====");
            System.err.println("Client Transcript: " + bytesToHex(clientTranscript));
            System.err.println("Server Transcript: " + bytesToHex(serverTranscript));
        }
        return result;
    }

    /*
    * Prints the handshake transcript as indexed elements for easier debugging
    * Each element will be printed with its index and a hex representation if applicable
    * 
    */
    public static void printTranscriptElements(List<Object> transcript, String which) {
        System.out.printf("==== %s Transcript Details ==== \n", which);
        for (int i = 0; i < transcript.size(); i++) {
            Object obj = transcript.get(i);
            System.out.print("✅ [" + i + "] - ");
            
            if (obj instanceof byte[]) {
                System.out.println("Byte Array (Hex): " + bytesToHex((byte[]) obj));
            } else if (obj instanceof Certificate) {
                System.out.println("Certificate: " + ((Certificate) obj).toString());
            } else if (obj instanceof BigInteger) {
                System.out.println("BigInteger (DH Key): " + obj.toString());
            } else {
                System.out.println("Object: " + obj.toString());
            }
        }
        System.out.println("🔴🔴🔴🔴🔴🔴🔴🔴🔴🔴🔴🔴🔴🔴");
        System.out.println("# of Transcript elements: "+ transcript.size());
        System.out.println("🔴🔴🔴🔴🔴🔴🔴🔴🔴🔴🔴🔴🔴🔴");
        System.out.println("============================");
    }

    // Compare HMACs and print discrepancies if they don't match
    public static boolean compareHMACs(byte[] expectedHMAC, byte[] receivedHMAC) {
        boolean result = Arrays.equals(expectedHMAC, receivedHMAC);
        if (!result) {
            System.err.println("==== [ERROR] - HMACs are not a match ====");
            System.err.println("Expected HMAC: " + bytesToHex(expectedHMAC));
            System.err.println("Received HMAC: " + bytesToHex(receivedHMAC));
        }
        return result;
    }

    public static void checkConsistency(byte[] clientNonce, byte[] serverNonce, 
                                        byte[] clientPRK, byte[] serverPRK,
                                        byte[] clientTranscript, byte[] serverTranscript,
                                        byte[] expectedClientHMAC, byte[] receivedClientHMAC,
                                        byte[] expectedServerHMAC, byte[] receivedServerHMAC) {
        System.out.println("\n[INFO] Validating Consistency...");
        compareByteArrays(clientNonce, serverNonce);
        compareByteArrays(clientPRK, serverPRK);
        compareTranscripts(clientTranscript, serverTranscript);
        compareHMACs(expectedClientHMAC, receivedClientHMAC);
        compareHMACs(expectedServerHMAC, receivedServerHMAC);
        System.out.println("==== [INFO] - Consistency check completed. ====");
}

    public static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    public static void currentTranscript(String whichSide) {
        printTranscriptElements(HandshakeUtils.getTranscript(), whichSide);
    }
}
