package src.utils;

import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class SecretKeys {
    public SecretKey serverEncrypt;
    public SecretKey clientEncrypt;
    public SecretKey serverMAC;
    public SecretKey clientMAC;
    public IvParameterSpec serverIV;
    public IvParameterSpec clientIV;

    // Constructor to initialize all keys
    public SecretKeys(byte[] serverEncrypt, byte[] clientEncrypt, byte[] serverMAC, 
                      byte[] clientMAC, byte[] serverIV, byte[] clientIV) {
        this.serverEncrypt = new SecretKeySpec(serverEncrypt, "AES");
        this.clientEncrypt = new SecretKeySpec(clientEncrypt, "AES");
        this.serverMAC = new SecretKeySpec(serverMAC, "HmacSHA256");
        this.clientMAC = new SecretKeySpec(clientMAC, "HmacSHA256");
        this.serverIV = new IvParameterSpec(serverIV);
        this.clientIV = new IvParameterSpec(clientIV);
    }

}