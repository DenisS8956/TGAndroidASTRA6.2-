package io.github.deniss8956.tgandroidastra.core;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Implements only the obfuscated MTProto transport envelope.
 * Algorithm reference: Flowseal v1.12.0 proxy/tg_ws_proxy.py (MIT);
 * Telegram MTProto transport specification. Never derives an account auth_key.
 */
final class Obfuscation {
    static final int INIT = 64;
    static final SecureRandom RANDOM = new SecureRandom();

    static final class Client {
        final int dc;
        final boolean media;
        final byte tag;
        final Cipher fromClient, toClient;
        Client(int dc, boolean media, byte tag, Cipher fromClient, Cipher toClient) {
            this.dc=dc; this.media=media; this.tag=tag;
            this.fromClient=fromClient; this.toClient=toClient;
        }
    }

    static final class Relay {
        final byte[] header;
        final Cipher toServer, fromServer;
        Relay(byte[] header, Cipher toServer, Cipher fromServer) {
            this.header=header; this.toServer=toServer; this.fromServer=fromServer;
        }
    }

    static byte[] randomSecret() {
        byte[] s = new byte[16];
        RANDOM.nextBytes(s);
        return s;
    }

    static Client accept(byte[] header, byte[] secret) throws GeneralSecurityException {
        if (header.length != INIT || secret.length != 16 || !allowedStart(header))
            throw new GeneralSecurityException("Invalid transport init");
        byte[] material=Arrays.copyOfRange(header,8,56);
        byte[] reversed=reverse(material);
        byte[] plain=null;
        try {
            Cipher inbound=cipher(material,secret);
            plain=transform(inbound,header,0,INIT);
            byte tag=plain[56];
            if (!validTag(tag) || plain[57]!=tag || plain[58]!=tag || plain[59]!=tag)
                throw new GeneralSecurityException("Invalid transport tag");
            int signed=(short)((plain[60]&255)|((plain[61]&255)<<8));
            int dc=Math.abs(signed);
            if (!Routes.validDc(dc)) throw new GeneralSecurityException("Unsupported DC");
            return new Client(dc,signed<0,tag,inbound,cipher(reversed,secret));
        } finally {
            Arrays.fill(material,(byte)0); Arrays.fill(reversed,(byte)0);
            if (plain!=null) Arrays.fill(plain,(byte)0);
        }
    }

    static Relay relay(Client client) throws GeneralSecurityException {
        byte[] header=new byte[INIT];
        do { RANDOM.nextBytes(header); } while (!allowedStart(header));
        Arrays.fill(header,56,60,client.tag);
        int signed=client.media ? -client.dc : client.dc;
        header[60]=(byte)signed; header[61]=(byte)(signed>>8);
        byte[] material=Arrays.copyOfRange(header,8,56);
        byte[] reversed=reverse(material);
        byte[] encrypted=null;
        try {
            Cipher outbound=cipher(material,null);
            encrypted=transform(outbound,header,0,INIT);
            System.arraycopy(encrypted,56,header,56,8);
            return new Relay(header,outbound,cipher(reversed,null));
        } finally {
            Arrays.fill(material,(byte)0); Arrays.fill(reversed,(byte)0);
            if (encrypted!=null) Arrays.fill(encrypted,(byte)0);
        }
    }

    static boolean validTag(byte b) {
        int n=b&255; return n==0xdd || n==0xee || n==0xef;
    }

    static boolean allowedStart(byte[] a) {
        if (a.length<8 || (a[0]&255)==0xef) return false;
        int prefix=((a[0]&255)<<24)|((a[1]&255)<<16)|((a[2]&255)<<8)|(a[3]&255);
        switch (prefix) {
            case 0x44444444: // harmless extra reserved prefix
            case 0xdddddddd: case 0xeeeeeeee: case 0x16030102:
            case 0x48454144: case 0x504f5354: case 0x47455420:
            case 0x4f505449: case 0x50555420: case 0x44454c45:
            case 0x434f4e4e: case 0x54524143: case 0x50415443:
                return false;
            default: return (a[4]|a[5]|a[6]|a[7])!=0;
        }
    }

    static byte[] transform(Cipher c, byte[] input, int offset, int len)
            throws GeneralSecurityException {
        byte[] out=c.update(input,offset,len);
        if (out==null || out.length!=len) throw new GeneralSecurityException("Unexpected CTR output");
        return out;
    }

    private static Cipher cipher(byte[] material, byte[] secret) throws GeneralSecurityException {
        byte[] key=Arrays.copyOf(material,32);
        byte[] iv=Arrays.copyOfRange(material,32,48);
        try {
            if (secret!=null) {
                MessageDigest digest=MessageDigest.getInstance("SHA-256");
                digest.update(key); digest.update(secret);
                byte[] hashed=digest.digest();
                Arrays.fill(key,(byte)0); key=hashed;
            }
            Cipher c=Cipher.getInstance("AES/CTR/NoPadding");
            c.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(key,"AES"),new IvParameterSpec(iv));
            return c;
        } finally {
            Arrays.fill(key,(byte)0); Arrays.fill(iv,(byte)0);
        }
    }
    private static byte[] reverse(byte[] a) {
        byte[] b=new byte[a.length];
        for (int i=0;i<a.length;i++) b[i]=a[a.length-1-i];
        return b;
    }
    private Obfuscation() {}
}
