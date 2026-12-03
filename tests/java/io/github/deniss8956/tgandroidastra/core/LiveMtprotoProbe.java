package io.github.deniss8956.tgandroidastra.core;

import java.io.*;
import java.net.*;
import java.nio.*;
import java.security.*;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * An isolated public protocol probe. Only req_pq_multi and random nonce,
 * no Telegram account, telephone, auth_key, login, messages or DH exchange.
 */
public final class LiveMtprotoProbe {
    private static final SecureRandom RNG=new SecureRandom();
    private static Cipher cipher(byte[] material,byte[] secret)throws Exception{
        MessageDigest sha=MessageDigest.getInstance("SHA-256");
        sha.update(material,0,32);sha.update(secret);
        Cipher c=Cipher.getInstance("AES/CTR/NoPadding");
        c.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(sha.digest(),"AES"),
                new IvParameterSpec(material,32,16));
        return c;
    }
    private static byte[] read(DataInputStream in,Cipher c,int length)throws Exception{
        byte[] b=new byte[length];in.readFully(b);return c.update(b);
    }
    public static void main(String[] args)throws Exception{
        byte[] secret=new byte[16];RNG.nextBytes(secret);
        ProxyConfig config=ProxyConfig.defaults();
        try(ProxyServer proxy=new ProxyServer(secret,config,()->NetworkAccess.SYSTEM)){
            proxy.start();
            try(Socket local=new Socket(config.bindAddress,config.port)){
                local.setSoTimeout(25_000);
                byte[] init=new byte[64];RNG.nextBytes(init);
                // Fixed non-reserved prefix for a synthetic test, random key/IV and tail.
                init[0]=1;init[1]=2;init[2]=3;init[3]=4;init[4]=5;
                Arrays.fill(init,56,60,(byte)0xdd);init[60]=2;init[61]=0;
                byte[] material=Arrays.copyOfRange(init,8,56);
                byte[] reverse=new byte[48];for(int i=0;i<48;i++)reverse[i]=material[47-i];
                Cipher tx=cipher(material,secret),rx=cipher(reverse,secret);
                byte[] encryptedInit=tx.update(init);
                System.arraycopy(encryptedInit,56,init,56,8);
                byte[] nonce=new byte[16];RNG.nextBytes(nonce);
                byte[] padding=new byte[7];RNG.nextBytes(padding);
                long millis=System.currentTimeMillis();
                long msgId=((millis/1000L)<<32)|(((millis%1000L)*(1L<<32)/1000L)&~3L);
                ByteBuffer packet=ByteBuffer.allocate(4+40+padding.length).order(ByteOrder.LITTLE_ENDIAN);
                packet.putInt(40+padding.length).putLong(0L).putLong(msgId)
                      .putInt(20).putInt(0xbe7e8ef1).put(nonce).put(padding);
                OutputStream out=local.getOutputStream();
                out.write(init);
                byte[] encryptedPacket=tx.update(packet.array());
                // Force the parser to handle a split transport header and payload.
                out.write(encryptedPacket,0,2);out.flush();
                out.write(encryptedPacket,2,encryptedPacket.length-2);out.flush();
                DataInputStream in=new DataInputStream(local.getInputStream());
                int size=ByteBuffer.wrap(read(in,rx,4)).order(ByteOrder.LITTLE_ENDIAN).getInt();
                if(size<40||size>4096)throw new IOException("Unexpected public response length");
                ByteBuffer body=ByteBuffer.wrap(read(in,rx,size)).order(ByteOrder.LITTLE_ENDIAN);
                long keyId=body.getLong(),replyId=body.getLong();
                int dataLength=body.getInt(),constructor=body.getInt();
                byte[] returnedNonce=new byte[16];body.get(returnedNonce);
                if(keyId!=0||(replyId&1)==0||dataLength<36||dataLength>size-20||
                        constructor!=0x05162463||!MessageDigest.isEqual(nonce,returnedNonce))
                    throw new IOException("Unexpected public MTProto response");
                if(proxy.bytesUp()==0||proxy.bytesDown()==0)throw new IOException("No bidirectional traffic");
                System.out.println("Live MTProto loopback -> authenticated WSS -> Telegram DC2: PASS (resPQ nonce matched; no account)");
            }
        }finally{
            Arrays.fill(secret,(byte)0);
            System.out.println(DiagnosticLog.snapshot());
        }
    }
}
