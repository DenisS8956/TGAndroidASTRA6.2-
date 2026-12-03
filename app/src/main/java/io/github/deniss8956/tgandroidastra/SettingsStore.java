package io.github.deniss8956.tgandroidastra;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import io.github.deniss8956.tgandroidastra.core.ProxyConfig;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONObject;

/** Settings and proxy secret committed together; no backup, network, or plaintext disk record. */
final class SettingsStore {
    private static final String ALIAS="astra.settings.v2";
    private static final byte[] AAD={65,83,84,82,65,2};
    private static final int IV=12, MAX=16384;
    static final class Stored implements AutoCloseable {
        final ProxyConfig config;
        final byte[] secret;
        Stored(ProxyConfig config,byte[] secret){this.config=config;this.secret=secret.clone();}
        @Override public void close(){Arrays.fill(secret,(byte)0);}
    }
    private static AtomicFile file(Context c)throws IOException{return AppData.settings(c);}
    private static KeyStore keystore()throws Exception{
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);return ks;
    }
    private static SecretKey key(KeyStore ks,boolean create)throws Exception{
        Key existing=ks.getKey(ALIAS,null);
        if(existing instanceof SecretKey)return (SecretKey)existing;
        if(!create||existing!=null)throw new GeneralSecurityException("Missing configuration key");
        KeyGenerator g=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        g.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true).build());
        return g.generateKey();
    }
    static synchronized Stored load(Context c)throws Exception {
        AtomicFile f=file(c);
        if(AppData.present(f))return read(f);
        AtomicFile old=AppData.legacySettings(c);
        if(AppData.present(old)){
            // Validate and commit first. A failed migration never deletes the old record.
            try(Stored previous=read(old)){
                save(c,previous.config,previous.secret);
                return new Stored(previous.config,previous.secret);
            }
        }
        byte[] secret=AppData.present(AppData.legacySecret(c))
                ?SecretStore.loadLegacy(c):ProxyConfig.newSecret();
        try{
            Stored initial=new Stored(ProxyConfig.defaults(),secret);
            try{save(c,initial.config,initial.secret);return initial;}
            catch(Exception e){initial.close();throw e;}
        }finally{Arrays.fill(secret,(byte)0);}
    }
    private static Stored read(AtomicFile f)throws Exception{
        byte[] record=null,plain=null,secret=null;
        try(DataInputStream in=new DataInputStream(f.openRead())){
            int n=in.readInt();
            if(n<IV+17||n>MAX)throw new IOException("Invalid settings size");
            record=new byte[n];in.readFully(record);
            if(in.read()!=-1)throw new IOException("Invalid settings tail");
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE,key(keystore(),false),new GCMParameterSpec(128,record,0,IV));
            cipher.updateAAD(AAD);
            plain=cipher.doFinal(record,IV,record.length-IV);
            JSONObject j=new JSONObject(new String(plain,StandardCharsets.UTF_8));
            if(j.getInt("version")!=2)throw new IOException("Unknown configuration version");
            ProxyConfig cfg=new ProxyConfig(j.getString("bind"),j.getInt("port"),j.getString("dc"),
                    ProxyConfig.Relay.valueOf(j.getString("relay")),j.getString("domain"),
                    j.getBoolean("relayOnly"),j.getBoolean("directNetwork"),
                    j.getInt("buffer"),j.getBoolean("verbose"),j.optString("workerToken",""));
            secret=ProxyConfig.parseSecret(j.getString("secret"));
            return new Stored(cfg,secret);
        }finally{
            if(record!=null)Arrays.fill(record,(byte)0);
            if(plain!=null)Arrays.fill(plain,(byte)0);
            if(secret!=null)Arrays.fill(secret,(byte)0);
        }
    }
    static synchronized void save(Context c,ProxyConfig cfg,byte[] secret)throws Exception{
        if(secret.length!=16)throw new GeneralSecurityException("Invalid key size");
        int bits=0;for(byte b:secret)bits|=b;
        if(bits==0)throw new GeneralSecurityException("Invalid key");
        JSONObject j=new JSONObject();
        j.put("version",2);j.put("bind",cfg.bindAddress);j.put("port",cfg.port);
        j.put("dc",cfg.dcRules);j.put("relay",cfg.relay.name());j.put("domain",cfg.relayDomain);
        j.put("relayOnly",cfg.relayOnly);j.put("directNetwork",cfg.directNetwork);
        j.put("buffer",cfg.bufferKiB);j.put("verbose",cfg.verbose);j.put("workerToken",cfg.workerToken);
        j.put("secret",ProxyConfig.hex(secret));
        byte[] plain=j.toString().getBytes(StandardCharsets.UTF_8),encrypted=null;
        AtomicFile f=file(c);FileOutputStream stream=null;
        try{
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE,key(keystore(),true));cipher.updateAAD(AAD);
            byte[] iv=cipher.getIV();encrypted=cipher.doFinal(plain);
            if(iv.length!=IV||encrypted.length+IV>MAX)throw new IOException("Invalid record size");
            stream=f.startWrite();
            DataOutputStream out=new DataOutputStream(stream);
            out.writeInt(iv.length+encrypted.length);out.write(iv);out.write(encrypted);out.flush();
            f.finishWrite(stream);stream=null;
            // AtomicFile may report an internal filesystem error via Android logging.
            // Verify the exact committed ciphertext before removing legacy data.
            byte[] actual=new byte[iv.length+encrypted.length];
            try(DataInputStream check=new DataInputStream(f.openRead())){
                if(check.readInt()!=actual.length)throw new IOException("Settings commit length");
                check.readFully(actual);
                if(check.read()!=-1)throw new IOException("Settings commit tail");
                byte[] expected=new byte[actual.length];
                System.arraycopy(iv,0,expected,0,iv.length);
                System.arraycopy(encrypted,0,expected,iv.length,encrypted.length);
                try{
                    if(!MessageDigest.isEqual(actual,expected))throw new IOException("Settings commit mismatch");
                }finally{Arrays.fill(expected,(byte)0);}
            }finally{Arrays.fill(actual,(byte)0);}
            AppData.cleanLegacy(c);
        }catch(Exception e){if(stream!=null)f.failWrite(stream);throw e;}
        finally{Arrays.fill(plain,(byte)0);if(encrypted!=null)Arrays.fill(encrypted,(byte)0);}
    }
    private SettingsStore(){}
}
