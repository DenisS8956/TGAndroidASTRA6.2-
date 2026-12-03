package io.github.deniss8956.tgandroidastra;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.*;
import java.security.*;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

/** No plaintext secret on disk. A corrupt file fails closed instead of silently resetting. */
final class SecretStore {
    private static final String ALIAS="astra.local-proxy.v1";
    private static final byte[] AAD={65,83,84,82,65,1};
    private static final int IV_BYTES=12, RECORD_BYTES=1+IV_BYTES+16+16;
    static synchronized byte[] loadOrCreate(Context context)
            throws GeneralSecurityException,IOException {
        AtomicFile file=new AtomicFile(new File(context.getNoBackupFilesDir(),"local-key.v1"));
        KeyStore store=KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if(file.getBaseFile().exists() ||
                new File(file.getBaseFile().getPath()+".bak").exists()) {
            Key key=store.getKey(ALIAS,null);
            if(!(key instanceof SecretKey))throw new GeneralSecurityException("Missing local key");
            byte[] record=new byte[RECORD_BYTES];
            try(DataInputStream in=new DataInputStream(file.openRead())){
                in.readFully(record);
                if(in.read()!=-1 || record[0]!=1)throw new IOException("Invalid secret record");
                Cipher c=Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.DECRYPT_MODE,key,new GCMParameterSpec(128,record,1,IV_BYTES));
                c.updateAAD(AAD);
                byte[] secret=c.doFinal(record,1+IV_BYTES,record.length-1-IV_BYTES);
                if(secret.length!=16) {
                    Arrays.fill(secret,(byte)0);
                    throw new GeneralSecurityException("Invalid local secret");
                }
                return secret;
            }finally{Arrays.fill(record,(byte)0);}
        }
        SecretKey key;
        if(store.containsAlias(ALIAS)){
            Key existing=store.getKey(ALIAS,null);
            if(!(existing instanceof SecretKey))throw new GeneralSecurityException("Unexpected key");
            key=(SecretKey)existing;
        }else{
            KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setRandomizedEncryptionRequired(true)
                    .build());
            key=generator.generateKey();
        }
        byte[] secret=new byte[16];
        SecureRandom random=new SecureRandom();
        int bits;
        do{random.nextBytes(secret);bits=0;for(byte b:secret)bits|=b;}while(bits==0);
        boolean success=false;
        try{
            Cipher c=Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE,key);c.updateAAD(AAD);
            byte[] iv=c.getIV(), encrypted=c.doFinal(secret);
            if(iv.length!=IV_BYTES||encrypted.length!=32)
                throw new GeneralSecurityException("Unexpected keystore format");
            FileOutputStream out=null;
            try{
                out=file.startWrite();
                out.write(1);out.write(iv);out.write(encrypted);
                file.finishWrite(out);out=null;
            }catch(IOException|RuntimeException e){if(out!=null)file.failWrite(out);throw e;}
            finally{Arrays.fill(encrypted,(byte)0);}
            success=true;return secret;
        }finally{if(!success)Arrays.fill(secret,(byte)0);}
    }
    private SecretStore(){}
}
