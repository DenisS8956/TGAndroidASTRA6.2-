package io.github.deniss8956.tgandroidastra;

import android.content.Context;
import android.util.AtomicFile;
import java.io.*;
import java.security.*;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

/** Read-only migration of alpha01/02 data; never creates a new legacy record or key. */
final class SecretStore {
    private static final String ALIAS="astra.local-proxy.v1";
    private static final byte[] AAD={65,83,84,82,65,1};
    private static final int IV_BYTES=12, RECORD_BYTES=1+IV_BYTES+16+16;
    static synchronized byte[] loadLegacy(Context context)
            throws GeneralSecurityException,IOException{
        AtomicFile file=AppData.legacySecret(context);
        KeyStore store=KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        Key key=store.getKey(ALIAS,null);
        if(!(key instanceof SecretKey))throw new GeneralSecurityException("Missing legacy local key");
        byte[] record=new byte[RECORD_BYTES];
        try(DataInputStream in=new DataInputStream(file.openRead())){
            in.readFully(record);
            if(in.read()!=-1||record[0]!=1)throw new IOException("Invalid legacy secret record");
            Cipher c=Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE,key,new GCMParameterSpec(128,record,1,IV_BYTES));
            c.updateAAD(AAD);
            byte[] secret=c.doFinal(record,1+IV_BYTES,record.length-1-IV_BYTES);
            if(secret.length!=16){
                Arrays.fill(secret,(byte)0);
                throw new GeneralSecurityException("Invalid legacy secret size");
            }
            return secret;
        }finally{Arrays.fill(record,(byte)0);}
    }
    private SecretStore(){}
}
