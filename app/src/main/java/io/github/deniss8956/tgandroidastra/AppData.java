package io.github.deniss8956.tgandroidastra;

import android.content.Context;
import android.util.AtomicFile;
import java.io.File;
import java.io.IOException;

/** One structured, persistent private directory; never cache, shared storage, or the APK directory. */
final class AppData {
    static AtomicFile settings(Context c)throws IOException{
        File dir=new File(c.getNoBackupFilesDir(),"astra/config");
        if(!dir.isDirectory()&&!dir.mkdirs()&&!dir.isDirectory())
            throw new IOException("Cannot create private configuration directory");
        return new AtomicFile(new File(dir,"settings.v2"));
    }
    static AtomicFile legacySettings(Context c){
        return new AtomicFile(new File(c.getNoBackupFilesDir(),"settings.v2"));
    }
    static AtomicFile legacySecret(Context c){
        return new AtomicFile(new File(c.getNoBackupFilesDir(),"local-key.v1"));
    }
    static boolean present(AtomicFile f){
        File base=f.getBaseFile();
        return base.exists()||new File(base.getPath()+".bak").exists()||
                new File(base.getPath()+".new").exists();
    }
    static void cleanLegacy(Context c){
        legacySettings(c).delete();
        legacySecret(c).delete();
    }
    private AppData(){}
}
