package io.github.deniss8956.tgandroidastra.core;

import java.io.IOException;
import java.net.*;

/** Per-session network selection; never changes the device-wide default network. */
public interface NetworkAccess {
    InetAddress[] resolve(String host) throws IOException;
    void prepare(Socket socket) throws IOException;
    String label();
    interface Provider { NetworkAccess select() throws IOException; }
    NetworkAccess SYSTEM=new NetworkAccess(){
        public InetAddress[] resolve(String host)throws IOException{return InetAddress.getAllByName(host);}
        public void prepare(Socket socket){}
        public String label(){return "системная сеть";}
    };
}
