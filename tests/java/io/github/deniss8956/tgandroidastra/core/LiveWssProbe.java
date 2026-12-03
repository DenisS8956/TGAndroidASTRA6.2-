package io.github.deniss8956.tgandroidastra.core;

/** Opt-in public endpoint check; sends only WSS handshake, no MTProto/account data. */
public final class LiveWssProbe {
    public static void main(String[] args){
        ProxyConfig cfg=ProxyConfig.defaults();
        int good=0;
        for(int dc:new int[]{1,2,4}){
            if(ProxyServer.probe(cfg,()->NetworkAccess.SYSTEM,dc,false))good++;
        }
        System.out.println(DiagnosticLog.snapshot());
        System.out.println("Live WSS probe: "+good+"/3. Not an account or mobile-network test.");
    }
}
