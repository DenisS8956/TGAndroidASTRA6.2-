package io.github.deniss8956.tgandroidastra.core;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Only explicit, source-reviewed production Telegram destinations. */
final class Routes {
    static final int PORT = 443;
    static final String PATH = "/apiws";
    static boolean validDc(int dc) {
        return (dc >= 1 && dc <= 5) || dc == 203;
    }
    static List<String> hosts(int dc, boolean media) {
        if (!validDc(dc)) throw new IllegalArgumentException("Unsupported DC");
        int n = dc == 203 ? 2 : dc;
        String primary = "kws" + n + ".web.telegram.org";
        return media ? Arrays.asList("kws" + n + "-1.web.telegram.org", primary)
                     : Collections.singletonList(primary);
    }
    static boolean allowedHost(String host) {
        for (int dc = 1; dc <= 5; dc++) if (hosts(dc, true).contains(host)) return true;
        return false;
    }

    /** Each target is generated exclusively from a reviewed or explicitly entered configuration. */
    static final class Target {
        final String host,path,label,token;
        final int dc;
        final boolean official;
        private Target(String host,String path,String label,int dc,boolean official,String token){
            this.host=host;this.path=path;this.label=label;this.dc=dc;this.official=official;this.token=token;
        }
    }
    static List<Target> plan(ProxyConfig cfg,int dc,boolean media){
        if(!validDc(dc))throw new IllegalArgumentException("Unsupported DC");
        List<Target> list=new ArrayList<>();
        if(!cfg.relayOnly){
            for(String host:hosts(dc,media))list.add(new Target(host,PATH,"Telegram WSS",dc,true,""));
        }
        if(cfg.relay==ProxyConfig.Relay.CF){
            String host="kws"+dc+"."+cfg.relayDomain;
            if(!ProxyConfig.validDomain(host))throw new IllegalArgumentException("Invalid relay host");
            list.add(new Target(host,PATH,"свой CF WSS",dc,false,""));
        }else if(cfg.relay==ProxyConfig.Relay.WORKER){
            // ASTRA WSS-to-WSS contract, not the original Worker accepting arbitrary TCP dst.
            list.add(new Target(cfg.relayDomain,PATH+"?dc="+dc+"&media="+(media?1:0),
                    "свой Worker WSS",dc,false,cfg.workerToken));
        }
        return list;
    }
    static List<InetAddress> destinations(ProxyConfig cfg,Target target,NetworkAccess network)
            throws java.io.IOException {
        if(target.official){
            if(!hosts(target.dc,true).contains(target.host))throw new IllegalArgumentException("DC/host mismatch");
            InetAddress manual=cfg.overrideFor(target.dc);
            if(manual!=null)return Collections.singletonList(manual);
        }
        Set<InetAddress> approved=new LinkedHashSet<>();
        for(InetAddress address:network.resolve(target.host)){
            if(publicAddress(address))approved.add(address);
            if(approved.size()>=2)break;
        }
        return new ArrayList<>(approved);
    }

    static boolean publicAddress(InetAddress address) {
        if(address==null || address.isAnyLocalAddress() || address.isLoopbackAddress() ||
                address.isLinkLocalAddress() || address.isSiteLocalAddress() ||
                address.isMulticastAddress())return false;
        byte[] a=address.getAddress();
        if(a.length==4)return publicV4(a,0);
        if(a.length!=16)return false;
        // Allow the well-known DNS64/NAT64 prefix only for a public embedded IPv4.
        if((a[0]&255)==0 && (a[1]&255)==0x64 && (a[2]&255)==0xff && (a[3]&255)==0x9b){
            boolean zero=true;for(int i=4;i<12;i++)zero&=a[i]==0;
            if(zero)return publicV4(a,12);
        }
        // Global IPv6 unicast only. Exclude transition and documentation ranges.
        if((a[0]&0xe0)!=0x20)return false;
        int b=a[0]&255,c=a[1]&255,d=a[2]&255,e=a[3]&255;
        if(b==0x20&&c==0x02)return false;
        if(b==0x20&&c==0x01&&d==0x0d&&e==0xb8)return false;
        if(b==0x20&&c==0x01&&d<2)return false;
        if(b==0x3f&&(c&0xf0)==0xf0)return false;
        return true;
    }

    private static boolean publicV4(byte[] a,int i) {
        int x=a[i]&255,y=a[i+1]&255,z=a[i+2]&255;
        if(x==0||x==10||x==127||x>=224)return false;
        if(x==100&&y>=64&&y<=127)return false;
        if(x==169&&y==254)return false;
        if(x==172&&y>=16&&y<=31)return false;
        if(x==192&&((y==0&&(z==0||z==2))||(y==88&&z==99)||y==168))return false;
        if(x==198&&(y==18||y==19||(y==51&&z==100)))return false;
        if(x==203&&y==0&&z==113)return false;
        return true;
    }
    private Routes() {}
}
