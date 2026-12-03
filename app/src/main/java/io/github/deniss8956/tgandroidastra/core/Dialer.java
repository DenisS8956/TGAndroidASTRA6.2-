package io.github.deniss8956.tgandroidastra.core;

import java.io.*;
import java.net.*;
import java.util.*;
import java.util.function.Consumer;

/** All outgoing connections go through the same authenticated WSS implementation. */
final class Dialer {
    interface SocketOwner { boolean attach(Socket socket); }
    interface Failure { void record(boolean tls); }
    static WssChannel open(ProxyConfig cfg,int dc,boolean media,NetworkAccess.Provider provider,
                           SocketOwner owner,Consumer<String> log,Failure failure)throws IOException{
        NetworkAccess network;
        try{network=provider.select();}
        catch(IOException|SecurityException e){log.accept("СЕТЬ: выбор недоступен / политика VPN");throw new IOException("Network policy");}
        IOException last=null;
        for(Routes.Target target:Routes.plan(cfg,dc,media)){
            String prefix="DC"+dc+(media?" media ":" ")+target.label+" · "+network.label();
            List<InetAddress> addresses;
            try{addresses=Routes.destinations(cfg,target,network);}
            catch(IOException|SecurityException e){
                log.accept(prefix+" · DNS: ошибка");last=new IOException("DNS");continue;
            }
            if(addresses.isEmpty()){
                log.accept(prefix+" · DNS: нет публичных адресов");last=new IOException("DNS");continue;
            }
            if(cfg.verbose)log.accept(prefix+" · адресов: "+addresses.size());
            for(InetAddress address:addresses){
                Socket raw=new Socket(Proxy.NO_PROXY);
                if(!owner.attach(raw)){try{raw.close();}catch(IOException ignored){}throw new IOException("Session closed");}
                boolean success=false;
                try{
                    try{network.prepare(raw);}
                    catch(IOException|SecurityException e){log.accept(prefix+" · СЕТЬ: привязка запрещена / недоступна");throw new IOException("Network policy");}
                    WssChannel channel=WssChannel.connect(raw,target,address);
                    success=true;log.accept(prefix+" · TCP/TLS/WSS: OK");return channel;
                }catch(WssChannel.ConnectFailure e){
                    failure.record("TLS".equals(e.stage));
                    log.accept(prefix+" · "+e.stage+": ошибка"+
                            (e.httpStatus>0?" HTTP "+e.httpStatus:""));
                    last=e;
                }catch(IOException e){last=e;failure.record(false);}
                finally{if(!success)try{raw.close();}catch(IOException ignored){}}
            }
        }
        throw new IOException("No authenticated configured route",last);
    }
    private Dialer(){}
}
