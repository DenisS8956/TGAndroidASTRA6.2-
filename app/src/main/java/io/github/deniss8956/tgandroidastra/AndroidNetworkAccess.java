package io.github.deniss8956.tgandroidastra;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import io.github.deniss8956.tgandroidastra.core.NetworkAccess;
import java.net.*;
import java.io.IOException;

/** Uses Android's ordinary network API; cannot change another VPN's routing or lockdown. */
final class AndroidNetworkAccess {
    static NetworkAccess.Provider provider(Context context,boolean physical){
        Context app=context.getApplicationContext();
        return ()->{
            if(!physical)return NetworkAccess.SYSTEM;
            ConnectivityManager cm=app.getSystemService(ConnectivityManager.class);
            if(cm==null)throw new IOException("Network service unavailable");
            Network active=cm.getActiveNetwork(),chosen=null;
            int best=Integer.MIN_VALUE;
            // Enumerate once per session, not a continuous poll or a global process bind.
            for(Network n:cm.getAllNetworks()){
                NetworkCapabilities c=cm.getNetworkCapabilities(n);
                if(c==null||c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||
                        !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)||
                        !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)||
                        !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED))continue;
                if(!physicalTransport(c))continue;
                int score=(n.equals(active)?100:0)+
                        (c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)?30:0)+
                        (c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)?3:
                         c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)?2:1);
                if(score>best){best=score;chosen=n;}
            }
            if(chosen==null)throw new IOException("No permitted physical network");
            final Network network=chosen;
            final String label=kind(cm.getNetworkCapabilities(network));
            return new NetworkAccess(){
                @Override public InetAddress[] resolve(String host)throws IOException{
                    return network.getAllByName(host);
                }
                @Override public void prepare(Socket socket)throws IOException{
                    network.bindSocket(socket);
                }
                @Override public String label(){return label+" (выбранная сеть)";}
            };
        };
    }
    static String describe(Context context){
        try{
            ConnectivityManager cm=context.getSystemService(ConnectivityManager.class);
            if(cm==null)return "Сеть недоступна";
            Network n=cm.getActiveNetwork();
            if(n==null)return "Нет активной сети приложения";
            NetworkCapabilities c=cm.getNetworkCapabilities(n);
            if(c==null)return "Активная сеть: неизвестно";
            return "Системная сеть ASTRA: "+kind(c)+
                    (c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)?" · подтверждённый интернет":" · интернет не подтверждён");
        }catch(RuntimeException e){return "Не удалось определить системную сеть";}
    }
    private static boolean physicalTransport(NetworkCapabilities c){
        return c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)||
                c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)||
                c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET);
    }
    private static String kind(NetworkCapabilities c){
        if(c==null)return "неизвестная сеть";
        if(c.hasTransport(NetworkCapabilities.TRANSPORT_VPN))return "VPN";
        if(c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI))return "Wi-Fi";
        if(c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR))return "мобильная сеть";
        if(c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))return "Ethernet";
        return "другая сеть";
    }
    private AndroidNetworkAccess(){}
}
