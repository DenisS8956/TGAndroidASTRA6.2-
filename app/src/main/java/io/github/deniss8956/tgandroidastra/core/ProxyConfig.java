package io.github.deniss8956.tgandroidastra.core;

import java.net.*;
import java.util.*;
import java.security.SecureRandom;

/** Immutable, locally configured policy. No remote configuration or default relay. */
public final class ProxyConfig {
    public static final int DEFAULT_PORT=10888;
    public enum Relay { NONE, CF, WORKER }
    public final String bindAddress, dcRules, relayDomain, workerToken;
    public final int port, bufferKiB;
    public final boolean directNetwork, relayOnly, verbose;
    public final Relay relay;
    private final Map<Integer,InetAddress> overrides;

    public ProxyConfig(String bind,int port,String rules,Relay relay,String domain,
                       boolean relayOnly,boolean directNetwork,int bufferKiB,boolean verbose) {
        this(bind,port,rules,relay,domain,relayOnly,directNetwork,bufferKiB,verbose,"");
    }
    public ProxyConfig(String bind,int port,String rules,Relay relay,String domain,
                       boolean relayOnly,boolean directNetwork,int bufferKiB,boolean verbose,String workerToken) {
        InetAddress local=parseV4(bind.trim());
        if(!local.isLoopbackAddress())throw new IllegalArgumentException("Локальный IP должен быть в диапазоне 127.0.0.0/8.");
        if(port<1024||port>65535)throw new IllegalArgumentException("Порт: 1024–65535.");
        if(bufferKiB<16||bufferKiB>512)throw new IllegalArgumentException("Буфер: 16–512 КиБ.");
        if(rules.length()>2048)throw new IllegalArgumentException("Слишком длинный список DC.");
        Map<Integer,InetAddress> map=new LinkedHashMap<>();
        StringBuilder normalized=new StringBuilder();
        for(String line:rules.split("\\r?\\n")){
            line=line.trim();if(line.isEmpty())continue;
            int colon=line.indexOf(':');
            if(colon<1)throw new IllegalArgumentException("Правило DC: номер:IPv4.");
            String dcText=line.substring(0,colon).trim();
            if(!dcText.matches("[0-9]{1,3}"))throw new IllegalArgumentException("Некорректный номер DC.");
            int dc=Integer.parseInt(dcText);
            if(!Routes.validDc(dc)||map.containsKey(dc))throw new IllegalArgumentException("Неизвестный или повторяющийся DC.");
            InetAddress ip=parseV4(line.substring(colon+1).trim());
            if(!Routes.publicAddress(ip))throw new IllegalArgumentException("Для DC нужен публичный IPv4.");
            map.put(dc,ip);
            if(normalized.length()>0)normalized.append('\n');
            normalized.append(dc).append(':').append(ip.getHostAddress());
        }
        String d=domain.trim().toLowerCase(Locale.ROOT);
        if(!d.isEmpty()&&!validDomain(d))throw new IllegalArgumentException("Введите DNS-имя без схемы, порта, пути или параметров.");
        if(relay==null)throw new IllegalArgumentException("Неизвестный режим.");
        if(relay!=Relay.NONE&&d.isEmpty())throw new IllegalArgumentException("Укажите собственный домен ретранслятора.");
        if(relay==Relay.CF&&d.length()>240)throw new IllegalArgumentException("Слишком длинный домен.");
        String token=workerToken.trim();
        if(relay==Relay.WORKER&&!token.matches("[A-Za-z0-9_-]{32,128}"))
            throw new IllegalArgumentException("Для Worker нужен отдельный токен 32–128 символов A–Z, a–z, 0–9, _ или -.");
        if(!token.isEmpty()&&!token.matches("[A-Za-z0-9_-]{32,128}"))
            throw new IllegalArgumentException("Некорректный токен Worker.");
        this.workerToken=token;
        this.bindAddress=local.getHostAddress();this.port=port;this.dcRules=normalized.toString();
        this.overrides=Collections.unmodifiableMap(map);
        this.relay=relay;this.relayDomain=d;this.relayOnly=relay!=Relay.NONE&&relayOnly;
        this.directNetwork=directNetwork;this.bufferKiB=bufferKiB;this.verbose=verbose;
    }
    public static ProxyConfig defaults(){
        return new ProxyConfig("127.0.0.1",DEFAULT_PORT,"",Relay.NONE,"",false,false,64,false);
    }
    InetAddress overrideFor(int dc){return overrides.get(dc);}
    static boolean validDomain(String domain){
        if(domain.length()>253||domain.length()<4||!domain.contains("."))return false;
        String[] parts=domain.split("\\.",-1);
        for(String p:parts)if(!p.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"))return false;
        return parts[parts.length-1].matches("[a-z][a-z0-9-]*");
    }
    private static InetAddress parseV4(String ip){
        String[] parts=ip.split("\\.",-1);
        if(parts.length!=4)throw new IllegalArgumentException("Требуется IPv4.");
        byte[] bytes=new byte[4];
        for(int i=0;i<4;i++){
            if(!parts[i].matches("0|[1-9][0-9]{0,2}"))throw new IllegalArgumentException("Некорректный IPv4.");
            int n=Integer.parseInt(parts[i]);if(n>255)throw new IllegalArgumentException("Некорректный IPv4.");
            bytes[i]=(byte)n;
        }
        try{return InetAddress.getByAddress(bytes);}catch(UnknownHostException impossible){throw new AssertionError(impossible);}
    }
    public static byte[] parseSecret(String value){
        String s=value.trim();
        if(s.length()==34&&s.regionMatches(true,0,"dd",0,2))s=s.substring(2);
        if(!s.matches("[0-9a-fA-F]{32}"))throw new IllegalArgumentException("Ключ: 32 шестнадцатеричных символа (или dd + 32).");
        byte[] b=new byte[16];int bits=0;
        for(int i=0;i<16;i++){b[i]=(byte)Integer.parseInt(s.substring(i*2,i*2+2),16);bits|=b[i];}
        if(bits==0)throw new IllegalArgumentException("Нулевой ключ недопустим.");
        return b;
    }
    public static byte[] newSecret(){
        byte[] b=new byte[16];SecureRandom rng=new SecureRandom();int bits;
        do{rng.nextBytes(b);bits=0;for(byte x:b)bits|=x;}while(bits==0);
        return b;
    }
    public static String hex(byte[] b){
        char[] result=new char[b.length*2];String digits="0123456789abcdef";
        for(int i=0;i<b.length;i++){int n=b[i]&255;result[i*2]=digits.charAt(n>>>4);result[i*2+1]=digits.charAt(n&15);}
        String s=new String(result);Arrays.fill(result,'\0');return s;
    }
}
