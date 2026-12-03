package io.github.deniss8956.tgandroidastra.core;

import java.io.*;
import java.net.*;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

/** Local synthetic certificates only; never connects to real Telegram. */
public final class TlsSelfTest {
    private static final char[] PASSWORD="astra-test-only".toCharArray();
    private static int tests;

    private static KeyStore read(String path)throws Exception{
        KeyStore ks=KeyStore.getInstance("PKCS12");
        try(InputStream in=new FileInputStream(path)){ks.load(in,PASSWORD);}return ks;
    }
    private static SSLContext serverContext(KeyStore keys)throws Exception{
        KeyManagerFactory km=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        km.init(keys,PASSWORD);
        SSLContext c=SSLContext.getInstance("TLS");c.init(km.getKeyManagers(),null,null);return c;
    }
    private static SSLContext trustedFixture(Certificate cert)throws Exception{
        KeyStore store=KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null,null);store.setCertificateEntry("fixture",cert);
        TrustManagerFactory tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tm.init(store);
        SSLContext c=SSLContext.getInstance("TLS");c.init(null,tm.getTrustManagers(),null);return c;
    }
    private static void scenario(SSLContext server,SSLSocketFactory clientFactory,String host,
                                 String version,boolean expected,String label)throws Exception{
        scenario(server,clientFactory,host,version,expected,label,null);
    }
    private static void scenario(SSLContext server,SSLSocketFactory clientFactory,String host,
                                 String version,boolean expected,String label,Routes.Target target)throws Exception{
        ExecutorService executor=Executors.newSingleThreadExecutor();
        try(SSLServerSocket listener=(SSLServerSocket)server.getServerSocketFactory()
                .createServerSocket(0,1,InetAddress.getByAddress(new byte[]{127,0,0,1}))){
            listener.setSoTimeout(5000);
            listener.setEnabledProtocols(new String[]{version});
            Future<Boolean> peer=executor.submit(()->{
                try(SSLSocket s=(SSLSocket)listener.accept()){
                    s.setSoTimeout(5000);s.startHandshake();
                    ExtendedSSLSession session=(ExtendedSSLSession)s.getSession();
                    List<SNIServerName> names=session.getRequestedServerNames();
                    boolean sni=names.stream().anyMatch(x->x instanceof SNIHostName&&
                            host.equals(((SNIHostName)x).getAsciiName()));
                    return s.getInputStream().read()==42&&sni;
                }catch(IOException e){return false;}
            });
            boolean success=false;
            try(Socket raw=new Socket("127.0.0.1",listener.getLocalPort());
                SSLSocket tls=(SSLSocket)clientFactory.createSocket(raw,host,listener.getLocalPort(),true)){
                tls.setSoTimeout(5000);
                if(target==null)TlsPolicy.handshake(tls,host);else TlsPolicy.handshake(tls,target);
                if(!version.equals(tls.getSession().getProtocol()))throw new AssertionError("TLS version");
                tls.getOutputStream().write(42);tls.getOutputStream().flush();
                success=true;
            }catch(SSLException e){if(expected)throw e;}
            boolean serverSawByte=peer.get(7,TimeUnit.SECONDS);
            if(success!=expected||serverSawByte!=expected)throw new AssertionError(label);
            tests++;
            System.out.println(label+": PASS");
        }finally{executor.shutdownNow();}
    }

    public static void main(String[] args)throws Exception{
        KeyStore keys=read(args[0]);
        SSLContext server=serverContext(keys);
        SSLSocketFactory trusted=trustedFixture(keys.getCertificate("fixture")).getSocketFactory();
        SSLSocketFactory system=(SSLSocketFactory)SSLSocketFactory.getDefault();
        scenario(server,trusted,"kws1.web.telegram.org","TLSv1.2",true,"trusted TLS 1.2 and matching hostname");
        scenario(server,trusted,"kws1.web.telegram.org","TLSv1.3",true,"trusted TLS 1.3 and matching hostname");
        scenario(server,trusted,"kws2.web.telegram.org","TLSv1.2",false,"trusted certificate but wrong hostname");
        scenario(server,system,"kws1.web.telegram.org","TLSv1.2",false,"untrusted certificate refused");
        String token="test_fixture_only_not_a_real_secret_123";
        ProxyConfig custom=new ProxyConfig("127.0.0.1",23456,"",ProxyConfig.Relay.WORKER,"relay.example.net",true,false,64,false,token);
        Routes.Target good=Routes.plan(custom,1,false).get(0);
        scenario(server,trusted,good.host,"TLSv1.2",true,"custom relay valid hostname",good);
        ProxyConfig wrong=new ProxyConfig("127.0.0.1",23456,"",ProxyConfig.Relay.WORKER,"wrong.example.net",true,false,64,false,token);
        Routes.Target bad=Routes.plan(wrong,1,false).get(0);
        scenario(server,trusted,bad.host,"TLSv1.2",false,"custom relay wrong hostname",bad);
        scenario(server,system,good.host,"TLSv1.2",false,"custom relay untrusted certificate",good);
        try(SSLSocket s=(SSLSocket)trusted.createSocket()){
            TlsPolicy.configure(s,"kws1.web.telegram.org");
            for(String p:s.getEnabledProtocols())
                if(!"TLSv1.2".equals(p)&&!"TLSv1.3".equals(p))throw new AssertionError("old TLS enabled");
            try{TlsPolicy.configure(s,"evil.invalid");throw new AssertionError("destination allowed");}
            catch(IOException expected){tests++;}
        }
        System.out.println("TlsSelfTest: PASS ("+tests+" scenarios)");
    }
}
