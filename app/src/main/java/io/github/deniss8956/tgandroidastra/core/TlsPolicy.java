package io.github.deniss8956.tgandroidastra.core;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/** Uses platform CA validation AND endpoint identification, without exceptions. */
final class TlsPolicy {
    static void configure(SSLSocket socket, String host) throws IOException {
        if (!Routes.allowedHost(host)) throw new IOException("Destination rejected");
        configureHost(socket,host);
    }
    private static void configureHost(SSLSocket socket,String host)throws IOException {
        if(!ProxyConfig.validDomain(host))throw new IOException("Destination rejected");
        List<String> supported=new ArrayList<>();
        for (String p:socket.getSupportedProtocols())
            if ("TLSv1.2".equals(p) || "TLSv1.3".equals(p)) supported.add(p);
        if (supported.isEmpty()) throw new IOException("No modern TLS");
        SSLParameters parameters=socket.getSSLParameters();
        parameters.setProtocols(supported.toArray(new String[0]));
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        parameters.setServerNames(Collections.singletonList(new SNIHostName(host)));
        socket.setSSLParameters(parameters);
        if (!"HTTPS".equals(socket.getSSLParameters().getEndpointIdentificationAlgorithm()))
            throw new IOException("Endpoint identification unavailable");
    }
    static void handshake(SSLSocket socket,String host) throws IOException {
        configure(socket,host);
        finish(socket);
    }
    static void handshake(SSLSocket socket,Routes.Target target)throws IOException {
        configureHost(socket,target.host);
        finish(socket);
    }
    private static void finish(SSLSocket socket)throws IOException {
        socket.startHandshake();
        String p=socket.getSession().getProtocol();
        if (!"TLSv1.2".equals(p) && !"TLSv1.3".equals(p))
            throw new IOException("TLS version rejected");
        socket.getSession().getPeerCertificates();
    }
    private TlsPolicy() {}
}
