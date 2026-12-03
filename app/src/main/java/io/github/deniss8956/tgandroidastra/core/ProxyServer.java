package io.github.deniss8956.tgandroidastra.core;

import java.io.*;
import java.net.*;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import javax.net.ssl.SSLException;

/** Bounded, single-use local proxy. Never accepts an arbitrary remote address. */
public final class ProxyServer implements AutoCloseable {
    public static final int PORT=ProxyConfig.DEFAULT_PORT;
    private final ProxyConfig config;
    private final NetworkAccess.Provider network;
    private static final int LIMIT=12, HANDSHAKE_MS=10_000, IDLE_MS=150_000;
    private final byte[] secret;
    private final AtomicBoolean running=new AtomicBoolean();
    private final Semaphore slots=new Semaphore(LIMIT);
    private final Set<Session> active=ConcurrentHashMap.newKeySet();
    private final ExecutorService workers=boundedExecutor();
    private final ExecutorService receivers=boundedExecutor();
    private final ScheduledExecutorService watchdog=Executors.newSingleThreadScheduledExecutor();
    private final ReplayGuard replay=new ReplayGuard();
    private final AtomicLong uploaded=new AtomicLong(), downloaded=new AtomicLong(),
            rejected=new AtomicLong(), tlsErrors=new AtomicLong(), failures=new AtomicLong();
    private volatile ServerSocket listener;
    private volatile boolean disposed;

    private static ExecutorService boundedExecutor(){
        return new ThreadPoolExecutor(LIMIT,LIMIT,0L,TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<Runnable>(LIMIT),new ThreadPoolExecutor.AbortPolicy());
    }

    public ProxyServer(byte[] secret){this(secret,ProxyConfig.defaults(),()->NetworkAccess.SYSTEM);}
    public ProxyServer(byte[] secret,ProxyConfig config,NetworkAccess.Provider network) {
        this.config=Objects.requireNonNull(config);this.network=Objects.requireNonNull(network);
        if(secret.length!=16) throw new IllegalArgumentException("Expected 16-byte secret");
        int bits=0; for(byte b:secret)bits|=b;
        if(bits==0) throw new IllegalArgumentException("Zero secret forbidden");
        this.secret=secret.clone();
    }
    public synchronized void start() throws IOException {
        if(disposed || running.get()) throw new IllegalStateException("Single-use instance");
        ServerSocket server=new ServerSocket();
        try {
            server.setReuseAddress(true);
            InetAddress local=InetAddress.getByName(config.bindAddress);
            if(!local.isLoopbackAddress())throw new IOException("Non-loopback listener refused");
            server.bind(new InetSocketAddress(local,config.port),32);
        } catch(IOException e) { closeSocket(server); close(); throw e; }
        listener=server;
        running.set(true);
        watchdog.scheduleAtFixedRate(this::expire,5,5,TimeUnit.SECONDS);
        Thread acceptor=new Thread(this::acceptLoop,"astra-loopback");
        acceptor.start();
        DiagnosticLog.add("Локальный сервер запущен");
    }
    public ProxyConfig configuration(){return config;}
    public static boolean probe(ProxyConfig config,NetworkAccess.Provider provider,int dc,boolean media){
        DiagnosticLog.add("Тест DC"+dc+" · без данных Telegram");
        try(WssChannel ws=Dialer.open(config,dc,media,provider,s->true,DiagnosticLog::add,t->{})){
            DiagnosticLog.add("Тест: WSS установлен, MTProto не проверялся");return true;
        }catch(IOException|RuntimeException e){DiagnosticLog.add("Тест: ни один настроенный WSS не доступен");return false;}
    }

    private void acceptLoop() {
        try {
            while(running.get()) {
                Socket local=listener.accept();
                if(!running.get() || !local.getInetAddress().isLoopbackAddress() || !slots.tryAcquire()) {
                    closeSocket(local); continue;
                }
                Session session=new Session(local);
                active.add(session);
                try { workers.execute(session); }
                catch(RejectedExecutionException e){ session.close();active.remove(session);slots.release(); }
            }
        } catch(IOException e) { if(running.get()){failures.incrementAndGet();close();} }
    }

    private void expire() {
        long now=System.nanoTime();
        for(Session s:active)
            if(now-s.progress.get()>TimeUnit.MILLISECONDS.toNanos(IDLE_MS)) s.close();
    }

    public boolean isRunning(){return running.get();}
    public int activeConnections(){return active.size();}
    public long bytesUp(){return uploaded.get();}
    public long bytesDown(){return downloaded.get();}
    public long rejectedConnections(){return rejected.get();}
    public long tlsFailures(){return tlsErrors.get();}
    public long networkFailures(){return failures.get();}

    @Override public synchronized void close() {
        if(disposed)return;
        disposed=true;
        running.set(false);
        closeSocket(listener);
        for(Session s:active)s.close();
        workers.shutdownNow();receivers.shutdownNow();watchdog.shutdownNow();
        Arrays.fill(secret,(byte)0);
        replay.clear();
    }

    private static void closeSocket(Closeable c) {
        if(c!=null)try{c.close();}catch(IOException ignored){}
    }

    private final class Session implements Runnable {
        final Socket local;
        final AtomicLong progress=new AtomicLong(System.nanoTime());
        private Socket remote;
        private boolean closed;
        Session(Socket local){this.local=local;}
        synchronized boolean attach(Socket next) {
            if(closed || !running.get()){closeSocket(next);return false;}
            closeSocket(remote);remote=next;return true;
        }
        synchronized void close() {
            if(closed)return;
            closed=true;closeSocket(local);closeSocket(remote);
        }
        void touch(){progress.set(System.nanoTime());}

        private WssChannel open(Obfuscation.Client client) throws IOException {
            WssChannel ws=Dialer.open(config,client.dc,client.media,network,this::attach,
                    DiagnosticLog::add,t->{if(t)tlsErrors.incrementAndGet();});
            touch();return ws;
        }

        @Override public void run() {
            byte[] header=new byte[Obfuscation.INIT], key=null;
            Future<?> receiver=null;
            WssChannel channel=null;
            try {
                local.setSoTimeout(HANDSHAKE_MS);local.setTcpNoDelay(true);
                DataInputStream in=new DataInputStream(new BufferedInputStream(local.getInputStream()));
                OutputStream out=new BufferedOutputStream(local.getOutputStream());
                in.readFully(header);
                synchronized(ProxyServer.this){
                    if(!running.get())return;
                    key=secret.clone();
                }
                Obfuscation.Client client;
                try {
                    client=Obfuscation.accept(header,key);
                    if(!replay.admit(header)) throw new GeneralSecurityException("Replay");
                } catch(GeneralSecurityException e){rejected.incrementAndGet();if(config.verbose)DiagnosticLog.add("Локальная инициализация отклонена");return;}
                finally {Arrays.fill(key,(byte)0);key=null;Arrays.fill(header,(byte)0);}
                touch();
                Obfuscation.Relay relay=Obfuscation.relay(client);
                channel=open(client);
                final WssChannel ws=channel;
                try{ws.send(relay.header);}finally{Arrays.fill(relay.header,(byte)0);}
                local.setSoTimeout(WssChannel.READ_MS);
                receiver=receivers.submit(()->{
                    try {
                        byte[] packet;
                        while(running.get() && (packet=ws.readBinary())!=null) {
                            byte[] plain=Obfuscation.transform(relay.fromServer,packet,0,packet.length);
                            byte[] encoded=null;
                            try {
                                encoded=Obfuscation.transform(client.toClient,plain,0,plain.length);
                                out.write(encoded);out.flush();downloaded.addAndGet(encoded.length);touch();
                            } finally {
                                Arrays.fill(plain,(byte)0);
                                if(encoded!=null)Arrays.fill(encoded,(byte)0);
                            }
                        }
                    } catch(IOException|GeneralSecurityException ignored) {
                        if(config.verbose&&running.get())DiagnosticLog.add("Входящий поток завершён");
                    }finally{close();ws.close();}
                });
                byte[] buf=new byte[config.bufferKiB*1024];
                try(PacketFramer framer=new PacketFramer(client.tag)) {
                    int n;
                    while(running.get() && (n=in.read(buf))!=-1) {
                        if(n==0)continue;
                        byte[] plain=Obfuscation.transform(client.fromClient,buf,0,n);
                        try{
                            framer.feed(plain,packet->{
                                byte[] encoded=Obfuscation.transform(relay.toServer,packet,0,packet.length);
                                try{ws.send(encoded);uploaded.addAndGet(encoded.length);touch();}
                                finally{Arrays.fill(encoded,(byte)0);}
                            });
                        }finally{Arrays.fill(plain,(byte)0);}
                    }
                }finally{Arrays.fill(buf,(byte)0);}
            } catch(IOException|GeneralSecurityException|RejectedExecutionException e) {
                if(running.get()){failures.incrementAndGet();if(config.verbose)DiagnosticLog.add("Сессия завершена с сетевой ошибкой");}
            } finally {
                Arrays.fill(header,(byte)0);if(key!=null)Arrays.fill(key,(byte)0);
                close(); if(channel!=null)channel.close();
                if(receiver!=null) {
                    try{receiver.get(5,TimeUnit.SECONDS);}
                    catch(InterruptedException e){Thread.currentThread().interrupt();}
                    catch(ExecutionException|TimeoutException|CancellationException ignored){receiver.cancel(true);}
                }
                active.remove(this);slots.release();
            }
        }
    }

    static final class ReplayGuard {
        private final LinkedHashMap<String,Long> seen=new LinkedHashMap<>();
        private static final long TTL=TimeUnit.MINUTES.toNanos(5);
        synchronized boolean admit(byte[] init)throws GeneralSecurityException {
            long now=System.nanoTime();
            Iterator<Map.Entry<String,Long>> i=seen.entrySet().iterator();
            while(i.hasNext()){if(now-i.next().getValue()>TTL)i.remove();else break;}
            if(init.length!=Obfuscation.INIT)return false;
            // Bind replay tracking to the transport key and IV, not mutable header tail.
            MessageDigest hash=MessageDigest.getInstance("SHA-256");
            hash.update(init,8,48);
            String id=Base64.getEncoder().encodeToString(hash.digest());
            if(seen.containsKey(id)||seen.size()>=2048)return false;
            seen.put(id,now);return true;
        }
        synchronized void clear(){seen.clear();}
    }
}
