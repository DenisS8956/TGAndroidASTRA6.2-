package io.github.deniss8956.tgandroidastra.core;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** Minimal bounded RFC6455 binary stream. No redirects, extensions, or downgrade. */
final class WssChannel implements Closeable {
    static final int CONNECT_MS=10_000, READ_MS=120_000;
    private static final ScheduledThreadPoolExecutor DEADLINES=new ScheduledThreadPoolExecutor(1,r->{
        Thread t=new Thread(r,"astra-wss-deadline");t.setDaemon(true);return t;
    });
    static {DEADLINES.setRemoveOnCancelPolicy(true);}
    static final int MAX_FRAME=2*1024*1024, MAX_MESSAGE=8*1024*1024;
    private static final String GUID="258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private final SSLSocket socket;
    private final DataInputStream in;
    private final OutputStream out;
    private boolean fragmented;
    private long messageBytes;
    private volatile boolean closed;

    private WssChannel(SSLSocket socket,DataInputStream in,OutputStream out) {
        this.socket=socket; this.in=in; this.out=out;
    }

    static final class ConnectFailure extends IOException {
        private static final long serialVersionUID=1L;
        final String stage;
        final int httpStatus;
        ConnectFailure(String stage,int status,IOException cause){
            super(stage,cause);this.stage=stage;this.httpStatus=status;
        }
    }
    static final class UpgradeFailure extends IOException {
        private static final long serialVersionUID=1L;
        final int status;
        UpgradeFailure(int status){super("WebSocket upgrade refused");this.status=status;}
    }
    static WssChannel connect(Socket raw,Routes.Target target,InetAddress address) throws IOException {
        if (!Routes.publicAddress(address))throw new IOException("Destination rejected");
        String host=target.host;
        SSLSocket tls=null;
        boolean ok=false;
        String stage="TCP";
        // Per-read timeouts alone do not stop a peer trickling data indefinitely.
        AtomicBoolean finished=new AtomicBoolean();
        ScheduledFuture<?> deadline=DEADLINES.schedule(()->{
            if(finished.compareAndSet(false,true))try{raw.close();}catch(IOException ignored){}
        },15,TimeUnit.SECONDS);
        try {
            InetSocketAddress endpoint=new InetSocketAddress(address,Routes.PORT);
            raw.connect(endpoint,CONNECT_MS);
            raw.setSoTimeout(CONNECT_MS);
            raw.setTcpNoDelay(true);
            stage="TLS";
            SSLSocketFactory factory=(SSLSocketFactory)SSLSocketFactory.getDefault();
            tls=(SSLSocket)factory.createSocket(raw,host,Routes.PORT,true);
            tls.setSoTimeout(CONNECT_MS);
            TlsPolicy.handshake(tls,target);
            stage="WSS";
            byte[] nonce=new byte[16]; Obfuscation.RANDOM.nextBytes(nonce);
            String key=Base64.getEncoder().encodeToString(nonce);
            String request="GET "+target.path+" HTTP/1.1\r\nHost: "+host+
                    "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "+key+
                    "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n"+
                    (target.token.isEmpty()?"":"Authorization: Bearer "+target.token+"\r\n")+"\r\n";
            OutputStream out=new BufferedOutputStream(tls.getOutputStream());
            DataInputStream in=new DataInputStream(new BufferedInputStream(tls.getInputStream()));
            out.write(request.getBytes(StandardCharsets.US_ASCII)); out.flush();
            verifyUpgrade(in,key);
            tls.setSoTimeout(READ_MS);
            if(!finished.compareAndSet(false,true))throw new SocketTimeoutException("Connection deadline");
            ok=true;
            return new WssChannel(tls,in,out);
        } catch(IOException e){
            throw new ConnectFailure(stage,e instanceof UpgradeFailure?((UpgradeFailure)e).status:0,e);
        } finally {
            finished.set(true);deadline.cancel(false);
            if (!ok) {
                if (tls!=null) try { tls.close(); } catch(IOException ignored) {}
                try { raw.close(); } catch(IOException ignored) {}
            }
        }
    }

    static void verifyUpgrade(InputStream in,String key) throws IOException {
        int[] budget={16*1024};
        String status=line(in,budget);
        if (!status.matches("HTTP/1\\.1 101(?: [ -~]*)?")){
            int code=0;
            if(status.matches("HTTP/1\\.[01] [0-9]{3}(?: [ -~]*)?"))code=Integer.parseInt(status.substring(9,12));
            throw new UpgradeFailure(code);
        }
        Map<String,String> headers=new HashMap<>();
        for (int count=0;;count++) {
            if (count>64) throw new IOException("Too many headers");
            String l=line(in,budget);
            if (l.isEmpty()) break;
            int p=l.indexOf(':');
            if (p<=0) throw new IOException("Malformed header");
            String name=l.substring(0,p).toLowerCase(Locale.ROOT);
            if (!name.matches("[a-z0-9!#$%&'*+.^_`|~-]+"))
                throw new IOException("Malformed header name");
            String value=l.substring(p+1).trim();
            if (headers.put(name,value)!=null)
                throw new IOException("Duplicate upgrade header");
        }
        if (!token(headers.get("upgrade"),"websocket") ||
            !token(headers.get("connection"),"upgrade") ||
            (headers.containsKey("sec-websocket-protocol") &&
                !"binary".equals(headers.get("sec-websocket-protocol"))) ||
            headers.containsKey("sec-websocket-extensions"))
            throw new IOException("Upgrade negotiation rejected");
        String actual=headers.get("sec-websocket-accept");
        if (actual==null || !MessageDigest.isEqual(
            actual.getBytes(StandardCharsets.US_ASCII),
            expectedAccept(key).getBytes(StandardCharsets.US_ASCII)))
            throw new IOException("WebSocket accept mismatch");
    }

    static String expectedAccept(String key) throws IOException {
        try {
            byte[] b=MessageDigest.getInstance("SHA-1")
                    .digest((key+GUID).getBytes(StandardCharsets.US_ASCII));
            return Base64.getEncoder().encodeToString(b);
        } catch(NoSuchAlgorithmException e) { throw new IOException("Protocol unavailable",e); }
    }

    private static boolean token(String value,String token) {
        if (value==null) return false;
        for (String t:value.split(",")) if (token.equalsIgnoreCase(t.trim())) return true;
        return false;
    }

    private static String line(InputStream in,int[] budget) throws IOException {
        ByteArrayOutputStream b=new ByteArrayOutputStream();
        while (budget[0]-->0) {
            int c=in.read();
            if (c<0) throw new EOFException();
            if (c=='\r') {
                if (budget[0]--<=0 || in.read()!='\n') throw new IOException("Invalid line ending");
                return new String(b.toByteArray(),StandardCharsets.US_ASCII);
            }
            if (c<32 && c!='\t' || c>126 || b.size()>=4096)
                throw new IOException("Invalid header");
            b.write(c);
        }
        throw new IOException("Header limit exceeded");
    }

    static final class Frame {
        final boolean fin; final int opcode; final byte[] data;
        Frame(boolean fin,int opcode,byte[] data){this.fin=fin;this.opcode=opcode;this.data=data;}
    }

    static Frame readFrame(DataInputStream in) throws IOException {
        int a=in.readUnsignedByte(), b=in.readUnsignedByte();
        boolean fin=(a&128)!=0;
        int opcode=a&15;
        if ((a&112)!=0 || (b&128)!=0 ||
                !(opcode==0 || opcode==2 || opcode==8 || opcode==9 || opcode==10))
            throw new IOException("Unexpected WebSocket frame");
        long length=b&127;
        if (length==126) {
            length=in.readUnsignedShort();
            if (length<126) throw new IOException("Noncanonical length");
        } else if (length==127) {
            length=in.readLong();
            if (length<65536) throw new IOException("Noncanonical length");
        }
        if (length<0 || length>MAX_FRAME ||
                (opcode>=8 && (!fin || length>125)) ||
                (opcode==8 && length==1)) throw new IOException("Frame limit exceeded");
        byte[] data=new byte[(int)length]; in.readFully(data);
        return new Frame(fin,opcode,data);
    }

    byte[] readBinary() throws IOException {
        while (!closed) {
            Frame frame=readFrame(in);
            if (frame.opcode==8) { close(); return null; }
            if (frame.opcode==9) { writeFrame(10,frame.data); continue; }
            if (frame.opcode==10) continue;
            if ((frame.opcode==0)!=fragmented) throw new IOException("Invalid fragmentation");
            if (frame.opcode==2) messageBytes=0;
            messageBytes+=frame.data.length;
            if (messageBytes>MAX_MESSAGE) throw new IOException("Message limit exceeded");
            fragmented=!frame.fin;
            if (frame.fin) messageBytes=0;
            if (frame.data.length!=0) return frame.data;
        }
        return null;
    }

    void send(byte[] data) throws IOException { writeFrame(2,data); }

    private synchronized void writeFrame(int opcode,byte[] data) throws IOException {
        if (closed) throw new EOFException();
        if (data.length>MAX_FRAME || (opcode>=8 && data.length>125))
            throw new IOException("Outgoing frame limit exceeded");
        DataOutputStream d=new DataOutputStream(out);
        d.writeByte(0x80|opcode);
        if (data.length<126) d.writeByte(0x80|data.length);
        else if(data.length<=65535){d.writeByte(0xfe);d.writeShort(data.length);}
        else {d.writeByte(0xff);d.writeLong(data.length);}
        byte[] mask=new byte[4]; Obfuscation.RANDOM.nextBytes(mask);
        d.write(mask);
        byte[] buf=new byte[Math.min(16384,Math.max(1,data.length))];
        for(int p=0;p<data.length;) {
            int n=Math.min(buf.length,data.length-p);
            for(int i=0;i<n;i++) buf[i]=(byte)(data[p+i]^mask[(p+i)&3]);
            d.write(buf,0,n);p+=n;
        }
        d.flush();
    }
    @Override public void close() {
        closed=true;
        try { socket.close(); } catch(IOException ignored) {}
    }
}
