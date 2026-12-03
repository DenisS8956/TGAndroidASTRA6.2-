package io.github.deniss8956.tgandroidastra.core;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Bounded MTProto transport packet framing, adapted from Flowseal's MsgSplitter design.
 * The inner encrypted MTProto payload is opaque; only length bytes are interpreted.
 */
final class PacketFramer implements AutoCloseable {
    interface Sink { void send(byte[] data)throws IOException,GeneralSecurityException; }
    private final int tag;
    private final byte[] prefix=new byte[4];
    private byte[] packet;
    private int prefixSize,used;
    PacketFramer(byte tag){this.tag=tag&255;if(!Obfuscation.validTag(tag))throw new IllegalArgumentException();}
    void feed(byte[] data,Sink sink)throws IOException,GeneralSecurityException{
        int off=0;
        while(off<data.length){
            if(packet==null){
                int required=tag==0xef&&prefixSize>0&&((prefix[0]&127)!=127)?1:
                        tag==0xef&&prefixSize==0?1:4;
                int take=Math.min(required-prefixSize,data.length-off);
                System.arraycopy(data,off,prefix,prefixSize,take);prefixSize+=take;off+=take;
                if(tag==0xef&&prefixSize==1&&(prefix[0]&127)==127)required=4;
                if(prefixSize<required)continue;
                long body;
                if(tag==0xef){
                    body=(required==1?(prefix[0]&127):
                            ((prefix[1]&255)|((prefix[2]&255)<<8)|((prefix[3]&255)<<16)))*4L;
                }else{
                    body=((prefix[0]&255L)|((prefix[1]&255L)<<8)|((prefix[2]&255L)<<16)|((prefix[3]&127L)<<24));
                }
                if(body<=0||body+required>WssChannel.MAX_FRAME)throw new IOException("Transport packet length rejected");
                packet=new byte[(int)body+required];
                System.arraycopy(prefix,0,packet,0,required);used=required;prefixSize=0;
                Arrays.fill(prefix,(byte)0);
            }
            int n=Math.min(packet.length-used,data.length-off);
            System.arraycopy(data,off,packet,used,n);used+=n;off+=n;
            if(used==packet.length){
                byte[] complete=packet;packet=null;used=0;
                try{sink.send(complete);}finally{Arrays.fill(complete,(byte)0);}
            }
        }
    }
    @Override public void close(){Arrays.fill(prefix,(byte)0);if(packet!=null)Arrays.fill(packet,(byte)0);packet=null;prefixSize=used=0;}
}
