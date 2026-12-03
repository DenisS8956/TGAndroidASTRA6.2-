package io.github.deniss8956.tgandroidastra.core;

import java.util.*;
import java.text.SimpleDateFormat;

/** Bounded, in-memory diagnostics. Never store payload, credentials, DNS answers or exceptions. */
public final class DiagnosticLog {
    private static final ArrayDeque<String> lines=new ArrayDeque<>();
    private static final int MAX=120;
    public static synchronized void add(String event){
        // Call sites pass only fixed labels, numeric counters and validated protocol enums.
        String time=new SimpleDateFormat("HH:mm:ss",Locale.ROOT).format(new Date());
        if(lines.size()==MAX)lines.removeFirst();
        lines.addLast(time+"  "+event);
    }
    public static synchronized String snapshot(){
        if(lines.isEmpty())return "Журнал пока пуст.";
        StringBuilder s=new StringBuilder();
        for(String line:lines)s.append(line).append('\n');
        return s.toString();
    }
    public static synchronized void clear(){lines.clear();}
    private DiagnosticLog(){}
}
