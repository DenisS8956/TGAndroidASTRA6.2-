package io.github.deniss8956.tgandroidastra;

import android.app.*;
import android.content.*;
import android.os.*;
import io.github.deniss8956.tgandroidastra.core.ProxyServer;
import io.github.deniss8956.tgandroidastra.core.ProxyConfig;
import io.github.deniss8956.tgandroidastra.core.DiagnosticLog;
import java.net.BindException;
import java.util.Arrays;

/** Starts only after explicit user action; no boot receiver or exported binder. */
public final class ProxyService extends Service {
    static final String START="io.github.deniss8956.tgandroidastra.START";
    static final String STOP="io.github.deniss8956.tgandroidastra.STOP";
    private static final Object LOCK=new Object();
    private static final String CHANNEL="proxy";
    private static final int NOTICE=23;
    private static ProxyService current;
    private static String lastStatus="Прокси остановлен";
    private final Handler main=new Handler(Looper.getMainLooper());
    private boolean starting,stopping;
    private ProxyServer engine;
    private byte[] key;

    static final class State {
        final String text;
        final ProxyConfig config;
        final boolean starting,running;
        final int connections;
        final long up,down,rejected,tls,errors;
        State(String text,boolean starting,ProxyServer p){
            this.text=text;this.starting=starting;running=p!=null&&p.isRunning();
            config=p==null?null:p.configuration();
            connections=p==null?0:p.activeConnections();
            up=p==null?0:p.bytesUp();down=p==null?0:p.bytesDown();
            rejected=p==null?0:p.rejectedConnections();
            tls=p==null?0:p.tlsFailures();errors=p==null?0:p.networkFailures();
        }
    }

    static State state(){
        synchronized(LOCK){return new State(lastStatus,current!=null&&current.starting,
                current==null?null:current.engine);}
    }
    static SettingsStore.Stored connectionSettings(){
        synchronized(LOCK){
            if(current==null||current.engine==null||!current.engine.isRunning()||current.key==null)
                return null;
            return new SettingsStore.Stored(current.engine.configuration(),current.key);
        }
    }

    @Override public void onCreate(){
        super.onCreate();
        synchronized(LOCK){current=this;}
        NotificationManager nm=getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL,"Локальный прокси",
                NotificationManager.IMPORTANCE_LOW));
    }

    @Override public int onStartCommand(Intent intent,int flags,int startId){
        if(intent==null||STOP.equals(intent.getAction())){
            stopWith("Прокси остановлен");return START_NOT_STICKY;
        }
        if(!START.equals(intent.getAction())){
            stopWith("Запуск отклонён");return START_NOT_STICKY;
        }
        synchronized(LOCK){
            if(stopping||starting||engine!=null)return START_NOT_STICKY;
            starting=true;lastStatus="Запуск локального прокси…";
        }
        try{startForeground(NOTICE,notification("Подготовка защищённого транспорта"));}
        catch(RuntimeException e){stopWith("Не удалось запустить фоновый сервис");return START_NOT_STICKY;}
        new Thread(this::initialize,"astra-start").start();
        return START_NOT_STICKY;
    }

    private void initialize(){
        byte[] secret=null;ProxyServer p=null;
        boolean committed=false;
        try{
            try(SettingsStore.Stored s=SettingsStore.load(getApplicationContext())){
                secret=s.secret.clone();
                p=new ProxyServer(secret,s.config,AndroidNetworkAccess.provider(this,s.config.directNetwork));
            }
            synchronized(LOCK){
                if(current!=this||stopping)return;
                p.start();
                engine=p;key=secret;
                starting=false;lastStatus="Локальный прокси запущен";
                committed=true;
            }
            main.post(()->{
                synchronized(LOCK){if(current!=this||stopping)return;}
                getSystemService(NotificationManager.class).notify(NOTICE,
                        notification("WSS · проверка TLS обязательна"));
                main.postDelayed(monitor,1000);
            });
        }catch(Exception e){
            final String message=e instanceof BindException
                    ?"Выбранный порт уже занят. Измените порт в настройках."
                    :"Ошибка запуска или защищённого хранилища. Повторный запуск вручную.";
            DiagnosticLog.add("Ошибка запуска локального сервера");
            main.post(()->{
                synchronized(LOCK){if(current!=this||stopping)return;}
                stopWith(message);
            });
        }finally{
            if(!committed){if(p!=null)p.close();if(secret!=null)Arrays.fill(secret,(byte)0);}
        }
    }

    private final Runnable monitor=new Runnable(){
        @Override public void run(){
            boolean failed;
            synchronized(LOCK){
                if(current!=ProxyService.this||stopping)return;
                failed=engine==null||!engine.isRunning();
            }
            if(failed){stopWith("Локальный сервер остановлен из-за ошибки");return;}
            main.postDelayed(this,1000);
        }
    };

    private Notification notification(String description){
        Intent open=new Intent(this,MainActivity.class);
        PendingIntent show=PendingIntent.getActivity(this,0,open,
                PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
        Intent halt=new Intent(this,ProxyService.class).setAction(STOP);
        PendingIntent stop=PendingIntent.getService(this,1,halt,PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this,CHANNEL)
                .setSmallIcon(R.drawable.ic_service)
                .setContentTitle("TG android ASTRA").setContentText(description)
                .setContentIntent(show).setOnlyAlertOnce(true).setOngoing(true)
                .addAction(new Notification.Action.Builder(
                        android.R.drawable.ic_menu_close_clear_cancel,"Остановить",stop).build())
                .build();
    }

    private void stopWith(String reason){
        release(reason);
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }
    private void release(String reason){
        ProxyServer p;
        synchronized(LOCK){
            stopping=true;starting=false;
            p=engine;engine=null;
            if(key!=null){Arrays.fill(key,(byte)0);key=null;}
            if(current==this)lastStatus=reason;
        }
        main.removeCallbacksAndMessages(null);
        if(p!=null){p.close();DiagnosticLog.add("Локальный сервер остановлен");}
    }
    @Override public void onDestroy(){
        String reason;
        synchronized(LOCK){reason=stopping?lastStatus:"Прокси остановлен";}
        release(reason);
        synchronized(LOCK){if(current==this)current=null;}
        super.onDestroy();
    }
    @Override public IBinder onBind(Intent intent){return null;}
}
