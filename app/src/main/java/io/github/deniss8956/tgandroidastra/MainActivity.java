package io.github.deniss8956.tgandroidastra;

import android.Manifest;
import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.*;
import android.view.*;
import android.widget.*;
import java.util.Arrays;
import java.util.Locale;
import io.github.deniss8956.tgandroidastra.core.ProxyServer;
import io.github.deniss8956.tgandroidastra.core.ProxyConfig;
import io.github.deniss8956.tgandroidastra.core.DiagnosticLog;

/** Native UI, no WebView, analytics, clipboard polling or external content. */
public final class MainActivity extends Activity {
    private static final int BG=0xff101820,CARD=0xff202d38,TEXT=0xfff0f5f8,
            MUTED=0xffadc0ce,GREEN=0xff73e2c0;
    private final Handler main=new Handler(Looper.getMainLooper());
    private TextView status,stats,networkStatus;
    private Button start,stop,apply,manual,test;
    private boolean launching,testing;

    @Override public void onCreate(Bundle saved){
        super.onCreate(saved);
        ScrollView scroll=new ScrollView(this);
        scroll.setFillViewport(true);scroll.setBackgroundColor(BG);
        LinearLayout root=new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int p=dp(22);root.setPadding(p,p,p,p);
        scroll.addView(root,new ScrollView.LayoutParams(-1,-2));
        if(Build.VERSION.SDK_INT>=30){
            scroll.setOnApplyWindowInsetsListener((v,insets)->{
                android.graphics.Insets a=insets.getInsets(
                        WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout());
                v.setPadding(a.left,a.top,a.right,a.bottom);return insets;
            });
        }else scroll.setFitsSystemWindows(true);
        setContentView(scroll);

        TextView tag=label("ASTRA  /  LOCAL TRANSPORT",12,GREEN,true);root.addView(tag);
        root.addView(label("TG android ASTRA",31,TEXT,true));
        addSpace(root,8);
        root.addView(label("Защищённый профиль · экспериментальная сборка",15,MUTED,false));
        addSpace(root,22);
        LinearLayout c=panel(root);
        status=label("Прокси остановлен",22,TEXT,true);c.addView(status);
        addSpace(c,10);
        stats=label("",15,MUTED,false);c.addView(stats);
        addSpace(c,10);
        networkStatus=label("",13,MUTED,false);c.addView(networkStatus);
        addSpace(root,18);
        start=button(root,"Запустить прокси",true,()->requestStart());
        stop=button(root,"Остановить",false,()->stopProxy());
        button(root,"Настройки сервера",false,()->startActivity(new Intent(this,SettingsActivity.class)));
        test=button(root,"Проверить подключение",false,this::chooseTest);
        button(root,"Журнал / скопировать диагностику",false,this::showLogs);
        addSpace(root,20);
        LinearLayout security=panel(root);
        security.addView(label("Политика подключения",19,TEXT,true));
        addSpace(security,8);
        security.addView(label("• TLS 1.2 / 1.3 и проверка имени сервера\n"+
                "• Telegram или явно заданный свой WSS-сервер\n"+
                "• Нет HTTP/TCP fallback и fronting\n"+
                "• Секрет защищён Android Keystore\n"+
                "• Без рекламы и телеметрии",15,MUTED,false));
        addSpace(root,18);
        apply=button(root,"Применить в Telegram",true,this::chooseTelegram);
        manual=button(root,"Показать настройки вручную",false,this::showManual);
        addSpace(root,18);
        root.addView(label("Прокси обрабатывает только подключённых к нему клиентов. Остальные приложения используют правила Android и действующего VPN.\n"+
                "Тестовая версия: подключение к реальному Telegram и Android TLS требуют испытаний.",14,MUTED,false));
        refresh.run();
    }

    private int dp(int n){return Math.round(n*getResources().getDisplayMetrics().density);}
    private TextView label(String t,int size,int color,boolean bold){
        TextView v=new TextView(this);v.setText(t);v.setTextSize(size);v.setTextColor(color);
        v.setLineSpacing(dp(2),1.0f);
        if(bold)v.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        return v;
    }
    private GradientDrawable shape(int color,int radius){
        GradientDrawable d=new GradientDrawable();d.setColor(color);d.setCornerRadius(dp(radius));return d;
    }
    private void addSpace(LinearLayout parent,int h){
        Space s=new Space(this);parent.addView(s,new LinearLayout.LayoutParams(1,dp(h)));
    }
    private LinearLayout panel(LinearLayout parent){
        LinearLayout p=new LinearLayout(this);p.setOrientation(LinearLayout.VERTICAL);
        p.setPadding(dp(18),dp(17),dp(18),dp(17));p.setBackground(shape(CARD,16));
        parent.addView(p,new LinearLayout.LayoutParams(-1,-2));return p;
    }
    private Button button(LinearLayout parent,String text,boolean primary,Runnable action){
        Button b=new Button(this);b.setText(text);b.setAllCaps(false);b.setTextSize(15);
        b.setTextColor(primary?BG:TEXT);b.setBackground(shape(primary?GREEN:CARD,12));
        b.setMinHeight(dp(52));b.setPadding(dp(10),dp(10),dp(10),dp(10));
        b.setOnClickListener(v->action.run());
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.bottomMargin=dp(8);
        parent.addView(b,lp);return b;
    }

    private void requestStart(){
        if(launching)return;
        launching=true;start.setEnabled(false);
        if(Build.VERSION.SDK_INT>=33&&checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                !=PackageManager.PERMISSION_GRANTED){
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},91);
        }else startProxy();
    }
    @Override public void onRequestPermissionsResult(int code,String[] p,int[] result){
        super.onRequestPermissionsResult(code,p,result);
        if(code==91)startProxy();
    }
    private void startProxy(){
        try{
            startForegroundService(new Intent(this,ProxyService.class).setAction(ProxyService.START));
        }catch(RuntimeException e){toast("Система отклонила запуск сервиса");}
        finally{launching=false;}
    }
    private void stopProxy(){
        stopService(new Intent(this,ProxyService.class));
    }

    private static String link(SettingsStore.Stored s){
        return "tg://proxy?server="+s.config.bindAddress+"&port="+s.config.port+"&secret=dd"+ProxyConfig.hex(s.secret);
    }
    private void chooseTelegram(){
        new AlertDialog.Builder(this).setTitle("Открыть Telegram")
                .setItems(new String[]{"Telegram (Google Play)","Telegram (официальный APK)"},
                        (d,i)->openTelegram(i==0?"org.telegram.messenger":"org.telegram.messenger.web"))
                .setNegativeButton("Отмена",null).show();
    }
    private void openTelegram(String packageName){
        try(SettingsStore.Stored s=ProxyService.connectionSettings()){
            if(s==null){toast("Сначала запустите прокси");return;}
            startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(link(s))).setPackage(packageName));
        }catch(ActivityNotFoundException|SecurityException e){toast("Клиент не найден. Используйте ручные настройки.");}
    }
    private void showManual(){
        try(SettingsStore.Stored s=ProxyService.connectionSettings()){
            if(s==null){toast("Сначала запустите прокси");return;}
            String url=link(s);
            String details="Сервер: "+s.config.bindAddress+"\nПорт: "+s.config.port+
                    "\nТип: MTProto\nSecret: dd"+ProxyConfig.hex(s.secret);
            new AlertDialog.Builder(this).setTitle("Локальный MTProto-прокси").setMessage(details)
                    .setNeutralButton("Копировать ссылку",(d,w)->copyText("Настройки прокси",url,true))
                    .setPositiveButton("Закрыть",null).show();
        }
    }
    private void copyText(String label,String text,boolean secret){
        // Only explicit user action; no clipboard reads, polling, or network access.
        android.content.ClipboardManager clipboard=getSystemService(android.content.ClipboardManager.class);
        if(clipboard==null)return;
        ClipData clip=ClipData.newPlainText(label,text);
        if(secret&&Build.VERSION.SDK_INT>=33){
            PersistableBundle extras=new PersistableBundle();
            extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE,true);
            clip.getDescription().setExtras(extras);
        }
        clipboard.setPrimaryClip(clip);toast("Скопировано");
    }
    private void showLogs(){
        String snapshot=DiagnosticLog.snapshot();
        TextView t=label(snapshot,13,TEXT,false);t.setTextIsSelectable(true);
        t.setPadding(dp(16),dp(10),dp(16),dp(10));
        ScrollView scroll=new ScrollView(this);scroll.addView(t);
        new AlertDialog.Builder(this).setTitle("Диагностика сети").setView(scroll)
                .setNeutralButton("Копировать",(d,w)->copyText("Диагностика ASTRA",snapshot,false))
                .setNegativeButton("Очистить",(d,w)->DiagnosticLog.clear())
                .setPositiveButton("Закрыть",null).show();
    }
    private void chooseTest(){
        if(testing)return;
        final int[] ids={1,2,3,4,5,203,4};
        new AlertDialog.Builder(this).setTitle("Тест WSS без данных аккаунта")
                .setItems(new String[]{"DC 1","DC 2","DC 3","DC 4","DC 5","DC 203","DC 4 — media"},
                        (d,i)->runProbe(ids[i],i==6))
                .setNegativeButton("Отмена",null).show();
    }
    private void runProbe(int dc,boolean media){
        if(testing)return;
        testing=true;test.setEnabled(false);
        toast("Проверка DNS, TCP, TLS и WSS. Результат в журнале.");
        new Thread(()->{
            boolean ok=false;
            try(SettingsStore.Stored settings=SettingsStore.load(getApplicationContext())){
                ok=ProxyServer.probe(settings.config,
                        AndroidNetworkAccess.provider(this,settings.config.directNetwork),dc,media);
            }catch(Exception e){DiagnosticLog.add("Тест: не удалось прочитать настройки");}
            final boolean success=ok;
            main.post(()->{
                testing=false;
                if(isFinishing()||isDestroyed())return;
                toast(success?"WSS доступен. MTProto не проверялся.":"WSS недоступен. Смотрите этап ошибки.");
                showLogs();
            });
        },"astra-probe").start();
    }
    private void toast(String message){Toast.makeText(this,message,Toast.LENGTH_SHORT).show();}
    private static String bytes(long n){return String.format(Locale.ROOT,"%.2f МиБ",n/1048576.0);}
    private final Runnable refresh=new Runnable(){
        @Override public void run(){
            ProxyService.State s=ProxyService.state();
            status.setText(s.text);
            stats.setText("Соединений: "+s.connections+
                    "\nПередано: "+bytes(s.up)+"  ·  Получено: "+bytes(s.down)+
                    "\nОтклонено инициализаций: "+s.rejected+
                    "\nОшибок TLS: "+s.tls+"  ·  Сетевых ошибок: "+s.errors+
                    (s.running?"\nЛокальный порт открыт; состояние Telegram проверяйте в клиенте.":""));
            networkStatus.setText(AndroidNetworkAccess.describe(MainActivity.this)+
                    (s.config==null?"":"\nПрокси: "+s.config.bindAddress+":"+s.config.port+
                    (s.config.directNetwork?" · выбор прямой сети":" · системный маршрут")));
            setEnabled(test,!testing);
            setEnabled(start,!s.running&&!s.starting&&!launching);
            setEnabled(stop,s.running||s.starting);
            setEnabled(apply,s.running);setEnabled(manual,s.running);
            main.postDelayed(this,700);
        }
    };
    private void setEnabled(Button b,boolean enabled){b.setEnabled(enabled);b.setAlpha(enabled?1f:0.45f);}
    @Override protected void onStart(){super.onStart();main.removeCallbacks(refresh);refresh.run();}
    @Override protected void onStop(){main.removeCallbacks(refresh);super.onStop();}
}
