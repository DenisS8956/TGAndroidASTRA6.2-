package io.github.deniss8956.tgandroidastra;

import android.app.*;
import android.content.*;
import android.graphics.Color;
import android.os.*;
import android.text.InputType;
import android.view.*;
import android.widget.*;
import io.github.deniss8956.tgandroidastra.core.ProxyConfig;
import java.util.Arrays;

/** User-entered values stay on-device. Screenshots, selection and editing remain available. */
public final class SettingsActivity extends Activity {
    private static final int BG=0xff101820,TEXT=0xfff0f5f8,MUTED=0xffadc0ce;
    private LinearLayout root;
    private EditText bind,port,key,dc,domain,buffer,workerToken;
    private Button generateWorkerToken;
    private Spinner network,relay;
    private CheckBox relayOnly,verbose;
    private Button save;
    private boolean busy;
    private final Handler main=new Handler(Looper.getMainLooper());

    @Override public void onCreate(Bundle saved){
        super.onCreate(saved);
        ScrollView scroll=new ScrollView(this);
        scroll.setFillViewport(true);scroll.setBackgroundColor(BG);
        root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);
        int p=dp(20);root.setPadding(p,p,p,p);
        scroll.addView(root,new ScrollView.LayoutParams(-1,-2));
        if(Build.VERSION.SDK_INT>=30){
            scroll.setOnApplyWindowInsetsListener((v,insets)->{
                android.graphics.Insets a=insets.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout());
                v.setPadding(a.left,a.top,a.right,a.bottom);return insets;
            });
        }else scroll.setFitsSystemWindows(true);
        setContentView(scroll);
        title("Настройки",28);
        hint("TG android ASTRA · локальная конфигурация");
        section("Подключение MTProto");
        bind=field("Локальный IP (loopback)",false,InputType.TYPE_CLASS_TEXT);
        port=field("Порт",false,InputType.TYPE_CLASS_NUMBER);
        key=field("Ключ (32 hex, для Telegram используется префикс dd)",false,InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS|InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        key.setSaveEnabled(false);
        button("Сгенерировать новый ключ",()->{
            byte[] bytes=ProxyConfig.newSecret();
            try{key.setText(ProxyConfig.hex(bytes));}finally{Arrays.fill(bytes,(byte)0);}
        });
        CheckBox mask=check("Скрыть ключ на экране");
        mask.setOnCheckedChangeListener((b,checked)->{
            key.setTransformationMethod(checked?android.text.method.PasswordTransformationMethod.getInstance():null);
            key.setSelection(key.length());
        });
        hint("Ключ можно редактировать, выделять и копировать. Это не ключ аккаунта Telegram.");

        section("Дата-центры Telegram (DC → IP)");
        dc=field("По одному правилу номер:IPv4 на строку",true,InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_MULTI_LINE|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        dc.setMinLines(3);
        hint("Пустой список — официальный DNS. Ручной адрес заменяет DNS для указанного DC, но сертификат всё равно проверяется по имени Telegram.");

        section("Сеть и VPN");
        network=spinner(new String[]{"Системная сеть (настройки Android/VPN)","Wi-Fi / мобильная сеть напрямую"});
        hint("ASTRA не создаёт системный VPN. Прямой режим выбирает сеть только для собственных соединений, если это разрешено действующим VPN. Если Android запрещает — соединение не состоится.");

        section("Собственный WSS-ретранслятор");
        relay=spinner(new String[]{"Выключено — только Telegram","Cloudflare: свой базовый домен","Worker ASTRA: свой домен"});
        domain=field("DNS-имя своего домена",false,InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        relayOnly=check("Использовать только выбранный ретранслятор");
        workerToken=field("Отдельный токен Worker",false,InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS|InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        generateWorkerToken=button("Сгенерировать токен Worker",()->{
            byte[] token=new byte[32];new java.security.SecureRandom().nextBytes(token);
            try{workerToken.setText(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(token));}
            finally{Arrays.fill(token,(byte)0);}
        });
        hint("По умолчанию список пуст. CF: имя kws<DC>.<ваш домен>. Worker: контракт ASTRA WSS → WSS, не старый TCP Worker. TLS до указанного домена обязателен. За защиту следующего участка отвечает владелец сервера.");
        relay.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
            public void onItemSelected(AdapterView<?> p,View v,int pos,long id){
                domain.setEnabled(pos!=0);relayOnly.setEnabled(pos!=0);
                workerToken.setVisibility(pos==2?View.VISIBLE:View.GONE);
                generateWorkerToken.setVisibility(pos==2?View.VISIBLE:View.GONE);
            }
            public void onNothingSelected(AdapterView<?> p){}
        });

        section("Логи и производительность");
        buffer=field("Буфер чтения, КиБ (16–512)",false,InputType.TYPE_CLASS_NUMBER);
        verbose=check("Подробная диагностика");
        hint("Журнал хранится только в памяти. Без содержимого трафика, ключей и автоматической отправки.");

        save=button("Сохранить",this::save);
        button("Отмена",this::finish);
        hint("Изменения вступят в силу при следующем запуске прокси. Повторно примените настройки в Telegram после смены адреса, порта или ключа.");
        save.setEnabled(false);busy=true;
        new Thread(()->{
            try(SettingsStore.Stored s=SettingsStore.load(getApplicationContext())){
                ProxyConfig cfg=s.config;String secret=ProxyConfig.hex(s.secret);
                main.post(()->{if(!isFinishing()&&!isDestroyed()){fill(cfg,secret);busy=false;save.setEnabled(true);}});
            }catch(Exception e){main.post(()->{
                if(isFinishing()||isDestroyed())return;
                busy=false;
                new AlertDialog.Builder(this).setTitle("Не удалось прочитать настройки")
                        .setMessage("Можно явно сбросить их и создать новый локальный ключ.")
                        .setNegativeButton("Отмена",(d,w)->finish())
                        .setPositiveButton("Новые настройки",(d,w)->{
                            byte[] bytes=ProxyConfig.newSecret();
                            try{fill(ProxyConfig.defaults(),ProxyConfig.hex(bytes));}finally{Arrays.fill(bytes,(byte)0);}
                            save.setEnabled(true);
                        }).show();
            });}
        },"astra-settings-load").start();
    }
    private void fill(ProxyConfig c,String secret){
        bind.setText(c.bindAddress);port.setText(String.valueOf(c.port));key.setText(secret);
        dc.setText(c.dcRules);relay.setSelection(c.relay.ordinal());domain.setText(c.relayDomain);
        workerToken.setText(c.workerToken);
        relayOnly.setChecked(c.relayOnly);network.setSelection(c.directNetwork?1:0);
        buffer.setText(String.valueOf(c.bufferKiB));verbose.setChecked(c.verbose);
    }
    private void save(){
        if(busy)return;
        final ProxyConfig cfg;
        try{
            cfg=new ProxyConfig(bind.getText().toString(),Integer.parseInt(port.getText().toString().trim()),
                    dc.getText().toString(),ProxyConfig.Relay.values()[relay.getSelectedItemPosition()],
                    domain.getText().toString(),relayOnly.isChecked(),network.getSelectedItemPosition()==1,
                    Integer.parseInt(buffer.getText().toString().trim()),verbose.isChecked(),workerToken.getText().toString());
            byte[] validation=ProxyConfig.parseSecret(key.getText().toString());
            Arrays.fill(validation,(byte)0);
        }catch(NumberFormatException e){message("Введите корректные числовые значения порта и буфера.");return;}
        catch(IllegalArgumentException e){message(e.getMessage());return;}
        if(cfg.relay!=ProxyConfig.Relay.NONE){
            new AlertDialog.Builder(this).setTitle("Доверие к ретранслятору")
                    .setMessage("ASTRA проверит TLS до вашего домена. Он не может доказать безопасность соединения от вашего сервера до Telegram. Используйте только контролируемый или доверенный WSS → WSS сервер с проверкой TLS на обоих участках. Не используйте Flexible или прежний TCP Worker.")
                    .setNegativeButton("Отмена",null)
                    .setPositiveButton("Сохранить выбранный маршрут",(d,w)->persist(cfg)).show();
        }else persist(cfg);
    }
    private void persist(ProxyConfig cfg){
        if(busy)return;
        final byte[] secret;
        try{secret=ProxyConfig.parseSecret(key.getText().toString());}
        catch(IllegalArgumentException e){message(e.getMessage());return;}
        busy=true;save.setEnabled(false);
        new Thread(()->{
            boolean ok=false;
            try{SettingsStore.save(getApplicationContext(),cfg,secret);ok=true;}
            catch(Exception ignored){}
            finally{Arrays.fill(secret,(byte)0);}
            final boolean success=ok;
            main.post(()->{
                if(isFinishing()||isDestroyed())return;
                busy=false;save.setEnabled(true);
                if(success){
                    Toast.makeText(this,"Сохранено. Вступит в силу после перезапуска прокси.",Toast.LENGTH_LONG).show();
                    setResult(RESULT_OK);finish();
                }else message("Не удалось сохранить зашифрованную конфигурацию.");
            });
        },"astra-settings-save").start();
    }
    private void message(String text){new AlertDialog.Builder(this).setTitle("Настройки").setMessage(text).setPositiveButton("OK",null).show();}
    private int dp(int n){return Math.round(n*getResources().getDisplayMetrics().density);}
    private void title(String text,int size){
        TextView t=new TextView(this);t.setText(text);t.setTextSize(size);t.setTextColor(TEXT);t.setTypeface(null,android.graphics.Typeface.BOLD);
        root.addView(t);
    }
    private void section(String text){space(18);title(text,19);space(5);}
    private void space(int h){root.addView(new Space(this),new LinearLayout.LayoutParams(1,dp(h)));}
    private void hint(String text){TextView t=new TextView(this);t.setText(text);t.setTextSize(13);t.setTextColor(MUTED);root.addView(t);}
    private EditText field(String label,boolean multi,int type){
        hint(label);EditText e=new EditText(this);e.setTextColor(TEXT);e.setTextSize(16);e.setInputType(type);
        e.setSingleLine(!multi);e.setSaveEnabled(false);
        root.addView(e,new LinearLayout.LayoutParams(-1,-2));space(6);return e;
    }
    private Button button(String text,Runnable action){
        Button b=new Button(this);b.setText(text);b.setAllCaps(false);b.setOnClickListener(v->action.run());
        root.addView(b,new LinearLayout.LayoutParams(-1,-2));return b;
    }
    private CheckBox check(String text){CheckBox b=new CheckBox(this);b.setText(text);b.setTextColor(TEXT);root.addView(b);return b;}
    private Spinner spinner(String[] options){
        Spinner s=new Spinner(this);
        ArrayAdapter<String> a=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,options);
        a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        s.setAdapter(a);root.addView(s,new LinearLayout.LayoutParams(-1,dp(54)));return s;
    }
}
