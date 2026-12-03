#!/usr/bin/env python3
"""Regression guard, not a proof of absence of malicious behavior."""
from pathlib import Path
import xml.etree.ElementTree as ET
import re
root=Path(__file__).resolve().parents[1]
src=root/'app/src/main'
ns='{http://schemas.android.com/apk/res/android}'
manifest=ET.parse(src/'AndroidManifest.xml').getroot()
perms={n.get(ns+'name') for n in manifest.findall('uses-permission')}
assert perms=={
    'android.permission.INTERNET',
    'android.permission.ACCESS_NETWORK_STATE',
    'android.permission.FOREGROUND_SERVICE',
    'android.permission.FOREGROUND_SERVICE_SPECIAL_USE',
    'android.permission.POST_NOTIFICATIONS'
}, perms
app=manifest.find('application')
assert app.get(ns+'allowBackup')=='false'
assert app.get(ns+'usesCleartextTraffic')=='false'
assert app.get(ns+'networkSecurityConfig')=='@xml/network_security_config'
assert not app.findall('receiver') and not app.findall('provider')
assert len(app.findall('service'))==1
assert app.find('service').get(ns+'exported')=='false'
assert len(app.findall('activity'))==2
assert [x.get(ns+'name') for x in app.findall('activity') if x.get(ns+'exported')=='true']==['.MainActivity']
assert next(x for x in app.findall('activity') if x.get(ns+'name')=='.SettingsActivity').get(ns+'exported')=='false'
network=ET.parse(src/'res/xml/network_security_config.xml').getroot()
assert network.find('base-config').get('cleartextTrafficPermitted')=='false'
assert [x.get('src') for x in network.iter('certificates')]==['system']
assert not list(network.iter('debug-overrides'))
assert not any(p.suffix in {'.so','.jar','.dex','.apk','.aar'} for p in src.rglob('*'))
forbidden=[r'X509TrustManager',r'HostnameVerifier',r'setDefaultSSLSocketFactory',
           r'DexClassLoader',r'PathClassLoader',r'Runtime\.getRuntime',r'ProcessBuilder',
           r'System\.load(?:Library)?\s*\(',r'WebView',r'getPrimaryClip',r'addPrimaryClipChangedListener',
           r'FLAG_SECURE',r'VpnService',r'bindProcessToNetwork',
           r'HttpURLConnection',r'java\.net\.URL\s*;',
           r'\bhttps?://',r'cloudflare-dns',r'raw\.githubusercontent',
           r'\bcert(?:ificate)?[_ ]?none\b']
for f in src.rglob('*.java'):
    text=f.read_text()
    text=re.sub(r'/\*.*?\*/','',text,flags=re.S)
    # Strip whole-line comments only; retain URI literals.
    text=re.sub(r'^\s*//.*$','',text,flags=re.M)
    for pattern in forbidden:
        assert not re.search(pattern,text,re.I), (str(f),pattern)
    if f.name not in {'WssChannel.java','ProxyServer.java','Dialer.java'}:
        assert not re.search(r'new\s+(?:ServerSocket|Socket)\s*\(',text),str(f)
base=src/'java/io/github/deniss8956/tgandroidastra/core'
tls=(base/'TlsPolicy.java').read_text()
assert 'setEndpointIdentificationAlgorithm("HTTPS")' in tls
assert 'socket.startHandshake()' in tls
wss=(base/'WssChannel.java').read_text()
assert 'SSLSocketFactory.getDefault()' in wss
assert wss.index('TlsPolicy.handshake(tls,target)')<wss.index('Authorization: Bearer')<wss.index('out.write(request')
assert 'expectedAccept(key)' in wss
assert 'new InetSocketAddress(address,Routes.PORT)' in wss
assert 'Routes.publicAddress(address)' in wss
assert 'Routes.destinations(cfg,target,network)' in (base/'Dialer.java').read_text()
assert 'network.prepare(raw)' in (base/'Dialer.java').read_text()
assert 'ProxyConfig.defaults()' in (base/'ProxyServer.java').read_text()
assert 'new ProxyConfig("127.0.0.1",DEFAULT_PORT,"",Relay.NONE,"",false,false,64,false)' in (base/'ProxyConfig.java').read_text()
assert 'PORT = 443' in (base/'Routes.java').read_text()
assert 'local.isLoopbackAddress()' in (base/'ProxyServer.java').read_text()
assert 'isLoopbackAddress()' in (base/'ProxyConfig.java').read_text()
assert 'setPrimaryClip(clip)' in (src/'java/io/github/deniss8956/tgandroidastra/MainActivity.java').read_text()
appcode=src/'java/io/github/deniss8956/tgandroidastra'
assert 'getNoBackupFilesDir()' in (appcode/'AppData.java').read_text()
assert '"astra/config"' in (appcode/'AppData.java').read_text()
assert 'AppData.settings(c)' in (appcode/'SettingsStore.java').read_text()
assert 'AppData.cleanLegacy(c)' in (appcode/'SettingsStore.java').read_text()
assert 'loadOrCreate' not in (appcode/'SecretStore.java').read_text()
for f in appcode.rglob('*.java'):
    assert not re.search(r'getExternalFilesDir|getExternalStorageDirectory|getCacheDir|getExternalCacheDir',f.read_text()),str(f)
gradle=(root/'app/build.gradle').read_text()
assert "applicationId 'io.github.deniss8956.tgandroidastra'" in gradle
assert int(re.search(r'versionCode\s+(\d+)',gradle).group(1))>=4
assert re.fullmatch(r'[0-9a-f]{64}',(root/'ci/release-cert.sha256').read_text().strip())
assert 'AES/GCM/NoPadding' in (src/'java/io/github/deniss8956/tgandroidastra/SettingsStore.java').read_text()
print("Policy regression guard: PASS")
