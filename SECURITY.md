# Security policy

Alpha software. Do not use production or corporate accounts until independent review and live Android tests are complete.

- The application listens only on a user-configured IPv4 loopback address. It creates no VPN, root or exported service. Other apps can reach loopback; the 16-byte local secret is not full authenticated encryption.
- Settings and both local and optional Worker secrets are stored as a single AES-GCM record protected by Android Keystore, in the no-backup directory. The old local key may be migrated from the previous encrypted store. No default DC override, relay, or Worker token.
- Direct routes use fixed official Telegram DNS names. User-entered public IP overrides change only the connection address, never the TLS hostname. Optional user-owned CF or Worker WSS domains are explicit additional trusted destinations. The default profile contains no third-party relay.
- DNS answers are validated and connected by exact IP. TLS 1.2/1.3, platform trust, matching SNI and HTTPS endpoint identification are mandatory for every route. No user-added CA, custom trust managers, hostname exception, redirect, remote list, fronting, plain upstream, or insecure downgrade.
- Worker Authorization is sent only after successful TLS to the configured Worker, never to Telegram or CF custom domains; server sample uses a secret binding, fixed DC allowlist and HTTPS upstream, no raw TCP or arbitrary dst. The actual relay operator and configuration remain trusted; app TLS cannot prove an onward connection is encrypted. CF Flexible and legacy TCP Worker do not meet the external security model.
- The system-network mode respects Android's routing. Physical-network mode uses the platform's per-socket bind only after user selection; it must not silently fall back to another network on a binding failure. A different VPN's lockdown or per-app policy cannot be overridden by ASTRA.
- MTProto transport envelope is translated and framed; inner payload remains opaque. No access to account login, sessions, SMS, contacts, notifications from other apps, or file stores.
- Screenshots and manual clipboard copying are permitted. Clipboard is write-only from explicit user action; no polling. No secret, payload, exception string, domain or IP in diagnostic logs. Logs are bounded and memory-only, never auto-uploaded.
- Bounds on connections, queues, packets, frames, upgrade headers, idle time and replay tracking. Denial of service remains possible. Android OS, providers, trust store, TLS endpoint operators and build chain remain trusted.
- No native code or third-party runtime libraries. Build-tool transitives and reproducibility remain a release gate.

Required before stable release: Android 8–16 instrumentation and actual TLS negative tests, Telegram interoperability and VPN/network tests on devices, actual relay deployment review, packet capture, APK provenance and independent review, permanent owner-controlled signing and published checksums. No real signing keys or company network configurations in repository. Do not attach real secrets to public issues.
