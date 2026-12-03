# Test and release gates

The tests intentionally run against synthetic local data. They are not a live Telegram compatibility test.

1. Java core (JDK 17/21): independent AES-CTR fixture, stream continuity, signed DC mapping and allowed tags, wrong secret / invalid DC, replay guard including modified headers, strict host/DC allowlist and private/reserved IP rejection, HTTP upgrade verification, invalid and fragmented WebSocket frames, listener lifecycle and connection cap.
2. TLS (JDK 17/21): use a disposable locally generated certificate; valid chain + matching name pass TLS 1.2 and 1.3, wrong name fails even when issuer is trusted, untrusted certificate fails, unapproved destinations and old protocol versions are rejected.
3. Static regression checks: exact manifest permissions, backup restrictions, system CA config, prohibited code patterns, production network call sites, absence of native/DEX archives in source.
4. Android compile/lint and APK structure/permissions/signature check.
5. Still required on Android API 26, 30, 34, 36: test real Conscrypt/system-CA behavior with untrusted and wrong-name endpoints; ensure user CA injection is refused; exercise Keystore persistence, secret corruption and backup/transfer, lifecycle start/stop, interrupted network, mobile/Wi-Fi, sleep, notification and service restrictions. Use test devices/accounts.
6. Still required live: actual Telegram official client's MTProto handshake, media and text across DCs, re-connect, DNS and reviewed IP alternative, WSS subprotocol negotiation, certificate validity, packet capture proving no unexpected remote destination or plaintext remote transport. Verify no account secrets written or exported. The app deliberately refuses weaker fallback.
7. Still required supply chain: independently validate Gradle/AGP transitive artifact checksums and generate reviewed verification metadata, verify APK provenance and reproducibility, independent source review, owner-controlled release signing and fingerprint publication. Never use CI debug credentials for production.
