# Security policy

This project is alpha software. Do not use it with a production or corporate Telegram account until live Android tests, independent code review and build provenance verification are complete.

## Runtime trust model
- Loopback IPv4 only, port 1443. The app does not open a VPN or require root.
- A 16-byte local secret is generated using SecureRandom and persisted encrypted with Android Keystore AES-GCM in the no-backup directory. This is not a Telegram account key.
- Only a small hardcoded set of Telegram WSS domains can be contacted; the reviewed Flowseal address for DC2/DC4 is an alternative with identical certificate and hostname checks. No third-party relay, DNS-over-HTTPS service, fetched configuration or redirects. DNS results are resolved once and filtered for public addresses before any socket is opened; SNI and endpoint identification still use the original hostname.
- System CA trust, TLS 1.2/1.3, explicit endpoint identification and matching SNI. No insecure modes or custom trust managers. TLS failure must not result in cleartext upstream traffic. Raw local TCP is necessary for MTProto proxy interoperability.
- MTProto transport obfuscation is translated; inner MTProto bytes are treated as opaque. The app does not implement Telegram login, account-key derivation or message storage.
- No analytics, update installer, boot receiver, external service binder, clipboard access, native libraries or third-party runtime dependencies. An optional explicit Telegram intent shares only local proxy settings.
- Bounds on connections, executor queues, WebSocket frames, handshake headers, replay tracking (key/IV material rather than mutable header bytes) and idle time. These do not make denial of service impossible. Any app on the phone may connect to loopback; the MTProto transport secret is not full authenticated encryption.
- Android OS, system trust store, cryptographic provider, official client, build tools and supply chain remain trusted components. User-installed roots are excluded by Network Security Config; compromised system roots, OS/root access and vulnerable devices remain outside this guarantee.

## Release gate
A development build is not a security certification. Required before stable release: platform TLS negative tests, Android 8–16 compatibility, real Telegram interoperability, independent review, package/signature verification, captured egress, dependency verification metadata, reproducibility assessment, signing with owner's protected key, and published SHA-256. Do not embed a signing key in repository or CI.

Report suspected issues privately to the repository owner via GitHub private vulnerability reporting if enabled. Do not post account credentials, proxy secrets or private session files in public issues.
