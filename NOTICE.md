# Provenance and third-party material

- Transport-envelope design and bounded packet framing: Flowseal/tg-ws-proxy v1.12.0, MIT, https://github.com/Flowseal/tg-ws-proxy/tree/v1.12.0 (proxy/tg_ws_proxy.py, proxy/utils.py, proxy/config.py).
- Telegram protocol references: https://core.telegram.org/mtproto/mtproto-transports and https://core.telegram.org/mtproto/transports.
- Java implementation independently written for this project. No amurcanov source, libraries, dependencies, dynamic domain lists, secrets or update mechanism included.
- Optional ASTRA Worker is independently implemented using Cloudflare's documented HTTPS WebSocket API; the old raw TCP Worker is not copied. No deployment included.
- System Android/JDK cryptographic providers are trusted; this does not assert that they are free from vulnerabilities.
- Upstream MIT copyright and license are reproduced in LICENSE.

Copyright (c) 2026 Flowseal for upstream material. This project is not affiliated with Telegram or Flowseal.
