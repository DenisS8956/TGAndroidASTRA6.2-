# Optional user-operated WSS relay

This code is not deployed, and the Android app has no default relay or credentials.

The ASTRA Worker contract is GET /apiws?dc=N&media=0|1, with WebSocket binary subprotocol and an Authorization bearer token. Only the six fixed Telegram DC identifiers are supported. The incoming token is never forwarded to Telegram. No raw TCP, arbitrary dst, redirects, HTTP downgrade, or remote list is used.

The owner may deploy worker.mjs in their own Cloudflare Worker and configure ASTRA_ACCESS_TOKEN as a **secret binding**, not in source, environment files committed to Git, or public screenshots. Generate a separate token in the app, save it and configure the same value in the owner-controlled Worker. Do not reuse the MTProto local secret. Configure HTTPS, check the deployed code and disable logging of request credentials. The app validates the TLS certificate of the exact user-entered Worker domain; the next hop relies on the Cloudflare runtime's HTTPS validation. The owner must review actual deployed configuration, quota, access policy and network traces. No deployment or live Cloudflare interoperability test has been done.

The stock Flowseal Worker is NOT interchangeable: it accepts an arbitrary dst and opens raw TCP. The standard Flowseal CF Flexible origin configuration does not satisfy strict external TLS requirements. A user-configured CF reverse proxy must instead authenticate its HTTPS origin (Full strict and an origin hostname/certificate that match); a phone cannot attest that configuration. Only use your own or explicitly trusted relay.

Tests: node relay/worker.test.mjs (synthetic fetch, no network).
