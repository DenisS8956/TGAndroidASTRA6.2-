#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
find app/src/main/java/io/github/deniss8956/tgandroidastra/core tests/java -name '*.java' -print > "$work/sources"
javac --release 8 -encoding UTF-8 -Xlint:all -d "$work/classes" @"$work/sources"
pkg=io.github.deniss8956.tgandroidastra.core
java -cp "$work/classes" "$pkg.CoreSelfTest"
# Disposable fixture key. Not a real server certificate, never included in the APK.
keytool -genkeypair -alias fixture -keyalg EC -groupname secp256r1 \
    -dname 'CN=kws1.web.telegram.org' -ext 'SAN=dns:kws1.web.telegram.org,dns:relay.example.net' \
    -validity 2 -storetype PKCS12 -keystore "$work/fixture.p12" \
    -storepass astra-test-only -keypass astra-test-only -noprompt
java -cp "$work/classes" "$pkg.TlsSelfTest" "$work/fixture.p12"
python3 ci/check-policy.py
node relay/worker.test.mjs
