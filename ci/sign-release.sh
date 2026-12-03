#!/usr/bin/env bash
# Owner-controlled release signing; never generates or downloads a private key.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
: "${ASTRA_KEYSTORE:?Path to existing encrypted owner PKCS12}"
: "${ASTRA_STORE_PASSWORD:?Provide password via environment, not command line}"
: "${ASTRA_APKSIGNER_JAR:=${ANDROID_HOME:-}/build-tools/36.0.0/lib/apksigner.jar}"
[[ $# == 2 ]] || { echo "Usage: bash ci/sign-release.sh unsigned.apk signed.apk" >&2; exit 2; }
input="$1"
output="$2"
[[ -f "$input" && -f "$ASTRA_KEYSTORE" && -f "$ASTRA_APKSIGNER_JAR" && ! -e "$output" ]] || {
    echo 'Missing input, signing tools or existing output; refusing.' >&2; exit 2;
}
expected="$(tr -d '[:space:]' < "$root/ci/release-cert.sha256")"
[[ "$expected" =~ ^[0-9a-f]{64}$ ]] || exit 2
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# Reject a wrong key before signing.
keytool -exportcert -alias astra-release -keystore "$ASTRA_KEYSTORE" -storetype PKCS12 \
    -storepass:env ASTRA_STORE_PASSWORD -file "$work/cert.der" >/dev/null
actual="$(sha256sum "$work/cert.der" | cut -d' ' -f1)"
[[ "$actual" == "$expected" ]] || { echo 'Signing certificate mismatch. Do not generate a replacement key.' >&2; exit 3; }
java -jar "$ASTRA_APKSIGNER_JAR" sign --ks "$ASTRA_KEYSTORE" --ks-type PKCS12 \
    --ks-key-alias astra-release --ks-pass env:ASTRA_STORE_PASSWORD --key-pass env:ASTRA_STORE_PASSWORD \
    --min-sdk-version 26 --v1-signing-enabled false --v2-signing-enabled true \
    --v3-signing-enabled true --v4-signing-enabled false --out "$work/signed.apk" "$input"
java -jar "$ASTRA_APKSIGNER_JAR" verify --min-sdk-version 26 --verbose --print-certs \
    "$work/signed.apk" > "$work/verification.txt"
grep -Fx 'Verified using v2 scheme (APK Signature Scheme v2): true' "$work/verification.txt"
grep -Fx "Signer #1 certificate SHA-256 digest: $expected" "$work/verification.txt"
grep -Fx 'Number of signers: 1' "$work/verification.txt"
mv "$work/signed.apk" "$output"
cp "$work/verification.txt" "$output.signature.txt"
sha256sum "$output" > "$output.sha256"
echo 'Verified permanent signer. No replacement signing key was created.'
