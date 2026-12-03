#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ANDROID_HOME:?Set ANDROID_HOME to the official Android SDK}"
bash ci/test-core.sh
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
url=https://services.gradle.org/distributions/gradle-8.13-bin.zip
sha=20f1b1176237254a6fc204d8434196fa11a4cfb387567519c61556e8710aed78
curl --fail --location --silent --show-error --retry 2 --proto '=https' --proto-redir '=https' \
    --tlsv1.2 "$url" -o "$work/gradle.zip"
printf '%s  %s\n' "$sha" "$work/gradle.zip" | sha256sum --check
unzip -q "$work/gradle.zip" -d "$work"
export GRADLE_USER_HOME="$work/gradle-home"
gradle="$work/gradle-8.13/bin/gradle"
"$gradle" --no-daemon --console=plain :app:lintRelease :app:assembleRelease :app:assembleDebug
mkdir -p artifacts
"$gradle" --no-daemon --console=plain :app:dependencies --configuration releaseRuntimeClasspath \
    > artifacts/runtime-dependencies.txt
cp app/build/outputs/apk/release/app-release-unsigned.apk artifacts/ASTRA-alpha01-unsigned.apk
cp app/build/outputs/apk/debug/app-debug.apk artifacts/ASTRA-alpha01-TEST-debug.apk
tools="$ANDROID_HOME/build-tools/36.0.0"
"$tools/apksigner" verify --verbose --print-certs artifacts/ASTRA-alpha01-TEST-debug.apk \
    > artifacts/test-signature.txt
"$tools/aapt" dump permissions artifacts/ASTRA-alpha01-unsigned.apk > artifacts/permissions.txt
"$tools/aapt" dump badging artifacts/ASTRA-alpha01-unsigned.apk > artifacts/badging.txt
python3 ci/check-apk.py artifacts/ASTRA-alpha01-unsigned.apk artifacts/ASTRA-alpha01-TEST-debug.apk
(cd artifacts; sha256sum *.apk > SHA256SUMS)
