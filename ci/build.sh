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
"$gradle" --no-daemon --console=plain :app:lintRelease :app:assembleRelease
mkdir -p artifacts
"$gradle" --no-daemon --console=plain :app:dependencies --configuration releaseRuntimeClasspath \
    > artifacts/runtime-dependencies.txt
cp app/build/outputs/apk/release/app-release-unsigned.apk artifacts/ASTRA-unsigned.apk
tools="$ANDROID_HOME/build-tools/36.0.0"
"$tools/aapt" dump permissions artifacts/ASTRA-unsigned.apk > artifacts/permissions.txt
"$tools/aapt" dump badging artifacts/ASTRA-unsigned.apk > artifacts/badging.txt
"$tools/zipalign" -c -P 16 4 artifacts/ASTRA-unsigned.apk
python3 ci/check-release.py artifacts/badging.txt 4
python3 ci/check-apk.py artifacts/ASTRA-unsigned.apk
(cd artifacts; sha256sum *.apk > SHA256SUMS)
# Export the official SDK signing CLI only as a separate, temporary CI artifact.
mkdir -p signing-tools
cp "$tools/lib/apksigner.jar" signing-tools/apksigner.jar
(cd signing-tools; sha256sum apksigner.jar > SHA256SUMS)
