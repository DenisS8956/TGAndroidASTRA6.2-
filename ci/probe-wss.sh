#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
find app/src/main/java/io/github/deniss8956/tgandroidastra/core -name '*.java' -print > "$work/sources"
printf '%s\n' tests/java/io/github/deniss8956/tgandroidastra/core/LiveWssProbe.java tests/java/io/github/deniss8956/tgandroidastra/core/LiveMtprotoProbe.java >> "$work/sources"
javac --release 8 -encoding UTF-8 -d "$work/classes" @"$work/sources"
timeout 90 java -cp "$work/classes" io.github.deniss8956.tgandroidastra.core.LiveWssProbe
timeout 45 java -cp "$work/classes" io.github.deniss8956.tgandroidastra.core.LiveMtprotoProbe
