#!/usr/bin/env bash
# Builds the pure Kotlin/JVM core and the test suite with kotlinc. No network access is needed.
# Usage: tools/build.sh [output_dir]
# Set KOTLINC to the kotlinc executable if it is not on the PATH.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-out}"
KOTLINC="${KOTLINC:-kotlinc}"
start=$(date +%s%N)
rm -rf "$OUT"
mkdir -p "$OUT"
mapfile -d '' MAIN_SOURCES < <(find src/main/kotlin -name '*.kt' -print0 | sort -z)
mapfile -d '' TEST_SOURCES < <(find src/test/kotlin -name '*.kt' -print0 | sort -z)
"$KOTLINC" -jvm-target 17 -include-runtime -d "$OUT/flight-recorder.jar" "${MAIN_SOURCES[@]}"
"$KOTLINC" -jvm-target 17 -cp "$OUT/flight-recorder.jar" -d "$OUT/tests" "${TEST_SOURCES[@]}"
end=$(date +%s%N)
echo "build_elapsed_ms: $(( (end - start) / 1000000 ))"
