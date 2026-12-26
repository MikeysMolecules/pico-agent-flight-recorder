#!/usr/bin/env bash
# Builds, then runs the unit, secret scrubber and adversarial test suite.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${AFR_OUT:-out}"
JAVA="${JAVA:-java}"
tools/build.sh "$OUT"
start=$(date +%s%N)
set +e
"$JAVA" -cp "$OUT/flight-recorder.jar:$OUT/tests" com.isu.flightrecorder.TestMainKt fixtures
code=$?
set -e
end=$(date +%s%N)
echo "test_elapsed_ms: $(( (end - start) / 1000000 ))"
exit $code
