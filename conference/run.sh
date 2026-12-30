#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# From a clean checkout, run npm ci --ignore-scripts --no-audit --no-fund first.
set -eu
cd "$(dirname "$0")/.."
export LC_ALL=C
out=output-conference
mkdir -p "$out"
case "$#" in
  0) node conference/plan.mjs "$out" ;;
  1) test "$1" = "--fetch" && node conference/plan.mjs "$out" --fetch || exit 1 ;;
  *) echo "usage: conference/run.sh [--fetch]" >&2; exit 2 ;;
esac
node conference/verify.mjs < "$out/input.tsv" > "$out/js.tsv"
(cd go && go run -mod=readonly ../conference/verify.go) < "$out/input.tsv" > "$out/go.tsv"
java conference/DefaultOnly.java < "$out/input.tsv" > "$out/jdk.tsv"
python3 conference/report.py "$out"
for name in plan js go jdk aliases join summary controls bounds; do
  diff -q "conference/results/$name.tsv" "$out/$name.tsv"
done
echo "All nine files match the published run."
