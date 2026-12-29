#!/bin/sh
# Run from a clean unpacked copy. Only public, full and keri may use a network.
set -eu
cd "$(dirname "$0")"
mode=${1:-quick}
if [ "$mode" = keri ]; then
  out=${RESULT_DIR:-output-keri}
  mkdir -p "$out"
  sh keri/run-container.sh > "$out/classical.json"
  cmp results/classical.json "$out/classical.json"
  sh keri/run-container.sh --upstream-input > "$out/upstream-input.json"
  cmp results/upstream-input.json "$out/upstream-input.json"
  python3 tests/bridge.py "$out/classical.json" results/masks.tsv
  exit 0
fi
case "$mode" in
  quick|public|full|cached) ;;
  *) echo 'Usage: sh reproduce.sh [quick|public|full|cached|keri]' >&2; exit 2 ;;
esac
export RESULT_DIR=${RESULT_DIR:-"output-$mode"}
case "$mode" in
  quick) node run.mjs --migration ;;
  public) node run.mjs --fetch ;;
  full)
    if [ ! -d node_modules ]; then npm ci --no-audit --no-fund --ignore-scripts; fi
    (cd go && go mod download && go mod verify)
    node run.mjs --all --fetch ;;
  cached) node run.mjs --all ;;
esac
python3 tests/audit.py "$RESULT_DIR"
for name in masks.tsv weights.tsv schedules.tsv trace.json states.json; do
  cmp "results/$name" "$RESULT_DIR/$name"
done
python3 tests/bridge.py results/classical.json "$RESULT_DIR/masks.tsv"
if [ "$mode" != quick ]; then
  node --test tests/controls.mjs
  for name in coverage.tsv cells.tsv sensitivity.tsv adjacent.tsv leave-one-out.tsv selected51.tsv scope-full.tsv scope-empty.tsv scope-max.tsv scope-explicitEmpty.tsv scope-nonempty.tsv restricted-runner.tsv selection.json summary.json; do
    cmp "results/$name" "$RESULT_DIR/$name"
  done
fi
if [ "$mode" = full ] || [ "$mode" = cached ]; then
  cmp results/observations.tsv "$RESULT_DIR/observations.tsv"
fi
echo "Matched reference artifacts for $mode"
