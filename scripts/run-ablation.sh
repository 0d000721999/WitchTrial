#!/usr/bin/env bash
set -euo pipefail

# Paired ablation runner for E0 (baseline) through E3 (+skills, +mcp, +helper).
# Usage: ./scripts/run-ablation.sh [base_config] [output_root]

BASE_CFG="${1:-./configs/witchtrial.yaml}"
OUT_ROOT="${2:-./ablation-runs/$(date -u +%Y%m%dT%H%M%SZ)}"
ENGINE_BIN="${WITCHTRIAL_ENGINE_BIN:-./bin/witchtrial-engine}"

mkdir -p "$OUT_ROOT"

run_group() {
  local tag="$1"
  local ws="$OUT_ROOT/$tag"
  mkdir -p "$ws"
  echo "=== Running ablation group $tag (workspace=$ws) ==="
  "$ENGINE_BIN" --config "$BASE_CFG" --resume-dir "$ws" --experiment "$tag"
  if [[ -f "$ws/telemetry/summary.json" ]]; then
    echo "Summary ($tag):"
    cat "$ws/telemetry/summary.json"
    echo ""
  fi
}

for group in E0 E1 E2 E3; do
  run_group "$group"
done

echo "All ablation runs completed -> $OUT_ROOT"
