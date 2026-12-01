#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CLI="${REPO_DIR}/.venv/bin/cutover-ops"
if [[ ! -x "$CLI" ]]; then
  CLI="cutover-ops"
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "Running cutover-ops demo in ${WORK_DIR}..."
"$CLI" init-plan --out "${WORK_DIR}/plan.json" --client "Acme Corp" --ticket "CHG-2026-0412"
"$CLI" record --plan "${WORK_DIR}/plan.json" --out "${WORK_DIR}/baseline.json"
"$CLI" verify \
  --plan "${WORK_DIR}/plan.json" \
  --baseline "${WORK_DIR}/baseline.json" \
  --md "${WORK_DIR}/signoff.md" \
  --json "${WORK_DIR}/result.json"

echo ""
echo "Generated files in ${WORK_DIR}:"
ls -lh "${WORK_DIR}"
