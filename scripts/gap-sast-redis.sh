#!/usr/bin/env bash
# Scoped static analysis for Redis Enterprise checkout (plan Part B).
# Writes results under state/runtime/gap-sast-redis/. Requires semgrep and/or gosec when enabled.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHECKOUT="${ROOT}/state/checkouts/Redis-Enterprise"
OUT="${ROOT}/state/runtime/gap-sast-redis"
mkdir -p "${OUT}"

if [[ ! -d "${CHECKOUT}" ]]; then
  echo "Missing checkout: ${CHECKOUT}" >&2
  exit 1
fi

echo "Output directory: ${OUT}" | tee "${OUT}/run.log"

if command -v semgrep >/dev/null 2>&1; then
  echo "Running semgrep (Go security-audit) on cnm-go/pkg/app ..." | tee -a "${OUT}/run.log"
  semgrep scan --config=p/golang --config=p/security-audit \
    --json --max-memory 4000 \
    -o "${OUT}/semgrep-cnm-go.json" \
    "${CHECKOUT}/cnm-go/pkg/app" 2>>"${OUT}/semgrep-cnm-go.stderr" || true

  echo "Running semgrep on dmcproxy ..." | tee -a "${OUT}/run.log"
  semgrep scan --config=p/cpp \
    --json --max-memory 4000 \
    -o "${OUT}/semgrep-dmcproxy.json" \
    "${CHECKOUT}/dmcproxy" 2>>"${OUT}/semgrep-dmcproxy.stderr" || true
else
  echo "semgrep not installed; skip semgrep (brew install semgrep)" | tee -a "${OUT}/run.log"
fi

if command -v gosec >/dev/null 2>&1; then
  echo "Running gosec on cnm-go/pkg/app ..." | tee -a "${OUT}/run.log"
  (cd "${CHECKOUT}/cnm-go/pkg/app" && gosec -fmt json -out "${OUT}/gosec-cnm-go.json" ./...) 2>>"${OUT}/gosec.stderr" || true
else
  echo "gosec not installed; skip (go install github.com/securego/gosec/v2/cmd/gosec@latest)" | tee -a "${OUT}/run.log"
fi

echo "Done." | tee -a "${OUT}/run.log"
