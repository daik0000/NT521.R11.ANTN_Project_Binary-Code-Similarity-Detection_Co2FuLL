#!/usr/bin/env bash
# Chạy lần lượt các LLM trên mẫu phân tầng của RQ4. Không truyền tham số = cả 4 model.
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")/../.."
PY="$HOME/miniconda3/envs/co2full-public/bin/python"
S=Experiment/scripts/rq4_stratified_llm.py
LOG=logs/rq4_stratified; mkdir -p "$LOG"
export OMP_NUM_THREADS=2 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
exec 9>"$LOG/.lock"; flock -n 9 || { echo "Đang có một lần chạy khác."; exit 1; }
[ $# -gt 0 ] || set -- qwen2.5-7b-8k qwen2.5-coder-14b-8k qwen2.5-14b-8k deepseek-r1-14b-16k
"$PY" "$S" prepare || exit 1
for m in "$@"; do
  echo "START $m $(date -Is)" | tee -a "$LOG/progress.log"
  if "$PY" -u "$S" run --model "$m" >>"$LOG/$m.log" 2>&1; then r=DONE; else r=FAILED; fi
  echo "$r $m $(date -Is)" | tee -a "$LOG/progress.log"
  ollama stop "$m" >/dev/null 2>&1 9>&- || true
done
"$PY" "$S" table | tee "$LOG/table.txt"
echo "ALL_FINISHED $(date -Is)" | tee -a "$LOG/progress.log"
