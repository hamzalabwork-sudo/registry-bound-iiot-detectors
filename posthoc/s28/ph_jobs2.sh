#!/bin/bash
# POST HOC job runner (same pattern as the frozen train/run_jobs.sh): bash ph_jobs.sh <jobs file> <workers per GPU> [GPU list]
# job line: <dataset> <task> <model> <cfg> <seed> <perm seed or -1> <out dir> [--no-test]
set -u
JOBS=$1; PER=${2:-2}
GPUS=${3:-$(nvidia-smi --query-gpu=index --format=csv,noheader 2>/dev/null | paste -sd, -)}
export OMP_NUM_THREADS=2 MKL_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 NUMEXPR_NUM_THREADS=2
export PYTHONHASHSEED=0 CUBLAS_WORKSPACE_CONFIG=:4096:8
IFS=, read -ra G <<< "$GPUS"
NG=${#G[@]}; NW=$(( NG * PER ))
echo "jobs $(grep -c . "$JOBS")  gpus ${GPUS}  workers ${NW}  start $(date)"
export GPUS
tr -d '\r' < "$JOBS" | grep . | awk '{print NR-1, $0}' | xargs -P "$NW" -L 1 bash -c '
  i=$0; ds=$1; task=$2; model=$3; cfg=$4; seed=$5; perm=$6; out=$7; shift 7
  if [ "${1:-}" = "--no-test" ]; then test -f "$out/run.json" && exit 0; else test -f "$out/test_metrics.json" && exit 0; fi
  IFS=, read -ra G <<< "$GPUS"; g=${G[$(( i % ${#G[@]} ))]}
  mkdir -p "$out"; export CUDA_VISIBLE_DEVICES=$g
  python ph_run.py --dataset "$ds" --task "$task" --model "$model" --cfg "$cfg" --seed "$seed" --perm-seed "$perm" \
      --out "$out" --threads 2 "$@" > "$out/train.log" 2>&1 || echo "FAILED $out"
'
echo "ALLDONE $(date)"
