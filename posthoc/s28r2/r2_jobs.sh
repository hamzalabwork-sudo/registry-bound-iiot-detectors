#!/bin/bash
# POST HOC R2 job runner (same pattern as the frozen train/run_jobs.sh and posthoc/s28/ph_jobs.sh):
#   bash r2_jobs.sh <jobs file> <workers per GPU> [GPU list]
# job line: train <dataset> <task> <model> <cfg> <seed> <out dir>
#        or scoreall <key> <task> <model> <seed> <run dir>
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
  i=$0; mode=$1
  IFS=, read -ra G <<< "$GPUS"; g=${G[$(( i % ${#G[@]} ))]}
  export CUDA_VISIBLE_DEVICES=$g
  if [ "$mode" = "train" ]; then
    ds=$2; task=$3; model=$4; cfg=$5; seed=$6; out=$7
    test -f "$out/test_metrics.json" && exit 0
    mkdir -p "$out"
    python r2_run.py train --dataset "$ds" --task "$task" --model "$model" --cfg "$cfg" --seed "$seed" \
        --out "$out" --threads 2 > "$out/train.log" 2>&1 || echo "FAILED $out"
  else
    key=$2; task=$3; model=$4; seed=$5; run=$6
    mkdir -p logs
    python r2_run.py scoreall --key "$key" --task "$task" --model "$model" --seed "$seed" --run "$run" \
        --threads 2 > "logs/score_${key}_${task}_${model}_${seed}.log" 2>&1 || echo "FAILED score $key $task $model $seed"
  fi
'
echo "ALLDONE $(date)"
