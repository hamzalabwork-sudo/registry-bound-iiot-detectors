#!/bin/bash
# Job runner (paper 4, phase 3): bash run_jobs.sh <jobs file> <workers per GPU> [GPU list "0,1" | "cpu"]
# One line per run: <dataset> <task> <model> <cfg> <seed> <out dir> [extra train_run.py flags].
# Finished runs (out/run.json present) are skipped, so the runner can be re-started after an interruption.
# Jobs are pulled dynamically (xargs -P); job i goes to GPU i mod #GPUs. Thread counts, the hash seed and the cuBLAS
# workspace are fixed here as well as inside train_run.py, so that a run is reproducible from its seed on one host.
set -u
JOBS=$1; PER=${2:-4}
GPUS=${3:-$(nvidia-smi --query-gpu=index --format=csv,noheader 2>/dev/null | paste -sd, -)}
[ -z "$GPUS" ] && GPUS=cpu
export OMP_NUM_THREADS=2 MKL_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 NUMEXPR_NUM_THREADS=2
export PYTHONHASHSEED=0 CUBLAS_WORKSPACE_CONFIG=:4096:8
IFS=, read -ra G <<< "$GPUS"
NG=${#G[@]}; NW=$(( NG * PER ))
echo "jobs $(grep -c . "$JOBS")  gpus ${GPUS}  workers ${NW}  start $(date)"
export GPUS
tr -d '\r' < "$JOBS" | grep . | awk '{print NR-1, $0}' | xargs -P "$NW" -L 1 bash -c '
  i=$0; ds=$1; task=$2; model=$3; cfg=$4; seed=$5; out=$6; shift 6
  test -f "$out/run.json" && exit 0
  IFS=, read -ra G <<< "$GPUS"; g=${G[$(( i % ${#G[@]} ))]}
  mkdir -p "$out"
  if [ "$g" = cpu ]; then dev="--device cpu"; export CUDA_VISIBLE_DEVICES=""; else dev=""; export CUDA_VISIBLE_DEVICES=$g; fi
  python train_run.py --dataset "$ds" --task "$task" --model "$model" --cfg "$cfg" --seed "$seed" --out "$out" \
      --threads 2 $dev "$@" > "$out/train.log" 2>&1 || echo "FAILED $out"
'
echo "ALLDONE $(date)"
