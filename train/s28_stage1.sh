#!/bin/bash
# Paper 4, phase 3, stage 1 on the GPU host (s28). Validation-only: tuning, seeds, cost benchmark, selection.
# NO test-set evaluation happens here. Run from paper4/train with the venv active:
#   source $HOME/dacl_env/bin/activate; cd ~/paper4/train
#   nohup bash s28_stage1.sh results 4 > stage1.log 2>&1 &
# Arguments: <root> <workers per GPU> [GPU list]. Requires the materialised caches in train/cache/ (built locally by
# "python p4data.py materialise xiiotid edge8 cic2025 edge8_noseq wustl" and uploaded; the split SHA-256 values
# printed by "p4data.py info" below must equal the ones printed locally).
set -eu
ROOT=${1:-results}; PER=${2:-4}; GPUS=${3:-}
export PYTHONHASHSEED=0 CUBLAS_WORKSPACE_CONFIG=:4096:8
mkdir -p "$ROOT"
check() {   # every job of the file must have finished (run.json present)
  n=$(tr -d '\r' < "$1" | grep . | awk '{print $6}' | while read -r d; do [ -f "$d/run.json" ] || echo x; done | wc -l)
  [ "$n" -eq 0 ] || { echo "$n runs of $1 did not finish (see <run>/train.log); re-run the runner"; exit 1; }
}
python - <<'EOF'
import torch, platform, sys
print("python", sys.version.split()[0], "torch", torch.__version__, "cuda", torch.cuda.is_available(),
      [torch.cuda.get_device_name(i) for i in range(torch.cuda.device_count())], platform.node())
EOF
python p4data.py info $(python -c "from p4data import DATASETS, ready; print(' '.join(k for k in DATASETS if ready(k)))")

# 1) tuning grid: 6 configurations x seed 0 on every ready main dataset
python make_jobs.py tune --root "$ROOT"
bash run_jobs.sh "$ROOT/jobs_tune.txt" "$PER" $GPUS; check "$ROOT/jobs_tune.txt"
python select_config.py --root "$ROOT"
# determinism check on the GPU host: re-train the chosen configuration of every model (xiiotid binary, seed 0) and
# compare the weights hash with the tuning run (reported; a mismatch is recorded, it does not stop the pipeline)
for m in cnn lstm bilstm cnn_bilstm transformer; do
  cfg=$(python -c "import json;print(json.load(open('$ROOT/config_choice.json'))['xiiotid']['binary']['$m']['cfg'])")
  [ -f "$ROOT/detcheck/$m/run.json" ] || python train_run.py --dataset xiiotid --task binary --model $m --cfg $cfg       --seed 0 --out "$ROOT/detcheck/$m" --threads 2 > "$ROOT/detcheck_$m.log" 2>&1
  python -c "
import json
a = json.load(open('$ROOT/runs/xiiotid/binary/$m/cfg$cfg/seed0/run.json'))
b = json.load(open('$ROOT/detcheck/$m/run.json'))
print('determinism $m', 'IDENTICAL' if a['hashes']['weights_sha256'] == b['hashes']['weights_sha256'] else 'DIFFERENT',
      'warnings:', a.get('determinism_warnings'))" | tee -a "$ROOT/determinism_check.txt"
done

# 2) seeds 1-4 of the chosen configuration (main); seeds 0-4 with the inherited configuration (sensitivity/robustness)
python make_jobs.py seeds --root "$ROOT"
bash run_jobs.sh "$ROOT/jobs_seeds.txt" "$PER" $GPUS; check "$ROOT/jobs_seeds.txt"

# 3) inference cost, alone on the host (nothing else of ours running); then the selection rule
python bench.py --root "$ROOT"
python select_model.py --root "$ROOT"

# 4) latency workload: selected architecture on WUSTL-IIoT-2021 (no detection claim)
python make_jobs.py workload --root "$ROOT"
bash run_jobs.sh "$ROOT/jobs_workload.txt" "$PER" $GPUS; check "$ROOT/jobs_workload.txt"
echo "STAGE1 DONE: freeze PROTOCOL_P4.md (hash + OpenTimestamps) before running s28_stage2.sh"
