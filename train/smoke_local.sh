#!/bin/bash
# DEVELOPMENT smoke test of the whole phase-3 pipeline on small per-class subsets, CPU only, 1 seed, few epochs.
# Its numbers are NOT results (tiny subsets, 3 epochs); it proves that every stage runs end to end, that the test
# split is only touched after selection, and that weights and manifests are byte-reproducible.
#   bash smoke_local.sh [root=dev/smoke] [workers=6]
set -eu
ROOT=${1:-dev/smoke}; W=${2:-6}
SMOKE=400,150,150
EXTRA="--smoke $SMOKE --max-epochs 3 --patience 2"
export PYTHONHASHSEED=0
mkdir -p "$ROOT"
python make_jobs.py tune --root "$ROOT" --datasets xiiotid,edge8,cic2025 --extra "$EXTRA"
bash run_jobs.sh "$ROOT/jobs_tune.txt" "$W" cpu
python select_config.py --root "$ROOT" --datasets xiiotid,edge8,cic2025
# seeds stage, restricted to seed 0 (sensitivity / robustness datasets with the inherited configuration)
python make_jobs.py seeds --root "$ROOT" --datasets edge8_noseq,xiiotid_random,cic2025_time --extra "$EXTRA" --out "$ROOT/jobs_seeds_all.txt"
awk '$5 == 0' "$ROOT/jobs_seeds_all.txt" > "$ROOT/jobs_seeds.txt"
bash run_jobs.sh "$ROOT/jobs_seeds.txt" "$W" cpu
python bench.py --root "$ROOT" --reps1 200 --reps256 20 --smoke $SMOKE
python select_model.py --root "$ROOT" --dev
python make_jobs.py workload --root "$ROOT" --extra "$EXTRA"
bash run_jobs.sh "$ROOT/jobs_workload.txt" "$W" cpu
python evaluate_test.py --root "$ROOT" --smoke $SMOKE
python export_artifact.py --root "$ROOT" --smoke $SMOKE
python verify_artifact.py --root "$ROOT" --reexport --smoke $SMOKE
# determinism: train two runs again from scratch and compare the weights hash
for m in cnn transformer; do
  cfg=$(python -c "import json;print(json.load(open('$ROOT/config_choice.json'))['xiiotid']['binary']['$m']['cfg'])")
  python train_run.py --dataset xiiotid --task binary --model $m --cfg $cfg --seed 0 --out "$ROOT/det/$m" --threads 2 \
      --device cpu $EXTRA > "$ROOT/det_$m.log" 2>&1
  python -c "
import json, sys
a = json.load(open('$ROOT/runs/xiiotid/binary/$m/cfg$cfg/seed0/run.json'))['hashes']['weights_sha256']
b = json.load(open('$ROOT/det/$m/run.json'))['hashes']['weights_sha256']
print('determinism $m', 'IDENTICAL' if a == b else 'DIFFERENT', a[:16], b[:16])"
done
python aggregate.py --root "$ROOT" --title "DEVELOPMENT SMOKE TEST (small subsets, 3 epochs, 1 seed) - NOT RESULTS"
python cross_dataset_check.py --out "$ROOT/cross_dataset.json"
echo SMOKE DONE
