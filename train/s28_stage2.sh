#!/bin/bash
# Paper 4, phase 3, stage 2: the ONLY step that touches the test split. Run after stage 1 and after PROTOCOL_P4.md
# has been frozen (status FROZEN, hash recorded, OpenTimestamps proof). Test evaluation runs on CPU.
#   nohup bash s28_stage2.sh results > stage2.log 2>&1 &
set -eu
ROOT=${1:-results}
export PYTHONHASHSEED=0 CUBLAS_WORKSPACE_CONFIG=:4096:8
test -f "$ROOT/selection.json" || { echo "selection.json missing"; exit 1; }
grep -q "^Status: FROZEN" ../PROTOCOL_P4.md || { echo "PROTOCOL_P4.md is not frozen"; exit 1; }
python evaluate_test.py --root "$ROOT"
python export_artifact.py --root "$ROOT"
python verify_artifact.py --root "$ROOT" --reexport
python aggregate.py --root "$ROOT"
python cross_dataset_check.py --out "$ROOT/cross_dataset.json"
echo STAGE2 DONE
