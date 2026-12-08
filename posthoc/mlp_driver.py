"""POST HOC plain-MLP baseline driver (local CPU): runs s28/ph_run.py --model mlp, i.e. the FROZEN train_run.py loop
with an MLP registered in-process. Stage tune: 6 configurations x seed 0 on the main datasets, validation only
(--no-test). Then the configuration is chosen by the frozen rule (max seed-0 validation macro-F1, ties < 1e-4 ->
fewer parameters -> lower index) and seeds 1-4 (main) / 0-4 (robustness and post hoc CIC splits) are trained and
evaluated on test (seed 0 of the chosen configuration is evaluated on test only after the choice).

  python mlp_driver.py
"""
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE / "runs_mlp"
MAIN = ["xiiotid", "edge8", "cic2025"]
CHILD = {"xiiotid_random": "xiiotid", "cic2025_time": "cic2025", "edge8_noseq": "edge8",
         "cic2025_tblock": "cic2025", "cic2025_dev": "cic2025"}
TASKS = ["binary", "multiclass"]


def rd(key, task, cfg, seed):
    return RUNS / key / task / "mlp" / f"cfg{cfg}" / f"seed{seed}"


def job(args):
    key, task, cfg, seed, no_test = args
    out = rd(key, task, cfg, seed)
    out.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, str(HERE / "s28" / "ph_run.py"), "--dataset", key, "--task", task, "--model", "mlp",
           "--cfg", str(cfg), "--seed", str(seed), "--out", str(out), "--threads", "2"] + (["--no-test"] if no_test else [])
    with open(out / "train.log", "a") as f:
        r = subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT, env={**__import__("os").environ,
                                                                        "PYTHONHASHSEED": "0", "OMP_NUM_THREADS": "2"})
    print(key, task, cfg, seed, "rc", r.returncode, flush=True)


def main():
    with ThreadPoolExecutor(5) as ex:
        list(ex.map(job, [(k, t, c, 0, True) for k in MAIN for t in TASKS for c in range(6)]))
    choice = {}
    for k in MAIN:
        for t in TASKS:
            c = []
            for cfg in range(6):
                r = json.loads((rd(k, t, cfg, 0) / "run.json").read_text())
                c.append({"cfg": cfg, "val_macro_f1": r["best_val_macro_f1"], "n_params": r["n_params"]})
            top = max(x["val_macro_f1"] for x in c)
            b = min([x for x in c if top - x["val_macro_f1"] < 1e-4], key=lambda x: (x["n_params"], x["cfg"]))
            choice.setdefault(k, {})[t] = {"cfg": b["cfg"], "seed0_val_macro_f1": b["val_macro_f1"], "candidates": c}
    (HERE / "out" / "tab_config_choice_mlp.json").write_text(json.dumps(choice, indent=1))
    jobs = []
    for k in MAIN + list(CHILD):
        par = k if k in MAIN else CHILD[k]
        for t in TASKS:
            for s in range(5):
                jobs.append((k, t, choice[par][t]["cfg"], s, False))
    with ThreadPoolExecutor(5) as ex:
        list(ex.map(job, jobs))
    print("MLPDONE")


if __name__ == "__main__":
    main()
