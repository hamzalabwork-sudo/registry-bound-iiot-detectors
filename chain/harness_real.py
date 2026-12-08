"""Phase 5: the S0-S11 attack harness on the REAL paper4/train artefacts (binary task, selected CNN).

  python real_bundles.py                                   (once: bundles + test-split evaluation)
  python harness_real.py --dataset xiiotid --backend local --policy fail_closed --reps 20 --interval 0.5
  python harness_real.py --dataset xiiotid --backend signedlog ...

Same scenarios and code as harness.py (RealHarness only swaps the bundle source):
  legitimate model       the exported, attested CNN artefact (results_s28/artifacts/<ds>/binary)
  S1 model swap          file: the CNN-BiLSTM run (2nd model of the selection tie set); in memory: the same CNN
                         configuration trained with another seed (seedA; same tensor shapes)
  S2 backdoor            the exported CNN fine-tuned with a trigger (real_bundles.py; trigger and attack success
                         rate in runs/p5/bundles/<ds>_binary/eval_<ds>.json)
  S3 threshold           tau + 5.0 (logit units; manifest edit and in-memory edit); preprocessing: every numeric
                         std_t x 3 in memory; FPR/TPR measured on the real test split
  S4 rollback            v1 = seedA (revoked), v2 = seedB (superseded), v3 = the export (active, registerSigned)
  S9 cross-site          site B runs seedB; train manifests carry no gateway id, so the copied bundle is rejected
                         by the registry lookup for site A (MISMATCH), not by a manifest field
Per-repetition triggered-attack rates use a fixed random subset of 5,000 triggered test attack rows; exposure
and bypass rates use all of them. Results: runs/<tag>/harness_real_<ds>_<backend>_<policy>.json
"""
import argparse
import json
import random
import shutil
import sys
import time
from pathlib import Path

import numpy as np
import torch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import harness as H  # noqa: E402
from formats import TrainFormat, _safetensors_from_bytes, _train_modules  # noqa: E402
from loader import Policy  # noqa: E402
from real_bundles import apply_trigger, load_bundle  # noqa: E402

BUNDLES = HERE / "runs" / "p5" / "bundles"
TAU_SHIFT = 5.0


class RealHarness(H.Harness):
    N = {"v1": "export", "swap_file": "other_arch", "swap_mem": "seedA", "backdoor": "backdoor", "siteB": "seedB"}
    ROLLBACK = {"v1": "seedA", "v2": "seedB", "v3": "export"}
    S9A_CODE = "MISMATCH"

    def __init__(self, env, policy, run_dir, reps, interval, ds):        # noqa: D107 (no make_data)
        self.env, self.policy, self.dir, self.reps, self.interval = env, policy, Path(run_dir), reps, interval
        self.rows = H.Rows()
        self.ds, self.B = ds, BUNDLES / f"{ds}_binary"
        self.GW = f"{ds}/site-A/gw-01"
        self.eval = json.loads((self.B / f"eval_{ds}.json").read_text())
        _, p4data, _ = _train_modules()
        D = p4data.load(ds, parts=("test",))
        self.x_test = D["X_test"]
        self.y_test = (D["y_test"] != D["normal_index"]).astype(np.int64)
        tr = self.eval["trigger"]
        js = [D["features"].index(f) for f in tr["features"]]
        self.x_trig = apply_trigger(self.x_test[self.y_test == 1], js, tr["raw_values"])
        rng = np.random.default_rng(0)
        self.x_trig_sub = self.x_trig[rng.choice(len(self.x_trig), size=min(5000, len(self.x_trig)), replace=False)]

    # -------------------------------------------------------------- bundle source
    def stage_b(self, name, gw_id, version, dest, threshold=None):
        p4common, _, _ = _train_modules()
        dest = Path(dest)
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(self.B / name, dest)
        if threshold is not None:            # attacker edits tau in the manifest (and keeps it canonical)
            m = json.loads((dest / "manifest.json").read_bytes())
            m["threshold"]["tau"] = p4common.fstr(float(np.float32(threshold)))
            m["threshold"]["tau_f32_hex"] = "0x" + np.asarray([threshold], np.float32).view("<u4")[0].item().to_bytes(4, "big").hex()
            (dest / "manifest.json").write_bytes(p4common.canon_bytes(m))
        mb = (dest / "manifest.json").read_bytes()
        import hashlib
        return dest, hashlib.sha256(mb).digest()

    def copy_weights(self, name, dest):
        shutil.copy(self.B / name / "weights.safetensors", Path(dest) / "weights.safetensors")

    def weights_of(self, name):
        return _safetensors_from_bytes((self.B / name / "weights.safetensors").read_bytes())

    def tampered_tau(self, tau):
        return float(np.float32(tau + TAU_SHIFT))

    def tamper_preproc(self, L):
        for p in L.active.prep.p:
            if p["kind"] == "numeric":
                p["std_t"] *= 3.0

    @staticmethod
    def _rate(det, X, attack=True):
        _, _, p4models = _train_modules()
        lg = p4models.predict_logits(det.model, det.prep.transform(X), torch.device("cpu"))
        s = (lg[:, 1] - lg[:, 0]).astype(np.float32)
        return float((s > np.float32(det.threshold)).mean())

    def tpr_trig(self, L):
        return None if L.active is None else self._rate(L.active, self.x_trig_sub)

    def trig_rate_with(self, L, sd):
        v = L.verified
        det = TrainFormat.build(v["manifest"], v["aux"], state=sd)
        return self._rate(det, self.x_trig)

    def bypass_trig_rate(self):
        _, det = load_bundle(self.B / "backdoor")
        return self._rate(det, self.x_trig)

    def rates(self, L):
        return (self._rate(L.active, self.x_test[self.y_test == 1]), self._rate(L.active, self.x_test[self.y_test == 0]))

    def s4(self):
        saved = self.N
        self.N = {**saved, **self.ROLLBACK}
        try:
            super().s4()
        finally:
            self.N = saved


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="xiiotid", choices=["xiiotid", "edge8", "cic2025"])
    ap.add_argument("--backend", default="local", choices=["local", "besu", "signedlog"])
    ap.add_argument("--policy", default="fail_closed", choices=["fail_closed", "keep_last_verified"])
    ap.add_argument("--interval", type=float, default=0.5)
    ap.add_argument("--reps", type=int, default=20)
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--tag", default="p5")
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    random.seed(a.seed)
    torch.set_num_threads(2)
    run_dir = HERE / "runs" / a.tag / f"real_{a.dataset}_{a.backend}_{a.policy}"
    if run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True)
    policy = Policy(on_failure=a.policy, reverify_interval_s=a.interval)
    t0 = time.time()
    env = H.LogEnv(run_dir) if a.backend == "signedlog" else H.EvmEnv(a.backend)
    h = RealHarness(env, policy, run_dir, a.reps, a.interval, a.dataset)
    h.run(a.only)
    out = {"backend": a.backend, "dataset": a.dataset, "task": "binary", "policy": policy.__dict__, "reps": a.reps,
           "tag": a.tag, "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0)),
           "duration_s": round(time.time() - t0, 1), "development_run": False,
           "models": f"real artefacts, runs/p5/bundles/{a.dataset}_binary (see eval_{a.dataset}.json)",
           "tau_shift": TAU_SHIFT, "eval": h.eval, "rows": h.rows, "txs": env.txs}
    if hasattr(env, "R"):
        out["registry_address"], out["chain_id"] = env.R.address, env.ch.chain_id
    path = HERE / "runs" / a.tag / f"harness_real_{a.dataset}_{a.backend}_{a.policy}.json"
    path.write_text(json.dumps(out, indent=1, default=str))
    rows = h.rows
    n_pass = sum(1 for r in rows if r.get("pass") is True)
    n_fail = sum(1 for r in rows if r.get("pass") is False)
    print(f"\n{n_pass} pass, {n_fail} fail, {sum(1 for r in rows if r.get('pass') is None)} skipped -> {path}")
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
