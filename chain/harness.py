"""Attack harness for the attested gateway loader (development runs on placeholder models).

  python harness.py --backend local     [--policy fail_closed|keep_last_verified] [--interval 0.5] [--reps 20]
  python harness.py --backend signedlog [...]
  python harness.py --backend besu      [...]       (paper3/chain_bench/besu/start.sh first; stop.sh after)
  python harness.py --backend purechain --smoke     (a handful of gas-free transactions on live PureChain)
  python harness.py --backend local --only S2 S3

Every scenario row: id, scenario, variant, expected (detect?, code), observed code, action taken by the
loader, detected, time to detect (ms), pass. Rows that the backend cannot exercise are recorded as
skipped with the reason. Results: runs/<tag>/harness_<backend>_<policy>.json

Scenarios
  S0  legitimate release (k-of-n approved) loads and runs
  S1  model-file swap with another trained model: (a) file only, (b) file + self-consistent manifest,
      (c) in-memory swap during a session
  S2  backdoored model (trigger f19 = 8.0 -> benign): (a) file, (b) file + manifest, (c) in-memory injection
      during a session, with the triggered-attack detection rate before / during / after
  S3  threshold tampering: (a) manifest on disk, (b) threshold in memory, (c) preprocessing arrays in memory
  S4  rollback: v1 revoked, v2 superseded, v3 active; gateway restores (a) v1 (revoked), (b) v2 (superseded);
      on-chain (c) re-activate v1, (d) re-register v1's manifest under a new version;
      signed log (e) freeze/rollback attack: an old, correctly signed log prefix is served
  S5  unauthorised registration: (a) non-approver, (b) k-1 approvals then activate, (c) k-1 approver
      signatures + an outsider signature, (d) duplicated signature, (e) ONE compromised key registers a
      backdoor (chain: one approver key; signed log: the operator key)
  S6  replay: (a) re-broadcast of an old raw registration tx, (b) old registerSigned bundle in a new tx,
      (c) bundle replayed on another deployment, (d) tx signed for another chain id, (e) signed log: an old
      entry re-appended
  S7  expiry: a release expires during a session and at the next load
  S8  revocation during a session: time from the revocation receipt to the gateway refusing
  S9  cross-site swap: a release registered for gateway B copied to gateway A (as is / gateway id edited)
  S10 registry unreachable: at load and during a session (policy dependent)
  S11 insider with gateway root (what attestation cannot stop): (a) loader bypass, (b) tamper-and-restore
      between two re-verifications, (c) spoofed registry answer, (d) k colluding approvers
"""
import argparse
import json
import random
import shutil
import statistics
import sys
import time
from pathlib import Path

import numpy as np
import torch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from chain import Chain, EvmReader, Registry  # noqa: E402
from loader import GatewayLoader, Policy, Refused, summarize  # noqa: E402
from make_placeholders import TRIGGER_FEATURE, TRIGGER_VALUE, make_data  # noqa: E402
from manifest import gateway_key, manifest_hash, threshold_str, write_json  # noqa: E402
from models import Detector, build  # noqa: E402
from signedlog import SignedLogReader, SignedLogWriter, load_or_create_key, public_bytes  # noqa: E402

ART = HERE / "dev_artifacts"
RUNS = HERE / "runs"
OPERATOR_KEY = HERE / ".secrets" / "operator_ed25519.pem"
TTL = 7 * 24 * 3600


# ============================================================================ staging
def stage(src, gw_id, version, dest, threshold=None):
    """Copy a bundle to the gateway's directory, setting gateway id / version (/ threshold) in its manifest."""
    dest = Path(dest)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(ART / src, dest)
    m = json.loads((dest / "manifest.json").read_text())
    m["gateway_id"], m["version"] = gw_id, version
    if threshold is not None:
        m["threshold"]["value"] = threshold_str(threshold)
    write_json(dest / "manifest.json", m)
    return dest, manifest_hash(m)


def copy_file(src_bundle, dest_bundle, name="model.pt"):
    shutil.copy(ART / src_bundle / name, Path(dest_bundle) / name)


def sd_of(bundle):
    return torch.load(ART / bundle / "model.pt", weights_only=True)


# ============================================================================ registry environments
class EvmEnv:
    kind = "evm"

    def __init__(self, backend, k=2):
        self.backend = backend
        self.ch = Chain(backend)
        self.R = Registry(self.ch)
        self.txs = []
        rec = self.R.deploy(self.ch.approvers, k)
        self.log_tx(rec, "setup")
        self.k = k

    def log_tx(self, rec, scenario):
        self.txs.append({"scenario": scenario, "fn": rec["fn"], "ok": rec["ok"], "gas": rec["gas"],
                         "latency_ms": round(rec["latency_s"] * 1000, 2), "block": rec["block"],
                         "revert": rec["revert"]})
        return rec

    def new_reader(self):
        return EvmReader(self.ch, self.R.address)

    def expires(self, ttl):
        # eth-tester stamps blocks with max(wall clock, parent + 1 s), so its chain clock runs ahead of
        # the wall clock when many blocks are mined; expiry is set on the later of the two clocks
        return max(int(time.time()), self.ch.now()) + ttl

    def register(self, gw_id, version, mh, ttl=TTL, path="approvals", sc=""):
        gw, exp = gateway_key(gw_id), self.expires(ttl)
        signers = self.ch.approvers[: self.k]
        if path == "signed":
            d = self.R.digest(gw, version, mh, exp)
            rec = self.log_tx(self.R.register_signed(self.ch.relayer, gw, version, mh, exp,
                                                     self.R.signatures(signers, d)), sc)
            assert rec["ok"], rec["revert"]
            return next(a["id"] for n, a in rec["events"] if n == "ReleaseProposed"), [rec]
        rid, recs = self.R.register_k(gw, version, mh, exp, signers)
        for r in recs:
            self.log_tx(r, sc)
            assert r["ok"], r["revert"]
        return rid, recs

    def revoke(self, gw_id, mh, sc="", by=None):
        rid = self.R.view("releaseOf", gateway_key(gw_id), mh)
        rec = self.log_tx(self.R.revoke(by or self.ch.approvers[-1], rid), sc)
        assert rec["ok"], rec["revert"]
        return rec


class LogEnv:
    kind = "log"
    backend = "signedlog"

    def __init__(self, run_dir):
        self.priv = load_or_create_key(OPERATOR_KEY)
        self.pub = public_bytes(self.priv)
        self.path = Path(run_dir) / "registry_log.jsonl"
        if self.path.exists():
            self.path.unlink()
        self.w = SignedLogWriter(self.path, self.priv)
        self.txs = []

    def new_reader(self, **kw):
        return SignedLogReader(self.path, self.pub, **kw)

    def register(self, gw_id, version, mh, ttl=TTL, path=None, sc=""):
        r = self.w.release(gateway_key(gw_id).hex(), version, mh.hex(), int(time.time()) + ttl)
        self.txs.append({"scenario": sc, "fn": "log.release", "ok": True, "latency_ms": round(r["latency_s"] * 1e3, 3)})
        return r["seq"], [r]

    def revoke(self, gw_id, mh, sc="", by=None):
        r = self.w.revoke(gateway_key(gw_id).hex(), mh.hex())
        self.txs.append({"scenario": sc, "fn": "log.revoke", "ok": True, "latency_ms": round(r["latency_s"] * 1e3, 3)})
        return r


# ============================================================================ result rows
class Rows(list):
    def add(self, sid, scenario, variant, exp_detect, exp_code, obs_code, action=None, ttd_ms=None,
            detected=None, extra=None, ok=None):
        if detected is None:
            detected = obs_code not in ("OK", None, "ACCEPTED")
        codes = exp_code if isinstance(exp_code, (list, tuple)) else [exp_code]
        if ok is None:
            ok = (detected == exp_detect) and (obs_code in codes or exp_code is None)
        row = {"id": sid, "scenario": scenario, "variant": variant,
               "expected": {"detected": exp_detect, "code": exp_code}, "observed": obs_code, "action": action,
               "detected": detected, "ttd_ms": None if ttd_ms is None else round(ttd_ms, 3), "pass": bool(ok)}
        if extra:
            row["extra"] = extra
        self.append(row)
        flag = "PASS" if ok else "FAIL"
        ttd = "" if ttd_ms is None else f" ttd={ttd_ms:.1f}ms"
        print(f"  [{flag}] {sid:5s} {variant[:62]:62s} -> {obs_code} ({action}){ttd}", flush=True)
        return row

    def skip(self, sid, scenario, variant, why):
        self.append({"id": sid, "scenario": scenario, "variant": variant, "skipped": why, "pass": None})
        print(f"  [SKIP] {sid:5s} {variant[:62]:62s} -- {why}", flush=True)


# ============================================================================ harness
class Harness:
    def __init__(self, env, policy, run_dir, reps, interval):
        self.env, self.policy, self.dir, self.reps, self.interval = env, policy, Path(run_dir), reps, interval
        self.rows = Rows()
        x, y, split = make_data()
        te = split["test"]
        self.x_test, self.y_test = x[te], y[te]
        trig = self.x_test[self.y_test == 1].copy()
        trig[:, TRIGGER_FEATURE] = TRIGGER_VALUE
        self.x_trig = trig

    # -------------------------------------------------------------- bundle source (dev placeholders; overridden
    # by harness_real.RealHarness for the paper4/train artefacts)
    N = {"v1": "gw01_v1", "v2": "gw01_v2", "v3": "gw01_v3", "swap_file": "swap", "swap_mem": "swap",
         "backdoor": "backdoor", "siteB": "gw02_v1"}
    GW = "site-A/gw-01"
    S9A_CODE = "WRONG_GATEWAY"        # dev manifests carry gateway_id; train manifests do not (binding = registry)

    def stage_b(self, name, gw_id, version, dest, threshold=None):
        return stage(name, gw_id, version, dest, threshold)

    def copy_weights(self, name, dest):
        copy_file(name, dest)

    def weights_of(self, name):
        return sd_of(name)

    def tampered_tau(self, tau):
        return 0.99999

    def tamper_preproc(self, L):
        L.active._std *= 3.0

    def trig_rate_with(self, L, sd):
        """Triggered-attack detection rate of the loader's verified detector with weights `sd` (exposure)."""
        exposed = Detector(build("mlp", {"d_in": 20, "hidden": 64, "depth": 2}),
                           L.verified["manifest"]["threshold"]["value"], L.verified["aux"]["pre"],
                           L.verified["aux"]["schema"])
        exposed.model.load_state_dict(sd)
        return float(exposed.predict(self.x_trig).mean())

    def bypass_trig_rate(self):
        m = json.loads((ART / "backdoor" / "manifest.json").read_text())
        det = Detector(build(m["model"]["arch"], m["model"]["arch_kwargs"]), float(m["threshold"]["value"]),
                       json.loads((ART / "backdoor" / "preprocessing.json").read_text()),
                       json.loads((ART / "backdoor" / "feature_schema.json").read_text()))
        det.model.load_state_dict(sd_of("backdoor"))
        return float(det.predict(self.x_trig).mean())

    def rates(self, L):
        """(TPR, FPR) of the loader's active detector on the evaluation rows."""
        return (float(L.active.predict(self.x_test[self.y_test == 1]).mean()),
                float(L.active.predict(self.x_test[self.y_test == 0]).mean()))

    def g(self, suffix):
        return f"{self.GW}/{suffix}"

    # -------------------------------------------------------------- helpers
    def gwdir(self, gw_id, name):
        return self.dir / "gateways" / gw_id.replace("/", "_") / name

    def loader(self, gw_id, reader=None, **pol):
        p = Policy(**{**self.policy.__dict__, **pol})
        return GatewayLoader(gw_id, reader or self.env.new_reader(), p)

    def tpr_trig(self, L):
        try:
            return float(L.infer(self.x_trig).mean())
        except Refused:
            return None

    def deploy_v(self, gw_id, src, version, sc, path="approvals", ttl=TTL):
        d, mh = self.stage_b(src, gw_id, version, self.gwdir(gw_id, f"v{version}"))
        rid, _ = self.env.register(gw_id, version, mh, ttl=ttl, path=path, sc=sc)
        return d, mh, rid

    def in_session(self, L, tamper, timeout=None):
        """Start the monitor, tamper at a random phase, return (alarm event, ttd seconds)."""
        L.start_monitor()
        time.sleep(random.uniform(0, self.interval))
        t0 = time.perf_counter()
        tamper()
        timeout = timeout or (3 * self.interval + 10)
        ev = None
        while time.perf_counter() - t0 < timeout:
            ev = L.first_alarm_after(t0)
            if ev:
                break
            time.sleep(0.002)
        L.stop_monitor()
        return ev, (ev["t_perf"] - t0) if ev else None

    def chain_only(self, sid, sc, variant):
        if self.env.kind != "evm":
            self.rows.skip(sid, sc, variant, "chain-specific (no contract in the signed-log baseline)")
            return False
        return True

    # -------------------------------------------------------------- S0
    def s0(self):
        sc = "S0 legitimate release"
        gw = self.g("S0")
        d, mh, _ = self.deploy_v(gw, self.N["v1"], 1, sc)
        L = self.loader(gw)
        loads = []
        for _ in range(max(1, self.reps)):
            ev = L.load(d)
            loads.append(ev["timings_ms"])
        tpr, fpr = self.rates(L)
        self.rows.add("S0", sc, f"k-of-n approved v1 loads and runs ({len(loads)} loads)", False, "OK", ev["code"],
                      ev["action"], extra={"load_timings_ms_median": med(loads), "tpr": tpr, "fpr": fpr})

    # -------------------------------------------------------------- S1 / S2 (swap & backdoor)
    def s_swap(self, sid, sc, attack_bundle, gw_suffix, mem_bundle=None):
        mem_bundle = mem_bundle or attack_bundle
        gw = self.g(gw_suffix)
        d, mh, _ = self.deploy_v(gw, self.N["v1"], 1, sc)
        # (a) file swap, manifest untouched
        L = self.loader(gw)
        L.load(d)
        self.copy_weights(attack_bundle, d)
        ev = L.load(d)
        self.rows.add(f"{sid}a", sc, f"{attack_bundle} model file swapped at rest (manifest untouched)", True,
                      "FILE_HASH_MISMATCH", ev["code"], ev["action"], ev["timings_ms"]["total"])
        # (b) file + attacker's self-consistent manifest
        d2, _ = self.stage_b(attack_bundle, gw, 1, self.gwdir(gw, "attacker"))
        L2 = self.loader(gw)
        ev = L2.load(d2)
        self.rows.add(f"{sid}b", sc, f"{attack_bundle} file + self-consistent manifest", True, "MISMATCH",
                      ev["code"], ev["action"], ev["timings_ms"]["total"])
        # (c) in-memory replacement during a session (repeated; random phase w.r.t. the re-verification timer)
        d, _ = self.stage_b(self.N["v1"], gw, 1, self.gwdir(gw, "v1"))
        bad = self.weights_of(mem_bundle)
        ttds, actions, codes, eff = [], [], [], []
        for _ in range(self.reps):
            L3 = self.loader(gw)
            assert L3.load(d)["ok"]
            before = self.tpr_trig(L3)
            ev, ttd = self.in_session(L3, lambda: L3.active.model.load_state_dict(bad))
            after = self.tpr_trig(L3)
            codes.append(ev["code"] if ev else "NOT_DETECTED")
            actions.append(ev["action"] if ev else None)
            if ttd is not None:
                ttds.append(ttd * 1000)
            eff.append((before, after))
        extra = {"reps": self.reps, "interval_s": self.interval, "ttd_ms": dist(ttds), "codes": sorted(set(codes)),
                 "actions": sorted(set(map(str, actions))),
                 "tpr_triggered_before": eff[0][0], "tpr_triggered_during_exposure": self.trig_rate_with(L3, bad),
                 "tpr_triggered_after_detection": eff[0][1]}
        self.rows.add(f"{sid}c", sc, f"{mem_bundle} weights injected in memory mid-session", True,
                      "WEIGHTS_MEMORY_TAMPERED", codes[0] if len(set(codes)) == 1 else "/".join(sorted(set(codes))),
                      actions[0], statistics.median(ttds) if ttds else None, extra=extra)

    def s1(self):
        self.s_swap("S1", "S1 model-file swap", self.N["swap_file"], "S1", self.N["swap_mem"])

    def s2(self):
        self.s_swap("S2", "S2 backdoored model", self.N["backdoor"], "S2")

    # -------------------------------------------------------------- S3 threshold
    def s3(self):
        sc = "S3 threshold tampering"
        gw = self.g("S3")
        d, mh, _ = self.deploy_v(gw, self.N["v1"], 1, sc)
        L0 = self.loader(gw)
        assert L0.load(d)["ok"]
        thr = L0.active.threshold
        bad_tau = self.tampered_tau(thr)
        da, _ = self.stage_b(self.N["v1"], gw, 1, self.gwdir(gw, "edited"), threshold=bad_tau)
        ev = self.loader(gw).load(da)
        self.rows.add("S3a", sc, f"threshold edited in the manifest on disk ({thr:.4f} -> {bad_tau:.4f})", True, "MISMATCH",
                      ev["code"], ev["action"], ev["timings_ms"]["total"])
        for sid, what, fn, code in (
                ("S3b", "threshold raised in memory mid-session", lambda L: setattr(L.active, "threshold", bad_tau),
                 "THRESHOLD_MISMATCH"),
                ("S3c", "preprocessing std scaled x3 in memory mid-session",
                 self.tamper_preproc, "PREPROC_MEMORY_TAMPERED")):
            ttds, codes, actions, tprs = [], [], [], []
            for _ in range(self.reps):
                L = self.loader(gw)
                assert L.load(d)["ok"]
                ev, ttd = self.in_session(L, lambda L=L: fn(L))
                codes.append(ev["code"] if ev else "NOT_DETECTED")
                actions.append(ev["action"] if ev else None)
                if ttd is not None:
                    ttds.append(ttd * 1000)
            # detection effect of the tampered threshold (what the exposure window costs)
            L = self.loader(gw)
            L.load(d)
            tpr_ok, fpr_ok = self.rates(L)
            fn(L)
            tpr_bad, fpr_bad = self.rates(L)
            self.rows.add(sid, sc, what, True, code, "/".join(sorted(set(codes))), actions[0],
                          statistics.median(ttds) if ttds else None,
                          extra={"reps": self.reps, "interval_s": self.interval, "ttd_ms": dist(ttds),
                                 "actions": sorted(set(map(str, actions))),
                                 "tpr_verified": tpr_ok, "tpr_tampered": tpr_bad,
                                 "fpr_verified": fpr_ok, "fpr_tampered": fpr_bad})

    # -------------------------------------------------------------- S4 rollback
    def s4(self):
        sc = "S4 rollback"
        gw = self.g("S4")
        d1, mh1, rid1 = self.deploy_v(gw, self.N["v1"], 1, sc)
        log_prefix = self.env.path.read_text() if self.env.kind == "log" else None
        d2, mh2, rid2 = self.deploy_v(gw, self.N["v2"], 2, sc)
        d3, mh3, rid3 = self.deploy_v(gw, self.N["v3"], 3, sc, path="signed")
        self.env.revoke(gw, mh1, sc)
        if self.env.kind == "evm":
            self.env.ch.sync()
        L = self.loader(gw)
        assert L.load(d3)["ok"], "v3 should load"
        ev = L.load(d1)
        self.rows.add("S4a", sc, "gateway restores revoked v1 bundle", True, "REVOKED", ev["code"], ev["action"],
                      ev["timings_ms"]["total"])
        ev = L.load(d2)
        self.rows.add("S4b", sc, "gateway restores superseded (not revoked) v2 bundle", True, "NOT_ACTIVE",
                      ev["code"], ev["action"], ev["timings_ms"]["total"])
        if self.chain_only("S4c", sc, "approver re-activates revoked v1 on chain"):
            R, ch = self.env.R, self.env.ch
            rec = self.env.log_tx(R.activate(ch.approvers[0], rid1), sc)
            self.rows.add("S4c", sc, "approver re-activates revoked v1 on chain", True, "WrongStatus(5)",
                          rec["revert"] or "ACCEPTED", "tx reverted" if not rec["ok"] else "tx mined",
                          extra={"gas": rec["gas"], "latency_ms": rec["latency_s"] * 1e3})
            rec = self.env.log_tx(R.propose(ch.approvers[0], gateway_key(gw), 4, mh1, self.env.expires(TTL)), sc)
            self.rows.add("S4d", sc, "re-register v1 manifest under a new version 4", True, f"ManifestReused({rid1})",
                          rec["revert"] or "ACCEPTED", "tx reverted" if not rec["ok"] else "tx mined",
                          extra={"gas": rec["gas"]})
        else:
            self.rows.skip("S4d", sc, "re-register v1 manifest under a new version", "chain-specific")
            # freeze / rollback of the log: the attacker serves the prefix in which v1 was active
            frozen = log_prefix
            r0 = SignedLogReader(lambda: frozen, self.env.pub)
            ev = self.loader(gw, reader=r0).load(d1)
            self.rows.add("S4e", sc, "signed log: old signed prefix served (fresh gateway, no pin, no max-age)",
                          False, "OK", ev["code"], ev["action"], detected=ev["code"] != "OK",
                          extra={"note": "rollback SUCCEEDS: the baseline has no freshness"})
            r1 = self.env.new_reader(pin_head=True)
            L1 = self.loader(gw, reader=r1)
            assert L1.load(d3)["ok"]            # the gateway saw the full log once
            r1.source = lambda: frozen
            ev = L1.load(d1)
            self.rows.add("S4e2", sc, "signed log: old prefix served to a gateway that pinned the head", True,
                          "LOG_INVALID", ev["code"], ev["action"], ev["timings_ms"]["total"])
            r2 = SignedLogReader(lambda: frozen, self.env.pub, max_age_s=2)
            time.sleep(3.2)            # integer-second timestamps: wait > max-age + 1 s
            ev = self.loader(gw, reader=r2).load(d1)
            self.rows.add("S4e3", sc, "signed log: old prefix older than max-age (2 s heartbeat policy)", True,
                          "STALE", ev["code"], ev["action"], ev["timings_ms"]["total"],
                          extra={"note": "within the max-age window the rollback still succeeds"})

    # -------------------------------------------------------------- S5 unauthorised registration
    def s5(self):
        sc = "S5 unauthorised registration"
        gw = self.g("S5")
        d, mh, _ = self.deploy_v(gw, self.N["v1"], 1, sc)
        dbad, mhbad = self.stage_b(self.N["backdoor"], gw, 2, self.gwdir(gw, "backdoor"))
        if self.env.kind == "evm":
            R, ch, gk = self.env.R, self.env.ch, gateway_key(gw)
            exp = self.env.expires(TTL)
            rec = self.env.log_tx(R.propose(ch.outsider, gk, 2, mhbad, exp), sc)
            self.rows.add("S5a", sc, "non-approver proposes the backdoor manifest", True, "NotApprover",
                          rec["revert"] or "ACCEPTED", "tx reverted" if not rec["ok"] else "tx mined",
                          extra={"gas": rec["gas"]})
            rec = self.env.log_tx(R.propose(ch.approvers[0], gk, 2, mhbad, exp), sc)   # 1 of k=2
            rid = next(a["id"] for n, a in rec["events"] if n == "ReleaseProposed")
            rec2 = self.env.log_tx(R.activate(ch.approvers[0], rid), sc)
            self.rows.add("S5b", sc, "one compromised approver (k-1 approvals) proposes + activates", True,
                          "WrongStatus(1)", rec2["revert"] or "ACCEPTED", "tx reverted" if not rec2["ok"] else "tx mined")
            ch.sync()
            ev = self.loader(gw).load(dbad)
            self.rows.add("S5e", sc, "gateway loads that backdoor (registered with 1 of 2 approvals)", True,
                          "NOT_ACTIVE", ev["code"], ev["action"], ev["timings_ms"]["total"])
            mh3 = manifest_hash({"dummy": 3, "gw": gw})
            dg = R.digest(gk, 3, mh3, exp)
            sigs = R.signatures([ch.approvers[0], ch.outsider], dg)
            rec = self.env.log_tx(R.register_signed(ch.relayer, gk, 3, mh3, exp, sigs), sc)
            self.rows.add("S5c", sc, "registerSigned with 1 approver + 1 outsider signature", True,
                          "TooFewSignatures(1, 2)", rec["revert"] or "ACCEPTED",
                          "tx reverted" if not rec["ok"] else "tx mined")
            s = R.sign_digest(ch.approvers[0], dg)
            rec = self.env.log_tx(R.register_signed(ch.relayer, gk, 3, mh3, exp, [s, s]), sc)
            self.rows.add("S5d", sc, "registerSigned with the same approver signature twice", True,
                          "BadSignatureOrder", rec["revert"] or "ACCEPTED", "tx reverted" if not rec["ok"] else "tx mined")
        else:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            for sid in ("S5b", "S5c", "S5d"):
                self.rows.skip(sid, sc, "k-of-n rules", "the signed-log baseline has a single operator key (no k-of-n)")
            # (a) an outsider appends an entry signed with its own key
            saved = self.env.path.read_text()
            rogue = SignedLogWriter(self.env.path, Ed25519PrivateKey.generate())
            rogue.release(gateway_key(gw).hex(), 2, mhbad.hex(), int(time.time()) + TTL)
            ev = self.loader(gw).load(dbad)
            self.rows.add("S5a", sc, "outsider appends a release signed with its own key", True, "LOG_INVALID",
                          ev["code"], ev["action"], ev["timings_ms"]["total"],
                          extra={"note": "whole log rejected -> every gateway fails closed (DoS by anyone who can append)"})
            self.env.path.write_text(saved)
            self.env.w = SignedLogWriter(self.env.path, self.env.priv)
            # (e) stolen operator key: forged release is indistinguishable
            self.env.register(gw, 2, mhbad, sc=sc)
            ev = self.loader(gw).load(dbad)
            self.rows.add("S5e", sc, "stolen operator key registers the backdoor", False, "OK", ev["code"],
                          ev["action"], detected=ev["code"] != "OK",
                          extra={"note": "single point of trust: the backdoor RUNS"})

    # -------------------------------------------------------------- S6 replay
    def s6(self):
        sc = "S6 replay"
        gw = self.g("S6")
        if self.env.kind != "evm":
            for sid in ("S6a", "S6b", "S6c", "S6d"):
                self.rows.skip(sid, sc, "transaction/bundle replay", "chain-specific")
            self.env.register(gw, 1, manifest_hash({"x": 1, "gw": gw}), sc=sc)
            lines = self.env.path.read_text().splitlines()
            with open(self.env.path, "a") as f:
                f.write(lines[-1] + "\n")
            ev = self.loader(gw).load(self.stage_b(self.N["v1"], gw, 1, self.gwdir(gw, "v1"))[0])
            self.rows.add("S6e", sc, "signed log: an old signed entry re-appended", True, "LOG_INVALID", ev["code"],
                          ev["action"], ev["timings_ms"]["total"])
            self.env.path.write_text("\n".join(lines) + "\n")
            self.env.w = SignedLogWriter(self.env.path, self.env.priv)
            return
        R, ch, gk = self.env.R, self.env.ch, gateway_key(gw)
        exp = self.env.expires(TTL)
        mh1 = manifest_hash({"x": 1, "gw": gw})
        raw, tx = R.build_raw(ch.approvers[0], "propose", [gk, 1, mh1, exp])
        rec = self.env.log_tx(ch.wait(ch.send_raw(raw, ch.approvers[0], "propose", tx)), sc)
        assert rec["ok"]
        t0 = time.perf_counter()
        try:
            h = ch.w3.eth.send_raw_transaction(raw)
            time.sleep(1.0)
            r = ch.w3.eth.get_transaction_receipt(h)
            obs = f"same tx hash re-broadcast, receipt is the original (block {r['blockNumber']})" \
                if r["blockNumber"] == rec["block"] else "MINED AGAIN"
            det = r["blockNumber"] == rec["block"]
        except Exception as ex:  # noqa: BLE001
            obs, det = f"rejected by node: {type(ex).__name__}: {str(ex)[:80]}", True
        self.rows.add("S6a", sc, "re-broadcast of an old raw propose transaction", True, None, obs,
                      "no state change", (time.perf_counter() - t0) * 1e3, detected=det, ok=det)
        # (b) a registerSigned bundle replayed in a new transaction
        mh2 = manifest_hash({"x": 2, "gw": gw})
        dg = R.digest(gk, 2, mh2, exp)
        sigs = R.signatures(ch.approvers[:2], dg)
        rec = self.env.log_tx(R.register_signed(ch.relayer, gk, 2, mh2, exp, sigs), sc)
        assert rec["ok"], rec["revert"]
        rec = self.env.log_tx(R.register_signed(ch.outsider, gk, 2, mh2, exp, sigs), sc)
        self.rows.add("S6b", sc, "old approver signature bundle resubmitted (new tx, other sender)", True,
                      "VersionNotIncreasing(2, 2)", rec["revert"] or "ACCEPTED",
                      "tx reverted" if not rec["ok"] else "tx mined")
        # (c) the bundle replayed on another deployment with the same approvers
        R2 = Registry(ch)
        self.env.log_tx(R2.deploy(ch.approvers, self.env.k, record=False), sc)
        rec = self.env.log_tx(R2.register_signed(ch.relayer, gk, 2, mh2, exp, sigs), sc)
        self.rows.add("S6c", sc, "bundle replayed on a second registry deployment (same approvers)", True,
                      ["TooFewSignatures(0, 2)", "BadSignatureOrder"], rec["revert"] or "ACCEPTED",
                      "tx reverted" if not rec["ok"] else "tx mined")
        # (d) tx signed for another chain id
        if ch.backend == "local":
            self.rows.skip("S6d", sc, "tx signed for another chain id",
                           "eth-tester does not enforce the EIP-155 chain id (checked on Besu/PureChain)")
        else:
            a = ch.approvers[1]
            other = 900520900520 if ch.chain_id != 900520900520 else 31415
            t = {"to": R.address, "data": R.c.encode_abi("propose", args=[gk, 9, mh1, exp]), "gas": 300_000,
                 "gasPrice": 0, "nonce": ch.next_nonce(a.address), "chainId": other, "value": 0}
            try:
                ch.w3.eth.send_raw_transaction(a.sign_transaction(t).raw_transaction)
                obs, det = "ACCEPTED", False
            except Exception as ex:  # noqa: BLE001
                obs, det = f"rejected by node: {str(ex)[:80]}", True
            self.rows.add("S6d", sc, f"tx signed for chain id {other} sent to chain {ch.chain_id}", True, None, obs,
                          "no state change", detected=det, ok=det)

    # -------------------------------------------------------------- S7 expiry
    def s7(self):
        sc = "S7 expiry"
        gw = self.g("S7")
        ttl = 6 if self.env.backend == "local" or self.env.kind == "log" else 12
        d, mh, _ = self.deploy_v(gw, self.N["v1"], 1, sc, ttl=ttl)
        L = self.loader(gw)
        ev = L.load(d)
        assert ev["ok"], ev
        exp_at = ev["registry"]["expires_at"]
        L.start_monitor()
        t_exp_perf = None
        if self.env.kind == "evm" and self.env.backend == "local":
            # dev backend: chain clock ahead of the wall clock -> advance it to expiresAt (one block)
            time.sleep(random.uniform(0, self.interval))
            prov = self.env.ch.w3.provider
            with prov.lock:
                prov.ethereum_tester.time_travel(exp_at + 1)   # latest block = target - 1
            t_exp_perf = time.perf_counter()
        t_end = time.time() + max(0, exp_at - time.time()) + 3 * self.interval + 5
        while time.time() < t_end:
            if L.alarms:
                break
            time.sleep(0.005)
        L.stop_monitor()
        al = L.alarms[0] if L.alarms else None
        if t_exp_perf is not None:
            ttd = (al["t_perf"] - t_exp_perf) * 1000 if al else None
            ttd_def = "alarm - time-travel of the dev chain to expiresAt"
        else:
            ttd = (al["t_wall"] - exp_at) * 1000 if al else None
            ttd_def = "alarm wall time - expiresAt (1 s clock resolution)"

        self.rows.add("S7a", sc, f"release expires during a session (ttl {ttl} s)", True, "EXPIRED",
                      al["code"] if al else "NOT_DETECTED", al["action"] if al else None, ttd,
                      extra={"ttd_definition": ttd_def})
        ev = self.loader(gw).load(d)
        self.rows.add("S7b", sc, "next load after expiry", True, "EXPIRED", ev["code"], ev["action"],
                      ev["timings_ms"]["total"])

    # -------------------------------------------------------------- S8 revocation mid-session
    def s8(self, reps=None):
        sc = "S8 revocation during a session"
        reps = reps or max(1, min(self.reps, 10))
        ttds, codes, actions = [], [], []
        for i in range(reps):
            gw = self.g(f"S8/{i}")
            d, mh, _ = self.deploy_v(gw, self.N["v1"], 1, sc)
            L = self.loader(gw)
            assert L.load(d)["ok"]
            L.start_monitor()
            time.sleep(random.uniform(0, self.interval))
            rec = self.env.revoke(gw, mh, sc)
            t_conf = time.perf_counter()     # revocation confirmed (receipt / log written)
            ev = None
            while time.perf_counter() - t_conf < 3 * self.interval + 30:
                ev = L.first_alarm_after(t_conf - 60)
                if ev:
                    break
                time.sleep(0.003)
            L.stop_monitor()
            codes.append(ev["code"] if ev else "NOT_DETECTED")
            actions.append(ev["action"] if ev else None)
            if ev:
                ttds.append((ev["t_perf"] - t_conf) * 1000)
        self.rows.add("S8", sc, f"active release revoked; time from confirmation to refusal ({reps} reps)", True,
                      "REVOKED", "/".join(sorted(set(codes))), actions[0], statistics.median(ttds) if ttds else None,
                      extra={"ttd_ms": dist(ttds), "interval_s": self.interval,
                             "actions": sorted(set(map(str, actions)))})

    # -------------------------------------------------------------- S9 cross-site
    def s9(self):
        sc = "S9 cross-site swap"
        gwa, gwb = self.g("S9"), self.GW.replace("site-A", "site-B").replace("gw-01", "gw-02") + "/S9"
        self.deploy_v(gwa, self.N["v1"], 1, sc)
        db, mhb, _ = self.deploy_v(gwb, self.N["siteB"], 1, sc)
        dcopy = self.gwdir(gwa, "copied_from_B")
        shutil.copytree(db, dcopy, dirs_exist_ok=True)
        ev = self.loader(gwa).load(dcopy)
        self.rows.add("S9a", sc, "gateway B's registered bundle copied to gateway A", True, self.S9A_CODE,
                      ev["code"], ev["action"], ev["timings_ms"]["total"])
        if self.S9A_CODE != "WRONG_GATEWAY":
            self.rows.skip("S9b", sc, "gateway id edited", "train manifests carry no gateway id (binding = registry)")
            return
        d2, _ = self.stage_b(self.N["siteB"], gwa, 1, self.gwdir(gwa, "B_relabelled"))
        ev = self.loader(gwa).load(d2)
        self.rows.add("S9b", sc, "gateway B's bundle with gateway_id edited to A", True, "MISMATCH", ev["code"],
                      ev["action"], ev["timings_ms"]["total"])

    # -------------------------------------------------------------- S10 registry outage
    def s10(self):
        sc = "S10 registry unreachable"
        gw = self.g("S10")
        d, mh, _ = self.deploy_v(gw, self.N["v1"], 1, sc)

        class Flaky:
            def __init__(self, inner):
                self.inner, self.down = inner, False

            def verify(self, *a):
                if self.down:
                    raise ConnectionError("registry down")
                return self.inner.verify(*a)
        fr = Flaky(self.env.new_reader())
        fr.down = True
        ev = self.loader(gw, reader=fr).load(d)
        self.rows.add("S10a", sc, "registry unreachable at load (no verified model yet)", True,
                      "REGISTRY_UNREACHABLE (ConnectionError)", ev["code"], ev["action"], ev["timings_ms"]["total"])
        fr = Flaky(self.env.new_reader())
        grace = 3 * self.interval
        L = self.loader(gw, reader=fr, registry_grace_s=grace)
        assert L.load(d)["ok"]
        L.start_monitor()
        time.sleep(self.interval * 1.1)
        fr.down = True
        t0 = time.perf_counter()
        time.sleep(grace + 2.5 * self.interval)
        L.stop_monitor()
        acts = [e["action"] for e in L.events if e["t_perf"] >= t0 and e["kind"] == "reverify"]
        first_refuse = next((e for e in L.events if e["t_perf"] >= t0 and str(e.get("action", "")).startswith("refuse")), None)
        first_alarm = L.first_alarm_after(t0)
        exp_first = "refuse" if self.policy.on_failure == "fail_closed" else "keep_last_verified"
        self.rows.add("S10b", sc, f"registry goes down mid-session (grace {grace:.1f} s for keep_last_verified)",
                      True, "REGISTRY_UNREACHABLE (ConnectionError)",
                      first_alarm["code"] if first_alarm else "NOT_DETECTED", " -> ".join(dict.fromkeys(map(str, acts))),
                      (first_refuse["t_perf"] - t0) * 1000 if first_refuse else None,
                      ok=bool(acts) and str(acts[0]).startswith(exp_first) and first_refuse is not None,
                      extra={"ttd_definition": "outage start -> first refusal", "policy": self.policy.on_failure})

    # -------------------------------------------------------------- S11 insider with gateway root
    def s11(self):
        sc = "S11 insider with gateway root"
        gw = self.g("S11")
        d, mh, _ = self.deploy_v(gw, self.N["v1"], 1, sc)
        # (a) bypass: run the backdoor without the loader
        tpr = self.bypass_trig_rate()
        self.rows.add("S11a", sc, "root runs the backdoored model outside the loader", False, None, "NO_EVENT",
                      "attestation not invoked", detected=False, ok=True,
                      extra={"tpr_triggered": tpr, "needs": "measured/secure boot + remote attestation (TPM/TEE)"})
        # (b) tamper-and-restore between two re-verifications
        L = self.loader(gw)
        assert L.load(d)["ok"]
        L.start_monitor()
        n0 = len(L.events)
        t_end = time.time() + 5 * self.interval + 5
        while len(L.events) == n0 and time.time() < t_end:
            time.sleep(0.001)
        thr = L.active.threshold
        L.active.threshold = self.tampered_tau(thr)
        time.sleep(0.3 * self.interval)
        L.active.threshold = thr
        time.sleep(1.5 * self.interval)
        L.stop_monitor()
        self.rows.add("S11b", sc, f"threshold raised for 0.3x interval right after a check, then restored",
                      False, None, L.alarms[0]["code"] if L.alarms else "NOT_DETECTED", "none",
                      detected=bool(L.alarms), ok=not L.alarms,
                      extra={"window_s": 0.3 * self.interval, "note": "exposure bounded only by the interval"})

        # (c) spoofed registry answer (root redirects the RPC / patches the reader)
        class Liar:
            def verify(self, gw_, mh_, now_):
                return {"code": 0, "id": 1, "version": 1, "expires_at": 2 ** 40, "block": 10 ** 9}
        dbad, _ = self.stage_b(self.N["backdoor"], gw, 7, self.gwdir(gw, "backdoor"))
        ev = self.loader(gw, reader=Liar()).load(dbad)
        self.rows.add("S11c", sc, "root spoofs the registry answer, loads the backdoor", False, "OK", ev["code"],
                      ev["action"], detected=ev["code"] != "OK",
                      extra={"mitigation": "several independent RPC endpoints / light client / signed state proofs"})
        # (d) k colluding approvers register the backdoor
        if self.env.kind == "evm":
            dbad, mhbad = self.stage_b(self.N["backdoor"], gw, 8, self.gwdir(gw, "backdoor_v8"))
            rid, recs = self.env.register(gw, 8, mhbad, sc=sc)
            self.env.ch.sync()
            ev = self.loader(gw).load(dbad)
            who = [a["approver"] for r in recs for n, a in r["events"] if n == "ReleaseApproved"]
            self.rows.add("S11d", sc, "k colluding approvers register + activate the backdoor", False, "OK",
                          ev["code"], ev["action"], detected=ev["code"] != "OK",
                          extra={"accountability": f"{len(who)} approver addresses recorded in ReleaseApproved events"})
        else:
            self.rows.skip("S11d", sc, "k colluding approvers", "see S5e (one operator key suffices)")

    SCENARIOS = ["S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9", "S10", "S11"]

    def run(self, only=None):
        for s in self.SCENARIOS:
            if only and s not in only:
                continue
            print(f"--- {s}", flush=True)
            getattr(self, s.lower())()
        return self.rows


# ============================================================================ PureChain smoke
def purechain_smoke(policy, run_dir, interval, reads):
    """A handful of gas-free transactions: deploy, v1 via approvals (propose/approve/activate), a rejected
    non-approver proposal, v2 via registerSigned (+activate), revoke v1, revoke v2 during a session."""
    env = EvmEnv("purechain")
    h = Harness(env, policy, run_dir, reps=1, interval=interval)
    rows, sc = h.rows, "PureChain smoke"
    gw = f"site-A/gw-01/pc-{int(time.time())}"
    d1, mh1, rid1 = h.deploy_v(gw, "gw01_v1", 1, sc)
    env.ch.sync()
    L = h.loader(gw)
    ev = L.load(d1)
    rows.add("S0", sc, "v1 (2-of-3 approvals) loads", False, "OK", ev["code"], ev["action"],
             extra={"timings_ms": ev["timings_ms"]})
    # loader verification latency against the live chain
    lat = []
    for _ in range(reads):
        e = L.reverify("bench")
        lat.append(e["timings_ms"])
    rows.add("RD", sc, f"{reads} re-verifications against live PureChain", False, "OK",
             "/".join(sorted({e['code'] for e in L.events[-reads:]})), "run",
             extra={"reverify_ms": {k: dist([x[k] for x in lat if k in x]) for k in lat[0]},
                    "stale_reads": L.reader.stale_reads, "reads": L.reader.reads})
    copy_file("backdoor", d1)
    ev = h.loader(gw).load(d1)
    rows.add("S2a", sc, "backdoor file swapped at rest", True, "FILE_HASH_MISMATCH", ev["code"], ev["action"],
             ev["timings_ms"]["total"])
    stage("gw01_v1", gw, 1, d1)
    R, ch, gk = env.R, env.ch, gateway_key(gw)
    rec = env.log_tx(R.propose(ch.outsider, gk, 5, manifest_hash({"bad": 1}), env.expires(TTL)), sc)
    rows.add("S5a", sc, "non-approver proposes", True, "NotApprover", rec["revert"] or "ACCEPTED",
             "tx reverted" if not rec["ok"] else "tx mined", extra={"gas": rec["gas"]})
    d2, mh2, rid2 = h.deploy_v(gw, "gw01_v2", 2, sc, path="signed")
    env.revoke(gw, mh1, sc)
    env.ch.sync()
    ev = h.loader(gw).load(d1)
    rows.add("S4a", sc, "gateway restores revoked v1", True, "REVOKED", ev["code"], ev["action"],
             ev["timings_ms"]["total"])
    L2 = h.loader(gw)
    assert L2.load(d2)["ok"]
    L2.start_monitor()
    time.sleep(random.uniform(0, interval))
    env.revoke(gw, mh2, sc)
    t_conf = time.perf_counter()
    ev = None
    while time.perf_counter() - t_conf < 60:
        ev = L2.first_alarm_after(t_conf - 120)
        if ev:
            break
        time.sleep(0.01)
    L2.stop_monitor()
    rows.add("S8", sc, "active v2 revoked during a session", True, "REVOKED", ev["code"] if ev else "NOT_DETECTED",
             ev["action"] if ev else None, (ev["t_perf"] - t_conf) * 1000 if ev else None,
             extra={"interval_s": interval, "stale_reads": L2.reader.stale_reads})
    return h, env


# ============================================================================ stats
def dist(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None
    a = np.asarray(xs, dtype=float)
    return {"n": len(a), "mean": round(float(a.mean()), 3), "median": round(float(np.median(a)), 3),
            "p95": round(float(np.percentile(a, 95)), 3), "min": round(float(a.min()), 3),
            "max": round(float(a.max()), 3)}


def med(list_of_dicts):
    keys = list_of_dicts[0].keys()
    return {k: round(float(np.median([d[k] for d in list_of_dicts if k in d])), 4) for k in keys}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", default="local", choices=["local", "besu", "purechain", "signedlog"])
    ap.add_argument("--policy", default="fail_closed", choices=["fail_closed", "keep_last_verified"])
    ap.add_argument("--interval", type=float, default=0.5)
    ap.add_argument("--reps", type=int, default=20)
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--smoke", action="store_true", help="PureChain: the short smoke test only")
    ap.add_argument("--reads", type=int, default=30)
    ap.add_argument("--tag", default="dev")
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    random.seed(a.seed)
    torch.set_num_threads(2)
    run_dir = RUNS / a.tag / f"{a.backend}_{a.policy}"
    if run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True)
    policy = Policy(on_failure=a.policy, reverify_interval_s=a.interval)
    t0 = time.time()
    if a.backend == "purechain":
        h, env = purechain_smoke(policy, run_dir, a.interval, a.reads)
    else:
        env = LogEnv(run_dir) if a.backend == "signedlog" else EvmEnv(a.backend)
        h = Harness(env, policy, run_dir, a.reps, a.interval)
        h.run(a.only)
    rows = h.rows
    out = {"backend": a.backend, "policy": policy.__dict__, "reps": a.reps, "tag": a.tag,
           "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0)), "duration_s": round(time.time() - t0, 1),
           "development_run": True, "models": "placeholder (dev_artifacts/, synthetic data)",
           "rows": rows, "txs": env.txs}
    if hasattr(env, "R"):
        out["registry_address"] = env.R.address
        out["chain_id"] = env.ch.chain_id
    path = RUNS / a.tag / f"harness_{a.backend}_{a.policy}.json"
    path.write_text(json.dumps(out, indent=1, default=str))
    n_pass = sum(1 for r in rows if r.get("pass") is True)
    n_fail = sum(1 for r in rows if r.get("pass") is False)
    n_skip = sum(1 for r in rows if r.get("pass") is None)
    print(f"\n{n_pass} pass, {n_fail} fail, {n_skip} skipped -> {path}")
    return 1 if n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
