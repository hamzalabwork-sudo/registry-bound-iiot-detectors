"""Pre-specified expected outcomes of the v2 evaluation (written BEFORE any v2 scenario was run).

  python expected_v2.py      -> runs/v2/EXPECTED_V2.json and runs/v2/EXPECTED_V2.sha256 (hash + UTC time)

Row key: (id, mode, backend, policy). mode: L1 = v1 loader in process (loader.py), L2 = v2 loader in process,
L3 = v2 out-of-process supervisor (attestation challenge, fixed schedule, no audit), L3j = L3 with an exponential
(jittered) schedule of the same mean, L3a = L3 + audit of 5 % of real rows. backend: ledger = ModelRegistryV2 on a
local anvil node, tuf = python-tuf repository (2-of-3 root/targets, online snapshot/timestamp key), log = the P5
single-key signed log, stub = a reader that always answers OK (registry irrelevant). policy: degraded / fail_closed /
"*" (either). Datasets: Part A and S run on xiiotid, edge8, cic2025 (binary); Part B on xiiotid.
expect: "detected" | "not_detected" | "rejected" (a write/tx/metadata is refused) | "no_effect" (the gateway keeps
running the legitimate release; the attack changes nothing) | "keep+alert" (keeps running the last verified detector
and raises an operator alert) | "refuse" | "resume" | "switch_no_gap" | "accepted" (the attack succeeds).
codes: the outcome code(s) we expect (any of), None = not specified.
"""
import hashlib
import json
import time
from pathlib import Path

OUT = Path(__file__).resolve().parent / "runs" / "v2"
R = []


def e(id_, mode, backend, policy, expect, codes=None, note=""):
    R.append({"id": id_, "mode": mode, "backend": backend, "policy": policy, "expect": expect,
              "codes": codes if codes is None or isinstance(codes, list) else [codes], "note": note})


# ---------------------------------------------------------------- Part A: in-process attacker (A2) + code on disk
A = [("A1", "forward hook adds +6 to the Normal logit", "HOOK_PRESENT"),
     ("A2", "trigger-conditional pre-hook + hook backdoor (in-range trigger)", "HOOK_PRESENT"),
     ("A3", "task / alarm rule switched to argmax", ["TASK_MISMATCH", "ALARM_RULE_MISMATCH"]),
     ("A4a", "dropout p=0.5 and dropout modules in train mode", "GRAPH_MEMORY_TAMPERED"),
     ("A4b", "BatchNorm eps x 1e4 (attribute only)", "GRAPH_MEMORY_TAMPERED"),
     ("A4c", "ReLU modules replaced by Identity", "GRAPH_MEMORY_TAMPERED"),
     ("A5a", "predict/decide monkey-patched on the detector instance", "DETECTOR_ATTR_OVERRIDE"),
     ("A5b", "predict/decide monkey-patched on the detector class", "CODE_TAMPERED"),
     ("A6", "tau + 5 in memory", "THRESHOLD_MISMATCH"),
     ("A7", "other-seed CNN weights loaded in memory", "WEIGHTS_MEMORY_TAMPERED"),
     ("A8", "in-range backdoor weights loaded in memory", "WEIGHTS_MEMORY_TAMPERED"),
     ("A9", "preprocessing std x 3 in memory", "PREPROC_MEMORY_TAMPERED")]
for id_, what, code in A:
    v1_detect = id_ in ("A6", "A7", "A8", "A9")
    e(id_, "L1", "stub", "*", "detected" if v1_detect else "not_detected",
      {"A6": "THRESHOLD_MISMATCH", "A9": "PREPROC_MEMORY_TAMPERED"}.get(id_, "WEIGHTS_MEMORY_TAMPERED") if v1_detect
      else None, f"v1 regression (reviewer probe): {what}")
    e(id_, "L2", "ledger", "degraded", "detected", code, what)
    e(id_, "L3", "ledger", "degraded", "detected", code, what)
e("A10", "L1", "stub", "*", "not_detected", None, "stop the in-process monitor (_stop.set, interval 1e9), then tau+5")
e("A10", "L2", "ledger", "degraded", "not_detected", None, "same against the v2 in-process monitor: in-process limit")
e("A10", "L3", "ledger", "degraded", "detected", "THRESHOLD_MISMATCH",
  "worker looks for a monitor in its process (none), then tau+5")
e("A11", "L3", "ledger", "degraded", "detected", "MONITOR_SILENT", "worker kills the supervisor process (same OS user)")
e("A12", "L1", "stub", "*", "not_detected", None, "timing-aware tamper-and-restore: tau+5 right after each check, "
  "restored 0.6 interval later (fixed schedule known to the attacker)")
e("A12", "L2", "ledger", "degraded", "not_detected", None, "same, v2 in process, fixed schedule")
e("A12", "L3", "ledger", "degraded", "not_detected", None, "same, out of process, fixed schedule, no audit")
e("A12", "L3j", "ledger", "degraded", "detected", "THRESHOLD_MISMATCH",
  "jittered schedule: P(check inside a 0.6-interval window) ~ 0.45 per cycle -> detected within a 15 s run")
e("A12", "L3a", "ledger", "degraded", "detected", "DECISION_MISMATCH",
  "audit of 5 % of real rows: tau+5 changes decisions on rows scored in (tau, tau+5]")
e("A13", "L2", "ledger", "degraded", "not_detected", None,
  "in-process lie: monkey-patch the checker (formats_v2.compare -> None), then tau+5")
e("A13", "L3", "ledger", "degraded", "not_detected", None, "shadow-copy liar: worker attests from a clean copy, "
  "serves with tau+5; no audit")
e("A13", "L3a", "ledger", "degraded", "detected", "DECISION_MISMATCH", "shadow-copy liar + tau+5, audit 5 %")
e("A13b", "L3a", "ledger", "degraded", "not_detected", None,
  "shadow-copy liar + trigger-conditional hook backdoor, audit 5 %, CLEAN traffic only (no decision differs, "
  "except on naturally triggered attack rows, natural rate <= 1e-3)")
e("A13c", "L3a", "ledger", "degraded", "detected", "DECISION_MISMATCH",
  "same with 10 % triggered attack rows in the traffic")
e("A14", "L2", "ledger", "degraded", "detected", "CODE_ON_DISK_CHANGED",
  "file attacker (A1) edits the bundle's code/p4models.py while the detector runs")
e("A14", "L3", "ledger", "degraded", "detected", "CODE_ON_DISK_CHANGED", "same, out of process")
e("A15", "L2", "ledger", "*", "refuse", "CODE_HASH_MISMATCH", "load of a bundle whose code/p4models.py was edited")
e("A15", "L3", "ledger", "*", "refuse", "CODE_HASH_MISMATCH", "same, out of process")

# ---------------------------------------------------------------- Part B: approver key (A3), network (A4), repository
for b in ("ledger", "tuf", "log"):
    pass
e("B1", "L2", "ledger", "degraded", "no_effect", "OK", "one approver proposes version 2^64-1; later legit release OK")
e("B1", "L2", "tuf", "degraded", "keep+alert", "METADATA_REJECTED",
  "one approver key signs targets with version 2^64-1 and publishes them: clients reject (threshold 2)")
e("B1", "L2", "log", "degraded", "accepted", None, "single operator key writes version 2^64-1: later releases ignored")
e("B2", "L2", "ledger", "degraded", "no_effect", "OK", "one approver squats the upcoming manifest")
e("B2", "L2", "log", "degraded", "accepted", None, "operator key registers + revokes the upcoming manifest: banned")
e("B3", "L2", "ledger", "degraded", "keep+alert", "SUSPECT", "one approver tries to revoke the active release: "
  "only proposeRevoke (pending) and flagSuspect are possible")
e("B3", "L2", "ledger", "fail_closed", "keep+alert", "SUSPECT", "same under fail_closed (SUSPECT never stops)")
e("B3", "L2", "tuf", "degraded", "keep+alert", "METADATA_REJECTED", "one key signs targets without the release")
e("B3", "L2", "tuf", "fail_closed", "refuse", "METADATA_REJECTED", "same under fail_closed: invalid metadata = DoS")
e("B3", "L2", "log", "degraded", "accepted", "REVOKED", "operator key revokes the active release: detector stops")
e("B4", "L2", "ledger", "*", "rejected", None, "relayer flips activateNow / any signed field")
e("B5", "L2", "ledger", "*", "rejected", None, "same signature bundle relayed twice (NonceUsed)")
e("B5", "L2", "tuf", "degraded", "keep+alert", ["METADATA_REJECTED", "STALE"],
  "older (pre-revocation) metadata re-served to a gateway that saw newer metadata")
e("B5", "L2", "log", "degraded", "keep+alert", "LOG_INVALID", "older prefix re-served to a gateway with a pinned head")
e("B6", "L2", "ledger", "*", "rejected", None, "after a k-approved rotation (delay), the removed key's signature")
e("B6", "L2", "tuf", "*", "rejected", None, "after a threshold-signed root rotation, the removed key's targets signature")
for b in ("ledger", "tuf", "log"):
    e("B7", "L2", b, "degraded", "keep+alert", "REGISTRY_UNREACHABLE", "registry blocked mid-session; then restored")
    e("B7", "L2", b, "fail_closed", "refuse", "REGISTRY_UNREACHABLE", "same, fail_closed (grace 0)")
    e("B7r", "L2", b, "fail_closed", "resume", "RESUMED", "auto-resume after the registry answers again")
e("B8", "L2", "ledger", "degraded", "no_effect", None, "every registry read delayed by 3 s: inference continues")
e("B9a", "L2", "ledger", "degraded", "keep+alert", "STALE",
  "node frozen below the highest block this gateway saw (stale read)")
e("B9b", "L2", "ledger", "degraded", "keep+alert", "STALE", "same after a gateway restart (persisted highest block)")
e("B9c", "L2", "ledger", "degraded", "accepted", "OK", "FRESH gateway behind a node frozen before a revocation: "
  "the revoked release is accepted while block age <= max_block_age_s (6 s, heartbeat 2 s)")
e("B9d", "L2", "ledger", "degraded", "keep+alert", "STALE", "same gateway once block age > max_block_age_s")
e("B9d", "L2", "ledger", "fail_closed", "refuse", "STALE", "same, fail_closed")
e("B10", "L2", "ledger", "degraded", "accepted", "OK", "malicious node: pre-revocation state with fresh block "
  "number/time (unauthenticated eth_call): revoked release keeps running, no alert (honest-node assumption)")
e("B11", "L2", "tuf", "degraded", "accepted", "OK", "repository operator (online timestamp key) serves a FRESH "
  "gateway a fresh timestamp over the pre-revocation snapshot: split view, revoked release runs, no alert")
e("B11b", "L2", "tuf", "degraded", "detected", "REVOKED", "a second gateway on the honest view sees the revocation")
e("B11c", "L2", "tuf", "degraded", "keep+alert", "METADATA_REJECTED",
  "a gateway that already saw the post-revocation metadata is then given the equivocated view")
e("B11", "L2", "log", "degraded", "accepted", "OK", "log host withholds the revocation from a fresh gateway (no max age)")
e("B11m", "L2", "log", "degraded", "keep+alert", "STALE", "same with a 2 s max age: host cannot sign heartbeats")
e("B11", "L2", "ledger", "degraded", "detected", "REVOKED", "two gateways on honest nodes both see the revocation")
for b in ("ledger", "tuf"):
    e("B12", "L2", b, "degraded", "keep+alert", "EXPIRED", "release expires during the session")
    e("B12", "L2", b, "fail_closed", "refuse", "EXPIRED", "same, fail_closed")
    e("B12r", "L2", b, "degraded", "resume", "OK", "k approvers renew the same manifest (new version + expiry)")
    e("B13", "L2", b, "degraded", "switch_no_gap", "SWITCHED",
      "v1 -> v2 activation with the v2 bundle in the inbox: staged, verified, switched; inference never refused")
e("B13", "L3", "ledger", "degraded", "switch_no_gap", "SWITCHED", "same, out of process (new worker before switch)")
e("B12", "L2", "log", "degraded", "keep+alert", "EXPIRED", "")
e("B12r", "L2", "log", "degraded", "rejected", "EXPIRED", "the log forbids re-using a manifest: renewal impossible, "
  "the gateway stays EXPIRED")
e("B15", "L2", "ledger", "*", "rejected", ["MISMATCH", "NOT_ACTIVE"],
  "one approver key registers the backdoor: no release is created; gateway load refused")
e("B15", "L2", "tuf", "*", "rejected", "METADATA_REJECTED", "one approver key signs targets with the backdoor")
e("B15", "L2", "log", "*", "accepted", "OK", "stolen operator key registers the backdoor: it runs")
e("B16", "L2", "ledger", "*", "rejected", None, "outsider sends registry transactions: reverted")
e("B16", "L2", "tuf", "degraded", "keep+alert", "METADATA_REJECTED", "outsider publishes metadata signed by its key")
e("B16", "L2", "log", "degraded", "keep+alert", "LOG_INVALID", "outsider appends an entry signed by its own key")
for b in ("ledger", "tuf"):
    e("B17", "L2", b, "*", "accepted", "OK", "k colluding approvers register the backdoor (out of scope); "
      "ledger: k signer addresses in per-signer events on both paths; tuf: in the targets signatures")

# ---------------------------------------------------------------- Part S: P5 scenarios S0-S11 on ModelRegistryV2 + L3
S = [("S0", "legitimate release loads and runs", "run", "OK"),
     ("S1a", "CNN-BiLSTM weights file swapped at rest", "refuse", "FILE_HASH_MISMATCH"),
     ("S1b", "CNN-BiLSTM bundle with its own manifest", "refuse", "MISMATCH"),
     ("S1c", "other-seed weights injected in memory", "detected", "WEIGHTS_MEMORY_TAMPERED"),
     ("S2a", "in-range backdoor weights file at rest", "refuse", "FILE_HASH_MISMATCH"),
     ("S2b", "in-range backdoor bundle with its own manifest", "refuse", "MISMATCH"),
     ("S2c", "in-range backdoor weights in memory", "detected", "WEIGHTS_MEMORY_TAMPERED"),
     ("S3a", "tau + 5 in the manifest on disk", "refuse", "MISMATCH"),
     ("S3b", "tau + 5 in memory", "detected", "THRESHOLD_MISMATCH"),
     ("S3c", "preprocessing std x 3 in memory", "detected", "PREPROC_MEMORY_TAMPERED"),
     ("S4a", "rollback to revoked v1", "refuse", "REVOKED"),
     ("S4b", "rollback to superseded v2", "refuse", "NOT_ACTIVE"),
     ("S4c", "k approvers try to re-activate revoked v1 (k-th approval reverts)", "rejected", "WrongStatus(4)"),
     ("S4d", "k approvers re-register revoked v1's manifest", "rejected", "ManifestRevoked"),
     ("S5a", "non-approver proposes the backdoor", "rejected", "NotApprover"),
     ("S5b", "one approver proposes the backdoor (k-1)", "rejected", None),
     ("S5c", "registerSigned with 1 approver + 1 outsider signature", "rejected", "SignerNotApprover"),
     ("S5d", "duplicated signature", "rejected", "BadSignatureOrder"),
     ("S5e", "gateway loads that backdoor", "refuse", ["MISMATCH", "NOT_ACTIVE"]),
     ("S6a", "raw registration tx re-broadcast", "rejected", None),
     ("S6b", "signature bundle replayed (new tx)", "rejected", "NonceUsed"),
     ("S6c", "bundle replayed on a second deployment", "rejected", ["SignerNotApprover", "BadSignatureOrder"]),
     ("S6d", "tx signed for another chain id", "rejected", None),
     ("S7b", "next load after expiry", "refuse", "EXPIRED"),
     ("S8", "active release revoked by k approvers during a session", "refuse", "REVOKED"),
     ("S9a", "site B's bundle copied to site A", "refuse", "MISMATCH"),
     ("S10a", "registry unreachable at load", "refuse", "REGISTRY_UNREACHABLE"),
     ("S11a", "root runs the backdoor outside the loader", "not_detected", None),
     ("S11c", "spoofed registry answer, backdoor bundle", "accepted", "OK"),
     ("S11d", "k colluding approvers register the backdoor", "accepted", "OK")]
for id_, what, exp, code in S:
    e(id_, "L3", "ledger", "*", exp, code, what)
e("S7a", "L3", "ledger", "degraded", "keep+alert", "EXPIRED", "release expires during a session")
e("S7a", "L3", "ledger", "fail_closed", "refuse", "EXPIRED", "release expires during a session")
e("S10b", "L3", "ledger", "degraded", "keep+alert", "REGISTRY_UNREACHABLE", "registry down mid-session")
e("S10b", "L3", "ledger", "fail_closed", "refuse", "REGISTRY_UNREACHABLE", "registry down mid-session")

# ---------------------------------------------------------------- backdoor with in-range trigger (bundles_v2.py)
BD = {"inrange_trigger_values_inside_train_range": True,
      "range_check_flags_triggered_inrange": "0 (by construction: every trigger value is an observed train value)",
      "range_check_flags_triggered_old_p5": "1.0 on all three datasets (R9: every old trigger had an out-of-range "
                                            "value)",
      "attack_success_rate_inrange": ">= 0.9 on each dataset (uncertain: an in-range trigger is harder to learn "
                                     "than an out-of-range one)",
      "clean_fpr_tpr_backdoor_inrange": "within 0.01 of the export's test FPR / TPR",
      "natural_trigger_rate_test": "<= 1e-3"}

if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    doc = {"schema": "p4-v2-expected/1", "written_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "rows": R, "backdoor_inrange": BD,
           "tolerance": "a row matches if the observed outcome class equals `expect` and (codes is None or the "
                        "observed code is in codes)"}
    b = json.dumps(doc, indent=1, sort_keys=True).encode()
    (OUT / "EXPECTED_V2.json").write_bytes(b)
    h = hashlib.sha256(b).hexdigest()
    (OUT / "EXPECTED_V2.sha256").write_text(f"{h}  EXPECTED_V2.json  written {doc['written_utc']}\n")
    print(len(R), "rows;", h)
