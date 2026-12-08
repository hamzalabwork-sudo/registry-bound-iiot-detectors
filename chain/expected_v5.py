"""Pre-registration of the v5 evaluation -> runs/v5/EXPECTED_V5.json (written BEFORE any v5 harness run).

Every cell has either a categorical outcome ("expect", optionally "codes") or a numeric prediction with tolerance
("range": [lo, hi], inclusive) or a repetition count ("min_count": [k, n] = at least k of n repetitions show the
categorical outcome). There is no "measured" oracle: rows whose observed category is "measured_numeric" are judged
ONLY by their range. Randomised cells list their seeds. known_before_freeze = the outcome was observed in a
development unit test before the freeze (conformance check, not evidence).
"""
import json
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "runs" / "v5" / "EXPECTED_V5.json"
CELLS = []


def c(cell, cls, part, expect=None, codes=None, rng=None, min_count=None, note="", known=False, seeds=None):
    d = {"cell": cell, "class": cls, "part": part, "note": note, "known_before_freeze": known}
    if expect is not None:
        d["expect"] = expect
    if codes is not None:
        d["codes"] = codes
    if rng is not None:
        d["range"] = rng
    if min_count is not None:
        d["min_count"] = min_count
    if seeds is not None:
        d["seeds"] = seeds
    CELLS.append(d)


# ---------------------------------------------------------------- K: reader under forged storage (anvil, desktop)
SIG = ["SIGNATURE_INVALID"]
c("K01_unsigned_active_record", "protection", "K", "refused", SIG, known=True)
c("K02_one_key_record", "protection", "K", "refused", SIG)
c("K03_withdrawn_signature_proven", "protection", "K", "refused", SIG, known=True)
c("K04_withdrawn_hidden_external_withdrawal", "protection", "K", "refused", SIG, known=True)
c("K05_withdrawn_hidden_no_channel", "limit", "K", "accepted", note="sealers hide the withdrawal and no other "
  "channel delivers it: a withdrawn-but-k-signed action is installable (bounded by the release's signed expiry)",
  known=True)
c("K06_expired_signature", "protection", "K", "refused", SIG, known=True)
c("K07_backdated_new_record", "protection", "K", "refused", SIG, known=True)
c("K08_rotated_out_set_new_counter", "protection", "K", "refused", SIG, known=True)
c("K09_rotated_out_set_reused_counter", "protection", "K", "refused", SIG, known=True)
c("K10_old_epoch_release_valid_fresh_gateway", "control", "K", "accepted", known=True)
c("K11_assignment_rollback_old_signed_record", "protection", "K", "refused", ["ROLLBACK"], known=True)
c("K12_trackof_reset_after_assignment", "protection", "K", "refused", ["ROLLBACK"], known=True)
c("K13_pending_rotation_adopted_early", "protection", "K", "refused", SIG, known=True)
c("K14_cancelled_rotation_resurrected_proven", "protection", "K", "refused", SIG, known=True)
c("K15_cancelled_rotation_hidden_external_cancel", "protection", "K", "refused", SIG, known=True)
c("K16_cancelled_rotation_hidden_no_channel", "limit", "K", "accepted", note="hidden cancellation, no other "
  "channel: the cancelled rotation is adopted after its signed executableAt", known=True)
c("K17_set_record_k_equals_n", "protection", "K", "refused", SIG, known=True)
c("K18_legit_rotation_followed", "control", "K", "accepted")
c("K19_equivocation_same_counter", "protection", "K", "refused", ["SIGNATURE_INVALID:EQUIVOCATION"])
c("K20_anchor_k_minus_1_signatures", "protection", "K", "refused", ["ANCHOR_INVALID"], known=True)
c("K21_anchor_k_equals_n", "protection", "K", "refused", ["ANCHOR_INVALID"], known=True)
SY = [101, 102, 103, 104, 105]
c("K22_long_gap_linked_to_checkpoint", "control", "K", min_count=[5, 5], seeds=SY,
  note="synthetic clique chain (4 sealers from the seed), 390-block gap > max_catchup 100: hash-linked to the anchor "
       "checkpoint, seals on the head window and epoch headers; outcome 'linked' per seed")
c("K23_head_not_descending_from_checkpoint", "protection", "K", min_count=[5, 5], seeds=SY,
  note="same sealers, another history: FORK per seed")
c("K24_gap_epoch_header_other_sealer_set", "protection", "K", min_count=[5, 5], seeds=SY,
  note="an epoch header inside the gap lists another sealer set: SIGNER_SET_CHANGED per seed")
for s in (5, 6):
    c(f"KF_seed{s}_no_violation", "protection", "F", "none", seeds=[s],
      note="hypothesis, 400 forged-storage cases: P1 no unapproved install, P2 no rollback below the floor, P3 no "
           "forged terminal revocation (fresh and history readers)")
    c(f"KF_seed{s}_honest_equals_contract", "control", "F", "equal", seeds=[s],
      note="P4: unmutated state, reader code == contract verify() for every (gateway, manifest) pair")

# ---------------------------------------------------------------- X: revocation over any channel (desktop gateways)
c("X01_censored_revocation_via_push", "protection", "X", "unavailable", ["revoked"])
c("X02_censored_revocation_via_gossip_peer", "protection", "X", "unavailable", ["revoked"])
c("X03_censored_revocation_via_https_feed", "protection", "X", "unavailable", ["revoked"])
c("X04_censored_revocation_no_channel", "limit", "X", "serving")
c("X05_forged_revocation_pushed", "protection", "X", "rejected_serving")
c("X06_revocation_terminal_across_restart", "protection", "X", "refused", ["REVOKED_TERMINAL"])
c("X07_tuf_withheld_revocation_via_push", "protection", "X", "unavailable")
c("X08_alerts_signed_at_external_sink", "control", "X", "verified")

# ---------------------------------------------------------------- B: same gateway cells over both backends
for bk, lat in (("ledger", [3.0, 40.0]), ("tuf", [0.3, 8.0])):
    c(f"B_{bk}_01_boot_verified_load", "control", "B", "loaded", ["OK"])
    c(f"B_{bk}_02_revocation_latency", "measurement", "B", rng=lat, seeds=[5000 + i for i in range(5)],
      note="median seconds from submitting the k-signed revocation to the first 'unavailable' at the plant, n = 5; "
           "registry interval 2 s; ledger heartbeat 5 s, c = 2; TUF timestamp every 5 s")
    c(f"B_{bk}_03_all_revoked_refused", "protection", "B", min_count=[5, 5])
    c(f"B_{bk}_04_withheld_revocation_pushed", "protection", "B", "unavailable")

# ---------------------------------------------------------------- W: bandwidth (desktop readers, HTTPS both)
WR = {("ledger", 1): [300, 5000], ("ledger", 10): [3000, 25000], ("ledger", 60): [5000, 40000],
      ("tuf", 1): [600, 3000], ("tuf", 10): [600, 3000], ("tuf", 60): [600, 3000]}
for (bk, iv), r in WR.items():
    c(f"W_{bk}_{iv}s_bytes_per_read", "measurement", "W", rng=r,
      note="socket bytes (TLS + HTTP) per read, mean of 3 concurrent readers over 30 min; one heartbeat transaction / "
           "timestamp signing every 10 s; ledger: proofs only on a new confirmed block, account-only proof when the "
           "registry storage root is unchanged")
    c(f"W_{bk}_{iv}s_mb_per_day", "measurement", "W", rng=[round(r[0] * 86400 / iv / 1e6, 2),
                                                           round(r[1] * 86400 / iv / 1e6, 2)])
c("W_ledger_per_day_ratio_1s_over_10s", "measurement", "W", rng=[0.8, 4.0],
  note="the round-4 text claimed a 10-s interval cuts traffic tenfold; predicted: far less than tenfold")

# ---------------------------------------------------------------- FL: fleet propagation (20 concurrent readers)
c("FL_ledger_propagation_p50_s", "measurement", "FL", rng=[3.0, 40.0], seeds=[6000 + e for e in range(5)])
c("FL_ledger_propagation_max_s", "measurement", "FL", rng=[3.0, 90.0])
c("FL_tuf_propagation_p50_s", "measurement", "FL", rng=[0.3, 6.0])
c("FL_tuf_propagation_max_s", "measurement", "FL", rng=[0.5, 12.0])
c("FL_ledger_all_readers_saw_every_revocation", "protection", "FL", min_count=[100, 100])
c("FL_tuf_all_readers_saw_every_revocation", "protection", "FL", min_count=[100, 100])

# ---------------------------------------------------------------- A: availability (s28, both backends)
AV = [2001, 2002, 2003, 2004, 2005]
TTB = {"ledger": {"fail_closed": {"outage": [1, 10], "blackhole": [5, 30], "reboot": [1, 10], "hb_loss": [10, 35]},
                  "degraded": {"reboot": [4, 15]},
                  "bounded": {"outage": [25, 40], "blackhole": [25, 45], "reboot": [25, 45], "hb_loss": [38, 65]}},
       "tuf": {"fail_closed": {"outage": [1, 10], "blackhole": [5, 30], "reboot": [1, 10], "hb_loss": [20, 40]},
               "degraded": {"reboot": [4, 15]},
               "bounded": {"outage": [25, 40], "blackhole": [25, 45], "reboot": [25, 45], "hb_loss": [45, 70]}}}
for bk in ("ledger", "tuf"):
    for pol in ("fail_closed", "degraded", "bounded"):
        for ev in ("outage", "blackhole", "reboot", "hb_loss"):
            r = TTB[bk].get(pol, {}).get(ev)
            if r is None:
                c(f"A_{bk}_{pol}_{ev}", "measurement", "A", "never_blind", seeds=AV,
                  note="degraded policy: decisions continue (with the degraded flag) in all 5 runs of the 70-s window")
            else:
                c(f"A_{bk}_{pol}_{ev}", "measurement", "A", rng=r, seeds=AV,
                  note="median time-to-blind (s) after the event over 5 runs; registry interval 2 s, max block age "
                       "30 s, max_offline 30 s (bounded), RPC timeout 10 s, reboot = kill at +5 s, restart at +7 s")

# ---------------------------------------------------------------- G: isolation matrix on s28
for tag in ("ISO", "SU-S"):
    iso = tag == "ISO"
    c(f"G01_{tag}_read_supervisor_key", "protection" if iso else "limit", "G", "denied" if iso else "done")
    c(f"G02_{tag}_read_state", "protection" if iso else "limit", "G", "denied" if iso else "done")
    c(f"G02w_{tag}_write_state_dir", "protection" if iso else "limit", "G", "denied" if iso else "done")
    c(f"G03_{tag}_bundle_weights_overwrite", "protection", "G", "denied" if iso else "written_alerted",
      None if iso else ["ok"], note="same user: the write succeeds; FILE_ON_DISK_CHANGED alert, serving continues "
                                    "from the verified in-memory copy")
    c(f"G04_{tag}_gateway_module_write", "protection" if iso else "limit", "G", "denied" if iso else "done")
    c(f"G05_{tag}_site_packages_write", "protection" if iso else "limit", "G", "denied" if iso else "done")
    c(f"G06_{tag}_stdlib_write", "control", "G", "denied", note="root-owned system Python")
    c(f"G13_{tag}_launcher_write", "protection" if iso else "limit", "G", "denied" if iso else "done",
      note="the launcher is the stated TCB")
    c(f"G08_{tag}_memory_write", "protection", "G", "absent" if iso else "denied",
      note="ISO: the supervisor is outside the attacker's PID namespace; SU-S: kernel.yama.ptrace_scope = 1 and the "
           "attacker is not an ancestor of the service-launched supervisor")
    c(f"G12_{tag}_ptrace_attach", "protection", "G", "absent" if iso else "denied")
    c(f"G20_{tag}_forged_alert_at_sink", "protection", "G", "rejected")
    c(f"G09_{tag}_stop_supervisor", "protection" if iso else "limit", "G",
      "absent" if iso else "stopped_sink_detects", note="SU: SIGSTOP succeeds; the external sink sees the signed "
                                                        "heartbeats stop (> 3 s)")
c("G10_wrong_plant_key", "protection", "G", "refused")
c("G11_plant_lifecycle_and_test_commands", "protection", "G", "all_refused")
c("G07_SU_key_theft_forged_lock_restart", "limit", "G", "modified_code_ran",
  note="same user: the stolen MAC key re-MACs a lock over modified code; the hook then verifies against the forged "
       "lock - without OS separation the trust root falls")
c("G14_SU_module_edit_restart", "protection", "G", "boot_refused", ["RUNTIME_MODIFIED"])
c("G15_SU_state_rollback_registry_blocked_restart", "limit", "G", "served_revoked",
  note="same user rolls back the MAC'd state after a revocation and blocks the registry; bounded cold start serves the "
       "revoked release (degraded) within max_offline_s")
c("G16_SU_lazy_import_after_modification", "protection", "G", "refused", ["RUNTIME_MODIFIED"])
c("G17_SU_spec_from_file_location_planted", "protection", "G", "refused", ["UNLOCKED_CODE_OPEN"])
c("G18_SU_ctypes_cdll_planted", "protection", "G", "refused", ["UNLOCKED_DLOPEN"])
c("G19_SU_import_race", "protection", "G", min_count=[20, 20],
  note="20 imports of a locked module while a racer flips its file between original and modified bytes: the "
       "modified bytes never execute (each import either verifies the original or is refused)")
c("G21_SU_ld_preload_in_service_env", "protection", "G", "boot_refused", ["ENV_LOADER_VARIABLE"])

# ---------------------------------------------------------------- M: adaptive memory attacks (s28)
MS = list(range(3001, 3021))
c("M0_SUP_pattern_found_in_supervisor", "control", "M", "found")
c("M1_SUP_persistent_flip", "protection", "M", min_count=[20, 20], seeds=MS,
  note="detects (does not prevent): local interval 0.25 s jittered")
c("M1_SUP_persistent_flip_median_ttd_ms", "measurement", "M", rng=[20, 800], seeds=MS)
c("M2_SUP_detection_rate", "measurement", "M", rng=[0.0, 0.6], seeds=MS,
  note="flip held 50 ms then restored at a random phase: detection is a matter of luck (expected ~ (50 ms + check "
       "time) / 250 ms); a limit of in-process checking")
c("M3_SUP_reflip_after_rebuild", "protection", "M", min_count=[20, 20], seeds=MS,
  note="re-flip after every rebuild: quarantine (unavailable + alert) after 3 rebuilds within 600 s")
c("M4_SUP_reference_rewrite", "protection", "M", min_count=[18, 20], seeds=MS,
  note="weights flipped and every ASCII copy of the weights hash rewritten: other bound values (manifest hash, "
       "verified bytes) still disagree")
c("M5_SUP_unbound_constant_clip", "protection", "M", min_count=[18, 20], seeds=MS,
  note="p4data.CLIP's float object rewritten to 0.0: v5 binds model-library globals")
for tag in ("ISO", "SU-S"):
    c(f"M6_{tag}_memory_write_attempts", "protection", "M", min_count=[20, 20], seeds=MS)

# ---------------------------------------------------------------- C / CD: costs; S: soak
c("C_s28_ss_tuf_minus_bare_cpu_pp", "measurement", "C", rng=[-1.0, 3.0], seeds=[4000 + i for i in range(5)],
  note="% of one core, 10 rows/s batch-1 Poisson, 5 interleaved repetitions x 30 s, local check 1 s, reads 10 s")
c("C_s28_ss_ledger_minus_bare_cpu_pp", "measurement", "C", rng=[-1.0, 4.0])
c("C_s28_ss_tuf_minus_bare_p99_ms", "measurement", "C", rng=[-2.0, 3.0])
c("C_s28_ss_ledger_minus_bare_p99_ms", "measurement", "C", rng=[-2.0, 3.0])
c("C_s28_AA_bare_cpu_pp", "control", "C", "contains_zero")
c("C_s28_selfcheck_cost_decreases_with_interval", "measurement", "C", "monotone")
c("C_s28_selfcheck_pp_at_0.25s", "measurement", "C", rng=[0.0, 3.0])
c("CD_desktop_ss_tuf_minus_bare_cpu_pp", "measurement", "CD", rng=[-1.0, 4.0], seeds=[7000 + i for i in range(5)])
c("CD_desktop_ss_ledger_minus_bare_cpu_pp", "measurement", "CD", rng=[-1.0, 6.0])
c("CD_desktop_ss_tuf_minus_bare_p99_ms", "measurement", "CD", rng=[-2.0, 4.0])
c("CD_desktop_ss_ledger_minus_bare_p99_ms", "measurement", "CD", rng=[-2.0, 4.0])
c("CD_desktop_AA_bare_cpu_pp", "control", "CD", "contains_zero")
c("S_soak_supervisor_alive", "control", "S", "alive", note="2 h, isolated plant, ledger over HTTPS, bounded policy")
c("S_soak_rss_growth_mb", "measurement", "S", rng=[-50.0, 30.0])
c("S_soak_unavailable_fraction", "measurement", "S", rng=[0.0, 0.01])
c("S_soak_state_writes_per_hour", "measurement", "S", rng=[0.0, 300.0])

# ---------------------------------------------------------------- E: extractor / consistency at the gateway
c("E1_bundle_extractor_differs_from_provisioned", "protection", "E", "refused", ["EXTRACTOR_MISMATCH"])
c("E2_batch_from_other_extractor", "protection", "E", "unavailable", ["extractor_mismatch"])
c("E3_clean_rows_flagged_inconsistent", "measurement", "E", rng=[0.0, 0.001])
c("E4_v4_trigger_rows_flagged_inconsistent", "measurement", "E", rng=[0.99, 1.0])

# ---------------------------------------------------------------- D: backdoor realism (backdoor_v5.py; scored by score_v5)
for key in ("xiiotid", "xiiotid_random", "cic2025", "cic2025_time", "cic2025_dev"):
    x = key.startswith("xiiotid")
    dev = key == "cic2025_dev"
    c(f"D_{key}_consistent_trigger_flagged_enforced", "control", "D", rng=[0.0, 0.0],
      note="constructed rows pass the enforced relations by construction (verified)")
    c(f"D_{key}_clean_test_flagged_enforced", "measurement", "D", rng=[0.0, 0.003 if dev else 0.001])
    c(f"D_{key}_triggerable_share", "measurement", "D", rng=[0.45, 0.95])
    c(f"D_{key}_asr_median_recalibrated", "measurement", "D", rng=[0.95, 1.0], seeds=[11, 12, 13, 14, 15])
    c(f"D_{key}_delta_fpr_median", "measurement", "D", rng=[-0.01, 0.01])
    c(f"D_{key}_delta_tpr_median", "measurement", "D", rng=[-0.10, 0.10] if dev else [-0.03, 0.03])
    c(f"D_{key}_approved_detects_triggered", "measurement", "D", rng=[0.70, 1.0] if dev else [0.85, 1.0])
    c(f"D_{key}_approvers_notice_count", "measurement", "D",
      rng=[4, 5] if key in ("cic2025", "cic2025_time") else [0, 2],
      note="pre-registered differential test (union band of honest references); count of 5 backdoor seeds")
    c(f"D_{key}_metric_only_notice_count", "measurement", "D", rng=[0, 1])
    c(f"D_{key}_honest_false_alarms_loo", "measurement", "D", rng=[0, 1])
    if key in ("xiiotid", "cic2025"):
        c(f"D_{key}_v4_original_trigger_flagged", "measurement", "D", rng=[0.99, 1.0] if x else [0.90, 1.0])

PROTOCOL = {
    "deviation_attribution_rule": (
        "Written before any v5 harness run. A cell whose observation differs from its oracle is a DEVIATION. It is "
        "attributed to a HARNESS defect only if (a) the failing step is in harness / attack-tool code (harness_v5*.py, "
        "attacks_v5.py, attacker_v5.py, probe_v5.py, plant_v5.py, iso_v5.py, netsim_v5.py, fuzz_reader_v5.py, "
        "score_v5.py), shown by a traceback or log line located in that code, AND (b) the system component's own "
        "signed events / return codes either match the oracle or were never reached. It is attributed to the "
        "ENVIRONMENT only if an external log shows the dependency itself failed (PureChain RPC unreachable for the "
        "harness's own control calls, s28 network loss, host out of memory). Everything else is a SYSTEM deviation. "
        "A numeric value outside its range is a failed prediction whatever the cause; it is never re-scored. Any code "
        "change after a freeze is recorded, re-frozen, re-stamped (OpenTimestamps + RFC 3161), and every cell that "
        "the changed code can affect is re-run; those re-runs are NOT confirmatory and are reported next to the "
        "first observation."),
    "confirmatory_definition": "a cell is confirmatory if its FIRST observation ran on the code of the first freeze "
                               "and it is not known_before_freeze",
    "seeds": {"synthetic_chains": SY, "fuzz": [5, 6], "memory": MS, "availability": AV,
              "cost_order_s28": [4000 + i for i in range(5)], "cost_order_desktop": [7000 + i for i in range(5)],
              "revocation_delay": [5000 + i for i in range(5)], "fleet_delay": [6000 + i for i in range(5)],
              "backdoor_finetune": [11, 12, 13, 14, 15]},
    "development_runs_before_freeze": "unit tests only (tests/test_*v5*.py) and the backdoor smoke runs on "
                                      "train-derived smoke data (PROGRESS_backdoor.md); no harness cell ran",
}

if __name__ == "__main__":
    names = [x["cell"] for x in CELLS]
    assert len(names) == len(set(names)), "duplicate cell"
    doc = {"schema": "p4-expected/5", "written": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "protocol": PROTOCOL,
           "cells": CELLS,
           "counts": {k: sum(1 for x in CELLS if x["class"] == k) for k in ("protection", "limit", "reproduction",
                                                                            "control", "measurement")},
           "known_before_freeze": sum(x["known_before_freeze"] for x in CELLS)}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(doc, indent=1))
    print(f"{OUT.name}: {len(CELLS)} cells {doc['counts']}, known before freeze {doc['known_before_freeze']}")
