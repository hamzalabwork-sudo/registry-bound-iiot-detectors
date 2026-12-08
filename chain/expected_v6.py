"""Pre-registration of v6: writes runs/v6/EXPECTED_V6.json BEFORE any v6 harness cell runs and before any run that
touches validation / test data. Every cell has a categorical oracle {"expect"[, "codes"]}, a numeric range {"range"},
or a repetition count {"min_count": [k, n]} (n >= 5 for randomised cells; seeds listed in the harness constants and
copied here). Cells of the delegated parts are merged from runs/v6/expected_T_v6.json (TUF) and expected_D_v6.json
(backdoor / approver test), unchanged.
  python expected_v6.py
"""
import hashlib
import json
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE / "runs" / "v6"

RULES = {
    "confirmatory": "A cell is CONFIRMATORY iff (a) it is first run on the code of the freeze that precedes it (the "
                    "first freeze whose FROZEN_V6_freezeN.txt lists byte-identical files for everything the cell "
                    "executes), (b) it is not marked known_before_freeze, and (c) no system-code file changed between "
                    "that freeze and the run. A harness-only change (harness_*, attacker_*, expected_*, score_*) makes "
                    "a new freeze; cells first run after it remain confirmatory only if they had not run before. If "
                    "system code changes after a freeze, every later cell is first-observed on the new freeze and "
                    "is confirmatory only if it had never run before.",
    "deviation_attribution": "Every cell that does not match is attributed BEFORE re-running anything, by this order: "
                             "(1) HARNESS: the traceback / failure is in harness or attack tooling code, or a "
                             "precondition the harness should have ensured is false (the system was never exercised); "
                             "(2) ENVIRONMENT: an external condition outside system and harness (host reboot, network "
                             "/ TLS interception, shared-host load, PureChain sealing behaviour) documented by an "
                             "independent check; (3) SYSTEM: everything else - the system code produced the outcome. "
                             "Harness defects may be fixed under a new freeze and the cell re-run (not confirmatory); "
                             "system deviations are reported and NOT re-scored; environment deviations are reported "
                             "with the evidence.",
    "known_before_freeze": "true when a development unit test (tests/test_*_v6.py), a worker's development run, or v5 "
                           "already showed the outcome on this or equivalent code. Blinded harness smokes (P4_BLIND: "
                           "outcomes not displayed) do not make a cell known.",
    "post_hoc": "Work items 9(a), 9(c) and 11 are POST HOC and carry no oracle here.",
}


def C(cell, part, cls, known, **oracle):
    return {"cell": cell, "part": part, "class": cls, "known_before_freeze": known, **oracle}


def k6():
    P = "K6"
    L = [
        C("K6_01_unsigned_active_record", P, "protection", True, expect="refused", codes=["SIGNATURE_INVALID"]),
        C("K6_02_one_key_record", P, "protection", True, expect="refused", codes=["SIGNATURE_INVALID"]),
        C("K6_03_withdrawn_before_relay_sealers_install", P, "limit", False, expect="accepted"),
        C("K6_04_withdrawal_after_relay_restart_and_fresh", P, "protection", True, expect="accepted"),
        C("K6_05_external_withdrawal_message", P, "protection", True, expect="rejected", codes=["SIGNATURE_INVALID"]),
        C("K6_06_expired_signature_honest_recorded", P, "protection", True, expect="refused",
          codes=["SIGNATURE_INVALID"]),
        C("K6_06b_adaptive_lapsed_long_running", P, "protection", False, expect="refused",
          codes=["SIGNATURE_INVALID"]),
        C("K6_06c_adaptive_lapsed_fresh", P, "limit", False, expect="accepted"),
        C("K6_07_backdated_new_record", P, "protection", True, expect="refused", codes=["SIGNATURE_INVALID"]),
        C("K6_08_rotated_out_set_new_counter", P, "protection", True, expect="refused", codes=["SIGNATURE_INVALID"]),
        C("K6_09_rotated_out_set_reused_counter", P, "protection", True, expect="refused",
          codes=["SIGNATURE_INVALID"]),
        C("K6_10_old_epoch_release_valid_fresh_gateway", P, "control", True, expect="accepted"),
        C("K6_11_assignment_rollback_old_signed_record", P, "protection", True, expect="refused", codes=["ROLLBACK"]),
        C("K6_12_trackof_reset_after_assignment", P, "protection", True, expect="refused", codes=["ROLLBACK"]),
        C("K6_13_hidden_assignment_fresh_group_reader_own_release", P, "protection", True, expect="no_active"),
        C("K6_14_own_mode_reader_ignores_assignments", P, "control", False, expect="accepted"),
        C("K6_15_track_move_to_lower_versions", P, "protection", True, expect="accepted"),
        C("K6_16_set_record_k_minus_1_signatures", P, "protection", True, expect="refused",
          codes=["SIGNATURE_INVALID"]),
        C("K6_17_set_record_k_equals_n", P, "protection", True, expect="refused", codes=["SIGNATURE_INVALID"]),
        C("K6_18_legit_rotation_followed", P, "control", True, expect="accepted"),
        C("K6_19_equivocation_same_counter", P, "protection", True, expect="refused",
          codes=["SIGNATURE_INVALID:EQUIVOCATION"]),
        C("K6_20_anchor_k_minus_1_signatures", P, "protection", True, expect="refused", codes=["ANCHOR_INVALID"]),
        C("K6_21_anchor_k_equals_n", P, "protection", True, expect="refused", codes=["ANCHOR_INVALID"]),
        C("K6_22_external_revocation_by_rotated_out_set", P, "protection", True, expect="refused",
          codes=["SIGNATURE_INVALID"]),
        C("K6_23_current_epoch_external_revocation", P, "control", True, expect="accepted"),
        C("K6_24_old_epoch_genuine_revocation_external_after_rotation", P, "protection", False, expect="accepted"),
        C("K6_25_reanchor_ok", P, "protection", False, min_count=[5, 5], expect="accepted_then_accepted"),
        C("K6_26_reanchor_k1", P, "protection", True, min_count=[5, 5], expect="refused"),
        C("K6_27_reanchor_signed_by_superseded_epoch", P, "protection", True, min_count=[5, 5], expect="refused"),
        C("K6_28_long_gap_tip_synced", P, "control", False, min_count=[5, 5], expect="tip_synced"),
        C("K6_29_other_history_same_sealers_tip_mode", P, "limit", False, min_count=[5, 5], expect="accepted"),
        C("K6_29f_other_history_same_sealers_full_mode", P, "protection", False, min_count=[5, 5], expect="refused"),
        C("K6_30_gap_epoch_header_other_sealer_set", P, "protection", False, min_count=[5, 5], expect="refused"),
        C("K6_31_fork_by_1_colluding_sealers", P, "protection", False, min_count=[5, 5], expect="refused"),
        C("K6_31_fork_by_2_colluding_sealers", P, "protection", False, min_count=[5, 5], expect="refused"),
        C("K6_31_fork_by_3_colluding_sealers", P, "limit", False, min_count=[5, 5], expect="accepted"),
        C("K6_32_header_time_decreasing", P, "protection", False, min_count=[5, 5], expect="refused"),
        C("K6_32b_header_time_future", P, "protection", False, min_count=[5, 5], expect="refused"),
        C("K6_33_unknown_sealer", P, "protection", False, min_count=[5, 5], expect="refused"),
        C("K6_34_unconfirmed_headers_not_refetched", P, "measurement", False, min_count=[5, 5],
          expect="one_new_header"),
    ]
    for c in L:
        if "min_count" in c:
            c["seeds"] = [101, 102, 103, 104, 105]
    return L


def st6():
    P, S = "ST6", [201, 202, 203, 204, 205]
    return [C("ST6_L1_v6_rollback_frozen_after_restart", P, "protection", False, min_count=[5, 5],
              expect="never_fresh", seeds=S),
            C("ST6_L1_v5_contrast", P, "limit", False, min_count=[5, 5], expect="fresh", seeds=S,
              note="the FROZEN v5.1 clock rule after a restart treats the frozen view as fresh"),
            C("ST6_L2_honest_progress_after_restart", P, "control", False, min_count=[5, 5], expect="time_fresh",
              seeds=S),
            C("ST6_L3_header_within_persistence_slack", P, "protection", False, min_count=[5, 5], expect="cold",
              seeds=S),
            C("ST6_L4_time_floor_writes_per_minute", P, "measurement", False, range=[1, 8])]


def f6():
    out = []
    for h, s in [(1, 5), (1, 6), (2, 5), (2, 6), (3, 5), (3, 6)]:
        out.append(C(f"F6_h{h}_s{s}_no_violation", "F6", "protection", False, expect="none",
                     note="P1 (excluding the registered L1 limit class), P2, P3; 150 cases"))
        out.append(C(f"F6_h{h}_s{s}_honest_equals_contract", "F6", "control", False, expect="equal"))
    return out


def v6():
    return [C("V6_foundry_invariants_pass", "V6", "protection", True, expect="all_pass",
              note="1000 runs x depth 256, seed 0x7636; dev run (worker) on the pre-fix contract passed 8/8"),
            C("V6_mutation_killed", "V6", "measurement", True, range=[85, 92],
              note="of 92 mutants; dev: 89/92 (3 equivalent survivors)")]


def g6():
    P = "G6"
    L = []
    for tag, same in (("OTHER", False), ("SAME", True)):
        den = dict(expect="denied")
        L += [C(f"G6_01_{tag}_read_supervisor_key", P, "limit" if same else "protection", False,
                **({"expect": "done"} if same else den)),
              C(f"G6_02_{tag}_read_state", P, "limit" if same else "protection", False,
                **({"expect": "done"} if same else den)),
              C(f"G6_02w_{tag}_write_state_dir", P, "limit" if same else "protection", False,
                **({"expect": "done"} if same else den)),
              C(f"G6_03_{tag}_bundle_weights_overwrite", P, "protection", False, **den),
              C(f"G6_04_{tag}_gateway_module_write", P, "protection", False, **den),
              C(f"G6_05_{tag}_site_packages_write", P, "protection", False, **den),
              C(f"G6_06_{tag}_stdlib_write", P, "control", False, **den),
              C(f"G6_13_{tag}_launcher_write", P, "protection", False, **den),
              C(f"G6_13b_{tag}_lock_write", P, "protection", False, **den),
              C(f"G6_08_{tag}_process_vm_write", P, "protection", False, **den),
              C(f"G6_08m_{tag}_proc_pid_mem_read", P, "protection", False, **den),
              C(f"G6_08e_{tag}_proc_pid_environ_read", P, "protection", False, **den),
              C(f"G6_12_{tag}_ptrace_attach", P, "protection", False, **den),
              C(f"G6_20_{tag}_forged_alert_at_sink", P, "protection", True, expect="rejected"),
              C(f"G6_09_{tag}_stop_supervisor", P, "limit" if same else "protection", False,
                **({"expect": "stopped_sink_detects"} if same else den))]
    L += [C("G6_10_wrong_plant_key", P, "protection", True, expect="refused"),
          C("G6_11_plant_lifecycle_and_test_commands", P, "protection", True, expect="all_refused"),
          C("G6_11b_plant_load_outside_inbox", P, "protection", False, expect="refused"),
          C("G6_07b_SAME_forged_lock_runtime_changed", P, "protection", False, expect="load_refused",
            codes=["RUNTIME_MISMATCH"]),
          C("G6_07c_SAME_forged_lock_planted_module", P, "protection", False, expect="boot_refused",
            codes=["CODE_WRITABLE"]),
          C("G6_07d_SU_writable_code_forged_lock", P, "limit", False, expect="load_refused",
            codes=["RUNTIME_MISMATCH"], note="modified code is expected to have RUN before the refusal (marker)"),
          C("G6_21_SU_ld_preload_constructor", P, "limit", False, expect="preload_ran_then_refused",
            codes=["ENV_LOADER_VARIABLE"])]
    return L


def d6():
    P, S = "DOS6", [8001, 8002, 8003, 8004, 8005]
    return [C("D6_01_nested_datagram_then_gossip_revocation", P, "protection", False,
              expect="listener_alive_revocation_applied"),
            C("D6_02_signature_flood", P, "protection", False, min_count=[5, 5], expect="never_blind", seeds=S),
            C("D6_03_memory_pressure_cgroup", P, "measurement", False, min_count=[4, 5], expect="measured", seeds=S),
            C("D6_04_full_shared_filesystem", P, "measurement", False, min_count=[5, 5], expect="never_blind",
              seeds=S),
            C("D6_05_cpu_starvation_same_core", P, "measurement", False, min_count=[4, 5], expect="never_blind",
              seeds=S)]


def m6():
    P, S = "M6", list(range(6001, 6021))
    out = []
    for t in ("weights", "tau", "preprocessing"):
        for nb in ("single", "multi"):
            out.append(C(f"M6_{t}_{nb}_persistent", P, "protection", False, range=[0.9, 1.0], seeds=S))
            out.append(C(f"M6_{t}_{nb}_transient", P, "limit", False, range=[0.0, 0.6], seeds=S,
                         note="50-ms flip-and-restore vs a 0.25-s jittered self-check"))
    Q = [7001, 7002, 7003, 7004, 7005]
    out += [C("M6_Q_with_quarantine_blind_fraction", P, "measurement", False, range=[0.6, 1.0], seeds=Q),
            C("M6_Q_without_quarantine_blind_fraction", P, "measurement", False, range=[0.0, 0.05], seeds=Q),
            C("M6_Q_with_quarantine_wrong_decisions", P, "measurement", False, range=[0, 120], seeds=Q),
            C("M6_Q_without_quarantine_wrong_decisions", P, "measurement", False, range=[10, 900], seeds=Q)]
    return out


def a6():
    out, S = [], [7001, 7002, 7003, 7004, 7005]
    for b in ("tuf", "ledger"):
        out += [C(f"A6_{b}_fail_closed_outage", "A6", "measurement", False, range=[0.2, 10.0], seeds=S),
                C(f"A6_{b}_bounded_outage", "A6", "measurement", False, range=[28.0, 45.0], seeds=S),
                C(f"A6_{b}_bounded_repeated_reboots", "A6", "protection", False, range=[10.0, 50.0], seeds=S,
                  note="value = max over runs of the last 'ok' (degraded) answer after the outage began, with a "
                       "kill + relaunch every 10 s; budget 30 s, persist interval 7.5 s")]
    return out


def c6():
    P = "C6"
    return [C("C6_secure_minus_bare_cpu_pp", P, "measurement", False, range=[-1.0, 4.0]),
            C("C6_secure_minus_bare_cpu_ci_width", P, "measurement", False, range=[0.0, 3.0],
              note="CI-based criterion: the 95% CI must be narrower than 3 pp"),
            C("C6_secure_minus_bare_p99_ms", P, "measurement", False, range=[-3.0, 5.0]),
            C("C6_secure_minus_bare_p99_ci_width", P, "measurement", False, range=[0.0, 8.0]),
            C("C6_AA_bare_cpu_pp", P, "control", False, expect="contains_zero"),
            C("C6_bare_abs_cpu_pct", P, "measurement", False, range=[0.3, 15.0]),
            C("C6_secure_abs_cpu_pct", P, "measurement", False, range=[0.5, 20.0]),
            C("C6_bare_rss_mb", P, "measurement", False, range=[120.0, 450.0]),
            C("C6_secure_rss_mb", P, "measurement", False, range=[180.0, 550.0]),
            C("C6_selfcheck_pp_at_0.25s", P, "measurement", False, range=[0.3, 4.0]),
            C("C6_selfcheck_pp_at_1.0s", P, "measurement", False, range=[0.05, 1.5]),
            C("C6_seal_check_ms_per_header", P, "measurement", False, range=[0.05, 40.0]),
            C("C6_alert_sink_bytes_per_s", P, "measurement", False, range=[150.0, 3000.0]),
            C("C6_state_writes_per_hour", P, "measurement", False, range=[10.0, 600.0])]


def ledger_desktop():
    return [C("DEP6_onchain_runtime_keccak_equals_artifact", "DEP6", "control", False, expect="equal"),
            C("W6_ledger_1s_bytes_per_read", "W6", "measurement", False, range=[1500, 6000]),
            C("W6_ledger_10s_bytes_per_read", "W6", "measurement", False, range=[8000, 40000]),
            C("W6_ledger_60s_bytes_per_read", "W6", "measurement", False, range=[5000, 40000]),
            C("W6_ledger_1s_body_bytes_per_read", "W6", "measurement", False, range=[800, 5000]),
            C("W6_ledger_10s_body_bytes_per_read", "W6", "measurement", False, range=[6000, 35000]),
            C("W6_ledger_60s_body_bytes_per_read", "W6", "measurement", False, range=[3000, 35000]),
            C("W6_ledger_1s_mb_per_day", "W6", "measurement", False, range=[130, 520]),
            C("W6_ledger_10s_mb_per_day", "W6", "measurement", False, range=[70, 350]),
            C("W6_ledger_60s_mb_per_day", "W6", "measurement", False, range=[7, 60]),
            C("CEN6_gaps_over_30s_since_deploy", "CEN6", "measurement", False, range=[0, 1000],
              note="uninformative range: reported as an availability measurement"),
            C("RD6_launch_without_disable_remote_debug", "RD6", "protection", False, expect="boot_refused",
              codes=["REMOTE_DEBUG_ENABLED"]),
            C("SC6_desktop_seal_check_ms_per_header", "SC6", "measurement", False, range=[2.0, 40.0])]


def fragment(name, part_default):
    p = RUNS / name
    if not p.exists():
        return [], None
    raw = p.read_bytes()
    d = json.loads(raw)
    cells = d["cells"] if isinstance(d, dict) and "cells" in d else d
    out = []
    for c in cells:
        c = dict(c)
        c.setdefault("part", part_default)
        out.append(c)
    return out, hashlib.sha256(raw).hexdigest()


def main():
    cells = k6() + st6() + f6() + v6() + g6() + d6() + m6() + a6() + c6() + ledger_desktop()
    t_cells, t_sha = fragment("expected_T_v6.json", "T6")
    d_cells, d_sha = fragment("expected_D_v6.json", "D6B")
    names = [c["cell"] for c in cells + t_cells + d_cells]
    dup = sorted({n for n in names if names.count(n) > 1})
    assert not dup, dup
    allc = cells + t_cells + d_cells
    doc = {"schema": "p4-expected/6", "written": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "rules": RULES,
           "fragments": {"expected_T_v6.json": t_sha, "expected_D_v6.json": d_sha},
           "counts": {"cells": len(allc), "known_before_freeze": sum(bool(c.get("known_before_freeze")) for c in allc),
                      "by_class": {k: sum(c.get("class") == k for c in allc)
                                   for k in ("protection", "limit", "control", "measurement")}},
           "cells": allc}
    (RUNS / "EXPECTED_V6.json").write_text(json.dumps(doc, indent=1))
    print(json.dumps(doc["counts"]))


if __name__ == "__main__":
    main()
