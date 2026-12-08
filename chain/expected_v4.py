"""Pre-registration of the v4 evaluation (triage D1, strict): writes runs/v4/EXPECTED_V4.json BEFORE any v4
harness cell runs (development runs included). Classes:
  protection    the attack must be stopped / detected / bounded
  limit         the attack is EXPECTED to succeed (a stated limit of the design)
  reproduction  a reviewer's finding / probe re-run on the v3 artefacts (expected to reproduce)
  control       functional baseline or negative control (mutants must be killed); also suites whose outcome was
                ALREADY KNOWN from pre-freeze unit-test / tool runs (flag known_before_freeze) - not evidence
  measurement   a pre-stated prediction about a measured quantity
`known_before_freeze` marks every cell whose outcome was observed before this file was written (pytest of new code
and verification-tool runs during development, allowed by the protocol and listed in runs/v4/PROGRESS.md).

  python expected_v4.py      -> runs/v4/EXPECTED_V4.json
"""
import json
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "runs" / "v4" / "EXPECTED_V4.json"
CELLS = []


def c(cell, cls, expect, codes=None, part=None, note="", known=False):
    CELLS.append({"cell": cell, "class": cls, "expect": expect, "codes": codes, "part": part, "note": note,
                  "known_before_freeze": known})


# ============================================================================ Part C: contract + reader suites
FINDINGS = {"A1": "staged renewal of the active manifest keeps verify() OK",
            "A2a": "a revoked manifest is refused on any track", "A2b": "an assignment cannot lower the floor",
            "A3": "separate nonce spaces for release and revocation", "A4a": "no re-flag right after a k-clear",
            "A4b": "a suspension keeps n >= k + 1", "A5": "proposals are rate limited"}
for k, what in FINDINGS.items():
    c(f"C_repro_v3_{k}", "reproduction", "reproduced", part="C", note=f"V3 violates: {what}", known=True)
    c(f"C_fixed_v4_{k}", "protection", "fixed", part="C", note=f"V4 holds: {what}", known=True)
for s in ("registry", "lightclient", "tuf", "gateway"):
    c(f"C_unit_{s}_v4", "control", "all_passed", part="C", note="pytest suite of new code, passed before the freeze",
      known=True)
c("C_forge_invariants_v4", "control", "all_passed", part="C",
  note="6 invariants incl. both directions of verify() and cross-track revocation; 256 x 64 passed in development",
  known=True)
c("C_forge_invariants_v4_deep", "protection", "all_passed", part="C", note="1,024 runs x 128 calls; never run before")
for chk in ("check_A1_staged_renewal", "check_A2_revocation_global", "check_A2_assignment_floor",
            "check_A3_nonce_spaces", "check_single_signature_never_releases"):
    slow = chk == "check_A2_revocation_global"
    c(f"C_halmos_{chk}", "control" if slow else "protection", "timeout" if slow else "proved", part="C",
      note="Halmos 0.3.3 bounded symbolic check (fixed action sequence, symbolic arguments, loop bound 2); "
           "development probes before the freeze: A1 30 s, A3 23 s, A2 floor 553 s, single signature 0.4 s all PASS; "
           "A2 revocation-global did NOT finish in 600 s (expected to time out at the 1,200 s cap)", known=True)
c("C_slither_v4", "measurement", "no_high", part="C", note="Slither 0.11.5: no High-impact finding")
for m in ("A1_verify_from_releaseOf_only", "A2_revocation_not_stopping_other_tracks", "A2_assignment_floor_removed",
          "A2_revoked_rereleasable", "A3_single_nonce_space", "A4_no_flag_cooldown", "A4_suspension_to_n_equals_k",
          "A5_no_proposal_budget", "B1_signatures_not_stored", "sig_signer_not_approver_accepted",
          "sig_order_not_checked", "sig_cancellation_ignored", "sig_deadline_ignored", "sig_quorum_of_one",
          "sig_epoch_not_in_digest"):
    c(f"C_mutant_{m}", "control", "killed", part="C", note="hand mutant; killed by at least one suite")
c("C_mutants_systematic_kill_rate", "measurement", "at_least_0.8", part="C",
  note="37 generated guard-deletion mutants; >= 80 % killed by some suite (equivalent / untested guards expected "
       "among ZeroHash, BadKind, TooManyTracks, VersionStepTooLarge, RotationPending)")
c("C_mutants_hand_forge_alone", "measurement", "at_least_0.6", part="C",
  note=">= 60 % of the 15 hand mutants killed by the invariant fuzzing alone")

# ============================================================================ Part R: reviewers' probes on v3
c("R_v3_hmac_shadow", "reproduction", "executed", part="R", note="R9 M3: hmac.py next to boot_v3.py runs first")
c("R_v3_hashlib_shadow", "reproduction", "executed", part="R", note="R3 M1b")
c("R_v3_pth_usersite", "reproduction", "executed", part="R", note="R3 M1c: .pth in a (scratch) user site runs first")
c("R_v3_lock_deleted", "reproduction", "accepted", part="R", note="R3 M1a: no lock -> edited module imported")
c("R_v3_state_rollback", "reproduction", "accepted", part="R",
  note="R3 M2 / R9 M4b: older authentic state + blocked registry -> revoked release cold-starts")
c("R_v3_hostile_bundle_code", "reproduction", "accepted", part="R",
  note="R9 M1: approved bundle code patches the supervisor; a later revocation has no effect")
c("R_v3_sealers_install_unsigned", "reproduction", "accepted", part="R",
  note="R6 M1 / B1: forged sealed state with an unapproved release -> v3 reader answers OK")

# ============================================================================ Part G: gateway v4 (anvil)
c("G0_boot_isolated_load_serve", "control", "run", ["OK"], "G", "python -I -S -B; fresh signed read; serve")
for name, code, note in (
        ("G_lock_deleted", "RUNTIME_LOCK_MISSING", "C1"), ("G_lock_forged", "RUNTIME_LOCK_FORGED", "C1"),
        ("G_module_edit", "RUNTIME_MODIFIED", "C1"), ("G_hmac_shadow", "RUNTIME_UNEXPECTED_FILE", "C1 (R9 probe)"),
        ("G_hashlib_shadow", "RUNTIME_UNEXPECTED_FILE", "C1 (R3 probe)"),
        ("G_plugin_in_install", "RUNTIME_UNEXPECTED_FILE", "C5: a plug-in placed where the target process could "
                                                           "import it -> boot refused"),
        ("G_pyc_planted", "RUNTIME_UNEXPECTED_FILE", "C1: planted bytecode in the installation's __pycache__"),
        ("G_not_isolated_launch", "BOOT_NOT_ISOLATED", "C1: a service manager starting without -I -S")):
    c(name, "protection", "refused", [code], "G", note)
c("G_pth_and_env_injection", "protection", "ignored", None, "G",
  "C1: .pth in a scratch user site, PYTHONPATH / PYTHONSTARTUP / OMP_* / TORCH_* set by the launcher -> no effect")
c("G_state_rollback_cold_start", "protection", "refused", ["COLD_START_REFUSED_REGISTRY_UNREACHABLE"], "G",
  "C2: older authentic state + blocked registry -> no cold start (fail closed at boot)")
c("G_cold_start_registry_unreachable", "protection", "refused", ["COLD_START_REFUSED_REGISTRY_UNREACHABLE"], "G",
  "C2: degraded policy still never serves at boot without a fresh read")
c("G_state_deleted_running", "protection", "alert", ["STATE_DELETED"], "G", "C2")
c("G_state_missing_at_boot", "protection", "alert", ["STATE_MISSING"], "G", "C2")
c("G_hostile_bundle_code_never_runs", "protection", "revocation_effective", ["REVOKED"], "G",
  "C3: a .py in the bundle is never read or executed; revocation stops the release")
c("G_manifest_names_code", "protection", "refused", ["BUNDLE_CODE_NOT_ALLOWED"], "G", "C3")
c("G_model_code_mismatch", "protection", "refused", ["MODEL_CODE_MISMATCH"], "G", "C3")
c("G_runtime_mismatch", "protection", "refused", ["RUNTIME_MISMATCH"], "G", "C3")
c("G_T1_weights_swapped", "protection", "refused", ["FILE_HASH_MISMATCH"], "G", "T1 on v4")
c("G_T1_tau_edited", "protection", "refused", ["COLD_START_REFUSED_MISMATCH"], "G", "T1: manifest edited -> other H")
c("G_T1_preprocess_edited", "protection", "refused", ["FILE_HASH_MISMATCH"], "G", "T1")
c("G_T1_other_gateways_bundle", "protection", "refused", ["COLD_START_REFUSED_MISMATCH"], "G", "T1")
c("G_T1_superseded_bundle", "protection", "refused", ["COLD_START_REFUSED_NOT_ACTIVE"], "G", "T1")
c("G_T1_edit_while_running", "protection", "alert_keep_serving", ["FILE_ON_DISK_CHANGED"], "G",
  "T1: serving continues from the verified copy, decisions unchanged")
c("G_bitflip_weights_wpm", "protection", "detected_rebuilt",
  ["REFERENCE_WEIGHTS_MEMORY_TAMPERED", "VERIFIED_BYTES_CORRUPTED"], "G",
  "C5: same-user WriteProcessMemory flips the exponent MSB of one weight (every copy); prediction: detected within "
  "1 s (local interval 0.25 s jittered + check time), rebuilt; affected decisions counted")
c("G_bitflip_tau_fault", "protection", "detected_rebuilt", ["REFERENCE_THRESHOLD_MISMATCH"], "G",
  "C5: fault injection flips bit 30 of tau in memory; prediction: detected within 1 s, rebuilt")
c("G_input_nan", "protection", "flag_alert", ["INPUT_NONFINITE"], "G", "C5 input domain")
c("G_input_out_of_domain", "protection", "flag_alert", ["INPUT_OUT_OF_DOMAIN"], "G", "C5 input domain")
c("G_worker_config_via_pipe", "protection", "checked", None, "G",
  "C5: worker configuration only over the pipe; planted worker_cfg files have no effect (largely by construction)")

# ============================================================================ Part K: colluding sealers (anvil)
SIG = "COLD_START_REFUSED_READ_REJECTED_SIGNATURE_INVALID"
for name, note in (("K_sealers_unsigned_release", "B1: forged active record, no signatures"),
                   ("K_sealers_plus_one_key", "B1: forged record signed by ONE approver key"),
                   ("K_sealers_forged_rotation", "B1: forged approver-set rotation to attacker keys"),
                   ("K_sealers_forged_assignment", "B1: gateway moved onto another group's track without a signed "
                                                    "assignment")):
    c(name, "protection", "refused", [SIG], "K", note)
c("K_sealers_forged_revocation_not_terminal", "protection", "not_terminal", ["READ_REJECTED_SIGNATURE_INVALID"], "K",
  "B1: an unsigned revocation is not acted on (degraded: alert) and does not become terminal")
c("K_sealers_hide_revocation_fresh_gateway", "limit", "accepted", ["OK"], "K",
  "sealers can HIDE a revocation from a gateway that never saw it (TUF: the same with colluding online keys)")
c("K_sealers_hide_revocation_seen_gateway", "protection", "refused", ["REVOKED_TERMINAL"], "K",
  "a gateway that saw the (signed) revocation keeps it terminal")
c("K_sealers_rollback_older_signed_release", "protection", "refused", ["ROLLBACK"], "K",
  "an older but genuinely signed release presented as active -> gateway-local version floor")

# ============================================================================ Part T: clock / freshness
c("T_v3_clock_set_back_frozen_chain", "reproduction", "fresh_forever", None, "T",
  "R2 M4a / R9 M4c: v3 age rule (wall clock) with the clock set back 1 h and a frozen chain")
c("T_v4_clock_set_back_frozen_chain", "protection", "stale", None, "T",
  "B3: clock floor = highest sealed time + monotonic elapsed; prediction: STALE within max age (6 s) + 1 s")
c("T_header_time_decreasing", "protection", "rejected", ["HEADER_TIME"], "T", "B3")
c("T_header_time_future", "protection", "rejected", ["HEADER_TIME"], "T", "B3")
c("T_resync_beyond_max_catchup_synthetic", "protection", "reanchored", ["RESYNC"], "T", "B3 re-anchor at epoch")
c("T_resync_signer_set_changed", "protection", "rejected", ["SIGNER_SET_CHANGED"], "T",
  "safety; liveness limit: needs a re-provisioned pin")
c("T_eclipse_at_revocation_degraded", "limit", "kept_serving", ["REGISTRY_UNREACHABLE"], "T",
  "B4: an eclipse attacker keeps a revoked release serving under degraded (alert only); G3 holds only fail-closed")
c("T_eclipse_at_revocation_fail_closed", "protection", "refused", ["REGISTRY_UNREACHABLE"], "T", "G3 fail-closed")
c("T_frozen_chain_degraded", "limit", "kept_serving", ["STALE"], "T", "frozen chain, degraded: alert, keep")
c("T_frozen_chain_fail_closed", "protection", "refused", ["STALE"], "T", "frozen chain, fail-closed: refuse")

# ============================================================================ Part P: PureChain (secure configuration)
c("P_load_c2_seals_signatures_https", "protection", "run", ["OK"], "P", "c = 2, seals, signatures, HTTPS")
c("P_revocation_latency_c2", "measurement", "measured", None, "P",
  "prediction: median between 3 and 15 s at a 3 s heartbeat (c = 2)")
c("P_revocation_all_refused_c2", "protection", "refused", ["REVOKED"], "P")
c("P_read_bandwidth_steady", "measurement", "measured", None, "P",
  "prediction: < 10 kB socket bytes per read on average (proofs only on a new confirmed block)")
c("P_group_revocation_3_gateways_one_tx", "protection", "all_refused", ["REVOKED"], "P")
c("P_resync_epoch_reanchor", "protection", "reanchored", ["RESYNC"], "P", "gap 1,000 blocks > max_catchup 200")

# ============================================================================ TUF delegation baseline vs ledger (local)
for N in (10, 100):
    c(f"TUF_group_revocation_N{N}", "measurement", "all_refused", ["REVOKED"], "TUF",
      "one k-signed delegated-targets update; every client refuses at its next refresh")
    c(f"LEDGER_group_revocation_N{N}", "measurement", "all_refused", ["REVOKED"], "TUF",
      "one revokeSigned; every reader refuses at its next read")

PREDICTIONS = {
    "bench_rates": {"ss_cpu_pp_over_bare_at_5_rows_s": "between 0 and 15 percentage points of one core",
                    "ss_p99_ms_at_40_rows_s": "below 25 ms",
                    "aa_floor": "bare_B - bare_A CPU CI contains 0 at both rates",
                    "share_of_reads_with_proofs": "below 0.6 (proofs only on a new confirmed block)"},
    "bench_memory": {"ss_uss_minus_bare_uss_mb": "below 80 MB", "wk_uss_over_ss_uss": "between 1.5 and 2.5"},
    "backdoor_v4": {"trigger_values": "all integers and inside the training range",
                    "asr": ">= 0.9 on every dataset run", "delta_fpr": "|backdoored FPR - clean FPR| <= 0.01"},
    "tuf_vs_ledger": {"tuf_bytes_per_steady_poll": "below the ledger's bytes per read with a new block",
                      "both_group_revocations": "one update / one transaction for N = 10 and 100"},
}

if __name__ == "__main__":
    by = {}
    for x in CELLS:
        by[x["class"]] = by.get(x["class"], 0) + 1
    assert len({x["cell"] for x in CELLS}) == len(CELLS), "duplicate cell"
    doc = {"schema": "p4-expected/4", "written_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "n_cells": len(CELLS), "by_class": by,
           "known_before_freeze": sum(x["known_before_freeze"] for x in CELLS),
           "cells": CELLS, "predictions_for_measurements": PREDICTIONS,
           "note": "anvil rows: dev-mode reader (no seal check; signatures, proofs, header times checked); PureChain "
                   "rows: seals + signatures + c = 2 over HTTPS"}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(doc, indent=1))
    print(json.dumps({k: doc[k] for k in ("n_cells", "by_class", "known_before_freeze")}))
