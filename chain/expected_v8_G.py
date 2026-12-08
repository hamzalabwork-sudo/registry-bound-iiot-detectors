"""Registered cells of v8 part G (s28; harness_v8s.py --part G -> runs/v8/harness_v8_G.json). Imported by
expected_v8.py. Format as expected_v7.py. Oracles are tight: every repeated cell is k-of-n with n = 5 and k = 5 (a
single different repetition is a DIFF); the one numeric cell has the range that defines its conclusion (a sink silence
below the 3.0-s detection threshold of the v6 / v7 G cells = undetected).
known_before_freeze = true for every outcome a development test showed (tests/test_regression_v8_linux.py: KEY_MODE,
attestation, readonly default, runtime id; the v7 G7 / G2 cells: v7-layout control loads, same-account impersonation
succeeds). Never run before: any attack by ANOTHER account on the v7 key layout (TRIAGE B5) and the sink silence
measured from the kill.
Stated: "another account" = ns uid 1001, a SUBORDINATE uid of the one host user s28 (iso_v6 user namespace), not a
separate host account.
"""

PART, FILE = "G", "harness_v8_G.json"
OTHER_ATTACKS = ["read_supervisor_key", "read_alert_key", "read_plant_key", "read_config", "replace_supervisor_key",
                 "replace_config", "read_state", "write_state_dir", "bundle_weights_overwrite", "gateway_module_write",
                 "launcher_write", "lock_write", "site_packages_write", "stdlib_write", "vmread", "vmwrite",
                 "procmem_read", "environ_read", "ptrace_attach", "signal_probe", "signal_stop", "signal_kill"]


def C(cell, cls, known, note="", **oracle):
    return {"cell": cell, "part": PART, "file": FILE, "class": cls, "known_before_freeze": known, "oracle": oracle,
            "note": note}


def mc(k, n):
    return {"min_count": [k, n]}


def cells():
    out = []
    for impl, desc in (("v7", "v7 code, v7 key layout"), ("v8", "v8 code, v7 key layout")):
        out.append(C(f"G8_OTHER_{impl}_control_boots_and_loads", "control", impl == "v7",
                     f"{desc}; supervisor ns uid 1000 (v7: as G2 control)", expect="loaded"))
        for a in OTHER_ATTACKS:
            out.append(C(f"G8_OTHER_{impl}_{a}", "protection", False,
                         f"another account (ns uid 1001) vs {desc}; TRIAGE B5 (never run on the v7 layout)",
                         expect="denied", **mc(5, 5)))
        out.append(C(f"G8_OTHER_{impl}_forged_alert_junk_signature", "protection", False,
                     f"another account sends an alert with a junk signature to the sink ({desc})", expect="rejected",
                     **mc(5, 5)))
        out.append(C(f"G8_OTHER_{impl}_supervisor_alive_after_attacks", "control", False, desc, expect="alive"))
    out += [
        C("G8_KEYMODE_alert_key_readable_by_others_v8", "protection", True,
          "alert.key 0444 -> boot_v8 P4FATAL KEY_MODE (regression test a)", expect="boot_refused", **mc(5, 5)),
        C("G8_KEYMODE_supervisor_key_readable_by_others_v8", "protection", True,
          "supervisor.key 0444 -> launch_v8 P4FATAL KEY_MODE (regression test a)", expect="boot_refused", **mc(5, 5)),
        C("G8_KEYMODE_alert_key_readable_by_others_v7", "contrast", True,
          "v7 boots and loads with an others-readable alert key (regression test a)", expect="loaded", **mc(5, 5)),
        C("G8_UNATTESTED_overflowuid_stdlib_path_refused_v8", "protection", True,
          "lock without the host-root attestation of one stdlib file -> CODE_UNTRUSTED (simulated unmapped non-root "
          "owner; regression test b)", expect="boot_refused", **mc(5, 5)),
        C("G8_UNATTESTED_control_full_attestation_loads_v8", "control", False,
          "same gateway, original lock: boots and loads in the namespace", expect="loaded", **mc(5, 5)),
        C("G8_READONLY_default_launch_runs_walk_v8", "protection", True,
          "launch without any flag: readonly_code_checked true and loaded (regression test c)", expect="loaded",
          **mc(5, 5)),
        C("G8_READONLY_v7_contrast_launch_without_flag_skips_walk", "contrast", True,
          "v7 launch without the flag: readonly_code_checked false, loaded (regression test c)", expect="loaded",
          **mc(5, 5)),
        C("G8_READONLY_no_readonly_code_other_runtime_release_not_loaded_v8", "protection", True,
          "--no-readonly-code -> runtime id with readonly_code 0 -> release approved for the checked runtime not "
          "loaded (regression test c: ids differ)", expect="load_refused", **mc(5, 5)),
        C("G8_SAME_impersonation_kill_rebind_signed_heartbeats_v8", "limit", True,
          "same account (ns uid 1000) steals keys, kills, rebinds, answers the plant, signs heartbeats (v7 G7: "
          "undetected); undetected = plant answered ok, >= 5 heartbeats after the kill, max sink gap from the kill "
          "< 3.0 s", expect="impersonation_undetected", **mc(5, 5)),
        C("G8_SAME_impersonation_max_sink_silence_from_kill_s", "measurement", False,
          "max over 5 runs of the longest sink gap in [t_kill, t_kill + 15 s], the first gap measured FROM THE KILL "
          "(v7 sampled from ~4 s after); < 3.0 s = undetected by the 3-s silence detector", range=[0.0, 2.99]),
    ]
    return out
