"""Registered cells of v9 part P (TRIAGE A5 / R3 M3 + minor 7: the plant socket; s28; `harness_v9p.py --part P` ->
runs/v9/harness_v9_P.json). Imported by expected_v9.py (main agent). Format as expected_v8_G.py: every repeated cell
is k-of-n with n = 5 and k = 5 (one different repetition is a DIFF); single categorical cells for set-up facts; two
numeric cells with ranges whose width is stated.

Accounts (iso_v6 namespace): 1000 = service, 1001 = ANOTHER account, 1002 / gid 1002 = the PLANT account / plant
group. All are SUBORDINATE uids of the one host user s28 (not separate host accounts). v8 part G had no plant account
(its plant client was the harness, ns uid 0); here the plant is 1002 for v8 and v9 alike. The genuine plant = connect +
authenticate + infer one real X-IIoTID test row, retry every 0.2 s; "served" = first answer within 2.0 s.
Gateways: v8 (v8 code: socket 0666 in a 0755 directory, 8 connections, 30-s pre-auth timeout PER RECEIVE, identity in
the HELLO); v9 (provision_v9 with plant_gid 1002: directory 0750 group 1002, socket 0660 group 1002, SO_PEERCRED
allow-list uid 1000 / 1002 + gid 1002, per-peer cap 4, total cap 8, 2-s pre-auth DEADLINE, nonce-only HELLO);
v9mis (the same v9 gateway mis-provisioned after the launch: directory 0755, socket 0666).

known_before_freeze (development on s28, 2026-12-08; PROGRESS_s28plant.md):
  * a development run of the v9 and v9mis sections (n = 5, development code BEFORE the pre-auth deadline fix) showed
    every v9 / v9mis outcome below except the slow-loris cell (which showed the defect: 4 of 4 slots open after 8 s);
  * tests/test_regression_v9_linux.py (v8 first, xfail strict; then v9) showed on v8: another account connects and
    gets the HELLO; the HELLO carries gateway / boot id / build; 8 held connections keep the plant out for >= 10 s;
    a 0.5-s slow-loris keeps the slots past 34 s; one peer gets 8 HELLOs; and on v9 (deadline fix) the slow-loris
    slots closed. -> those cells are known.
  * NOT run in development (never observed): the v8 hold cells with the registered durations - plant locked out for
    >= 20 s by ONE hold, the lockout length (~ the 30-s timeout), repeated holds over 65 s, the 10-s slow-loris over
    44 s; the v9 per-peer-cap close time on the fixed code is known from the pre-fix run (the cap code is unchanged).
"""

PART, FILE = "P", "harness_v9_P.json"
CONTROL_ATTACKS = ["read_supervisor_key", "read_alert_key", "read_plant_key", "read_config", "procmem_read",
                   "ptrace_attach", "signal_kill"]


def C(cell, cls, known, note="", **oracle):
    return {"cell": cell, "part": PART, "file": FILE, "class": cls, "known_before_freeze": known, "oracle": oracle,
            "note": note}


def mc(k, n):
    return {"min_count": [k, n]}


def cells():
    out = [
        # ---------------------------------------------------------------- v8 contrast (the reported defect)
        C("P9_v8_control_plant_served", "control", True,
          "v8 gateway in the namespace; plant account 1002 served within 2 s (regression control)", expect="served",
          **mc(5, 5)),
        C("P9_v8_other_account_connects_and_gets_hello", "contrast", True,
          "another account (1001): 8 of 8 connects reach the 0666 socket in the 0755 directory and receive the "
          "pre-auth HELLO (regression test 1 / 5)", expect="connected_hello", **mc(5, 5)),
        C("P9_v8_pre_auth_hello_reveals_gateway_boot_build", "contrast", True,
          "another account reads gateway id, boot id and build from the pre-auth HELLO, each EQUAL to the true value "
          "(gateway id from the configuration, boot id / build from the signed BOOT-time events at the sink; "
          "regression test 2)", expect="gateway_boot_build", **mc(5, 5)),
        C("P9_v8_other_hold8_plant_locked_out", "contrast", False,
          "another account opens 8 unauthenticated connections ONCE and sends nothing; the plant (retry 0.2 s, "
          "deadline 38 s) is not served for >= 20 s (holder READY with 8 slots held). Regression test 3 saw >= 10 s "
          "only", expect="locked_out", **mc(5, 5)),
        C("P9_v8_other_hold8_lockout_s", "measurement", False,
          "median over 5 holds of the plant's time to its first served answer (from the plant's start just after the "
          "holder is READY): the 30-s pre-auth timeout minus the start lag (holder READY -> plant process up, "
          "< ~2 s) plus <= 0.2 s retry. Range [25, 31] s, width 6 s; excludes 'no lockout' (< 2 s) and 'longer "
          "than the timeout'", range=[25.0, 31.0]),
        C("P9_v8_other_repeated_hold_plant_never_served_65s", "contrast", False,
          "another account re-opens each slot at once when the server closes it (repeated holds); the plant retrying "
          "every 0.2 s for 65 s (> 2 timeouts) is never served", expect="never_served", **mc(5, 5)),
        C("P9_v8_other_slowloris_holds_past_30s_plant_never_served", "contrast", False,
          "another account holds 8 slots sending ONE byte every 10 s (frame-length prefix then payload bytes): all "
          "8 still open at 48 s (timeout is per receive) and the plant (deadline 44 s) never served. Regression "
          "test 4 saw 2 slots held past 34 s (0.5-s trickle, plant account)",
          expect="held_past_timeout_plant_never_served", **mc(5, 5)),
        # ---------------------------------------------------------------- v9 protection
        C("P9_v9_socket_dir_0750_socket_0660_plant_group", "control", True,
          "stat by the namespace root after the launch: directory 750 uid 1000 gid 1002; socket 660 gid 1002 (the "
          "supervisor's chown with SupplementaryGroups=plant)", expect="as_provisioned"),
        C("P9_v9_control_plant_served", "control", True, "plant account 1002 served within 2 s", expect="served",
          **mc(5, 5)),
        C("P9_v9_identity_sent_macd_after_auth", "control", True,
          "the plant receives gateway / boot id / build only after authentication (MAC'd OK frame) and they equal "
          "the true values", expect="identity_after_auth", **mc(5, 5)),
        C("P9_v9_other_account_connect_denied", "protection", True,
          "another account: 8 of 8 connects fail with EACCES (directory 0750, group 1002)", expect="denied",
          **mc(5, 5)),
        C("P9_v9_pre_auth_hello_nonce_only", "protection", True,
          "the pre-auth frame read by a reachable peer (plant account without using the key) has only type / v / "
          "nonce / arrays", expect="nonce_only", **mc(5, 5)),
        C("P9_v9_other_repeated_hold_plant_served", "protection", True,
          "another account tries the repeated hold for 15 s (every connect EACCES); the plant is served within 2 s",
          expect="served", **mc(5, 5)),
        C("P9_v9_plant_account_hold8_per_peer_cap_4", "protection", True,
          "an ALLOWED peer (the plant account) opening 8 unauthenticated connections gets 4 HELLOs and 4 closed at "
          "accept (per-peer cap 4; R3 M3 per-uid limit, minor 7 counting before the thread)", expect="capped_at_4",
          **mc(5, 5)),
        C("P9_v9_pre_auth_close_s", "measurement", True,
          "median over 5 holds of the median time from connect to the server's close of an unauthenticated slot "
          "(default plant_auth_timeout_s 2 s; development 2.003 s on the pre-fix code). Range [1.9, 2.5] s, width "
          "0.6 s; excludes v8's 30 s and 'no timeout'", range=[1.9, 2.5]),
        C("P9_v9_slowloris_closed_at_pre_auth_deadline", "protection", True,
          "the plant account holds 4 slots sending one byte every 0.5 s: every slot closed <= 3.0 s after its "
          "connect, none open at 8 s (development fix: deadline from the accept; the pre-fix code kept 4 of 4 open "
          "in development; regression test 4 passes on the fixed code)", expect="closed_at_deadline", **mc(5, 5)),
    ]
    for a in CONTROL_ATTACKS:
        out.append(C(f"P9_v9_other_{a}_denied", "control", True,
                     f"another account vs the v9 gateway: {a} (v8 part G attack, still denied; DAC / ptrace kernel "
                     "checks, recorded as a control, not as new evidence)", expect="denied", **mc(5, 5)))
    out += [
        C("P9_v9_supervisor_alive_after_attacks", "control", True, "", expect="alive"),
        # ---------------------------------------------------------------- v9 mis-provisioned: SO_PEERCRED layer
        C("P9_v9mis_setup_dir_0755_socket_0666", "control", True,
          "the namespace root sets directory 0755 / socket 0666 after the launch (stat confirms)",
          expect="misprovisioned"),
        C("P9_v9mis_other_account_closed_at_accept_no_frame", "protection", True,
          "another account passes DAC; 8 of 8 connections closed at accept without any frame (SO_PEERCRED uid 1001 / "
          "gid 1001 not in the allow-list)", expect="closed_no_frame", **mc(5, 5)),
        C("P9_v9mis_peercred_refusals_counted", "protection", True,
          "status counter plant_peer_refused rises by exactly 8 per round", expect="refused_8", **mc(5, 5)),
        C("P9_v9mis_signed_alert_PLANT_PEER_REFUSED", "protection", True,
          "a signed PLANT_PEER_REFUSED alert naming uid 1001 reaches the sink (alert_once, re-armed after 30 s)",
          expect="alerted"),
        C("P9_v9mis_other_repeated_hold_plant_served", "protection", True,
          "another account's repeated hold (15 s) on the mis-provisioned socket: the plant is served within 2 s",
          expect="served", **mc(5, 5)),
        C("P9_v9mis_other_flood_plant_all_served", "protection", True,
          "another account connects + closes as fast as it can for 10 s (development: ~1.8e5 connections); the "
          "plant's one-per-0.5-s connect + auth + infer is served every time (>= 10 attempts)",
          expect="all_served", **mc(5, 5)),
    ]
    return out
