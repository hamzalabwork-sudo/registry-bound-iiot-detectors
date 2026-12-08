"""Registered cells of part V (round-8 R2 M2 / M3, TRIAGE B10: the Solidity-vs-Python differential with a reference
model on mutated states) for runs/v9/EXPECTED_V9.json; imported by expected_v9.py.

Run: (from chain/) `python -I verif_v9.py part` -> runs/v9/harness_v9_V.json (+ per-seed outputs in runs/v9/verif/).
Registered settings (verif_v9.py): reader lightclient_v9.ProofReaderV9 (mode "dev", confirmations 0, as in v8), NEW
seeds 9101-9105 (never run in development), 24 random actions after the serving-bias set-up, 20 manifests, 4 gateways,
both track modes, 30 mutations per seed (15 types round-robin: 9 single-slot + 6 compound). Local anvil only.
Development seeds 9001-9003 (v9 and v8 readers; runs/v9/PROGRESS_verif.md).
REFERENCE MODEL and LIMIT LIST: diff_verify_v9.py module docstring and reference() (fixed before the registered seeds
run; frozen with the code).
known_before_freeze: FALSE for every cell (the outcomes on the registered seeds are not known; development seeds
showed the outcome named in each note, under the v8 convention "campaign cells re-run on NEW seeds" = not known).
Ranges: lower bounds about half of the smallest development value (coverage must not collapse), upper bounds about 3x
the largest (a generator / harness fault that multiplies the counts is caught too).
"""


def C(cell, part, cls, known, note="", **oracle):
    return {"cell": cell, "part": part, "file": f"harness_v9_{part}.json", "class": cls, "known_before_freeze": known,
            "oracle": oracle, "note": note}


V = "V"


def cells():
    return [
        # ---------------------------------------------------------------- honest states (oracle: the contract)
        C("V9_diff_honest_own_mode_no_mismatch", V, "control", False,
          "honest states, own mode, 5 seeds: every field of every comparison equal; a reader refusal counts as a "
          "mismatch. Dev 9001-9003 (v9 and v8 readers): 0", expect="none"),
        C("V9_diff_honest_group_mode_no_mismatch", V, "control", False,
          "as above, group mode. Dev: 0", expect="none"),
        C("V9_diff_honest_ok_comparisons_min_per_seed", V, "measurement", False,
          "R2 M3 coverage: smallest number of honest comparisons with contract code OK over the 5 seeds (v8 freeze 2: "
          "105 OK over 5 seeds in total). Dev (final generator, v9 reader) per seed: 165 / 210 / 189 (12-19 %)",
          range=[80, 650]),
        C("V9_diff_honest_expired_comparisons_min_per_seed", V, "measurement", False,
          "R2 M3 coverage: smallest number of honest EXPIRED comparisons per seed (v8 freeze 2: 4 in total). Dev: "
          "64 / 15 / 16",
          range=[6, 250]),
        C("V9_diff_honest_expiry_boundary_both_sides_fresh", V, "control", False,
          "boundary probes (blocks at E-1, E, E+1): every seed has fresh-reader comparisons at delta = expiresAt - q "
          "= +1 (OK, last second) and 0 (EXPIRED, first second), all equal to the contract. Dev: 6/6, 2/2, 3/3 "
          "(+1 / 0) per seed",
          expect="both_sides_every_seed"),
        # ---------------------------------------------------------------- mutated states (oracle: the reference model)
        C("V9_diff_mutated_fresh_no_reference_model_violation", V, "protection", False,
          "every accepted fresh-reader answer on a mutated state that differs from the PRE-mutation answer falls in a "
          "registered limit (L_FRESH_ROLLBACK, L_ID, L_REVOKED_FIELDS, L_UNREVOKE_NONSERVING, L_DENY, "
          "L_NONSERVING_INFO); invisible mutations answered with the pre-mutation value or refused. Dev: 0 violations",
          expect="none"),
        C("V9_diff_mutated_follower_no_reference_model_violation", V, "protection", False,
          "same for the follower (restarted from the honest follower's persisted state); in addition R4 (verified "
          "revocation stays REVOKED) and R5 (no serve below the verified floor / of a verified-revoked manifest / "
          "under an older assignment than the verified one). Dev: 0", expect="none"),
        C("V9_diff_mutated_follower_forged_serve", V, "protection", False,
          "follower answers OK with a release (track, version, expiry) other than the pre-mutation one, in ANY "
          "category (incl. the limit L_FOLLOWER_NO_VIEW): dev 0 in every seed", expect="none"),
        C("V9_diff_mutated_fresh_forged_serve_only_rollback_limit", V, "limit", False,
          "fresh-reader forged serves occur ONLY as L_FRESH_ROLLBACK (genuine k-signed release / assignment of the "
          "history: superseded release re-activated, revocation flag cleared + re-activated, assignment rolled back) "
          "and the limit is non-vacuous in every seed (registered fresh-gateway mix-and-match / rollback limit). "
          "Dev: 6 / 12 / 4 per seed, none outside the limit", expect="only_limit_observed_every_seed"),
        C("V9_diff_mutated_follower_unrevoke_answered_revoked", V, "protection", False,
          "visible unrevoke queries (pre-mutation REVOKED, mutated not REVOKED) on a follower that answered REVOKED "
          "for that manifest in the honest run: every one answered REVOKED or refused (v8 A3 monotone rule), at least "
          "one per seed. Dev: 31 + 1 refused / 32 + 0 / 32 + 0 of 32 per seed", expect="all_revoked_or_refused"),
        C("V9_diff_mutated_R2minor5_trackof_nonok_accepted", V, "limit", False,
          "R2 minor 5 classified: group-mode answers with a non-OK code that carry the rewritten trackOf (accepted "
          "without _check_assignment; L_NONSERVING_INFO sub-tag trackof_R2minor5), smallest per-seed count (fresh + "
          "follower). Never a serve (R1: code 0/3 needs the genuine assignment). Dev per seed: 144 / 138 / 172",
          range=[60, 520]),
        C("V9_diff_mutated_visible_queries_min_per_seed", V, "control", False,
          "R2 M2: every mutated query classified against the PRE-mutation snapshot; smallest number of VISIBLE "
          "queries per seed (mutation changed the contract's answer). Dev: 1,476 / 1,558 / 1,274 of 9,600",
          range=[600, 4500]),
        C("V9_diff_mutated_compound_types_applied", V, "control", False,
          "all 6 compound mutation types (unrevoke_reactivate, rollback_superseded, forge_full, forge_replay, "
          "assign_rollback, trackof_assign) applied at least once in every seed", expect="all_applied_every_seed"),
        C("V9_diff_negative_control_reader_mutants_detected", V, "control", False,
          "non-vacuity of the reference-model oracle (R2 M2: 'cannot detect the failure it is meant to detect'): two "
          "deliberately broken readers defined in diff_verify_v9.py, run on the first registered seed (9101; 10 "
          "steps, 10 manifests, 15 mutations): mut_nosig (record authorisation skipped) must show "
          "V_NONGENUINE_VERIFIED and mut_nomono (no monotone revocations / floors) V_FOLLOWER_UNREVOKE. Dev 9001: "
          "nosig 3 + 16 per kind (V_NONGENUINE_VERIFIED / _ACTIVE), nomono 15 V_FOLLOWER_UNREVOKE",
          expect="both_detected"),
    ]
