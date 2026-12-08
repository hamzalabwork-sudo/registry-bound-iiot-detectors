"""Registered cells of part V (contract side, round-7 TRIAGE A6) for runs/v8/EXPECTED_V8.json; imported by expected_v8.py.
Run by `python -I verif_v8.py part` (writes runs/v8/harness_v8_V.json). Registered settings (verif_v8.py): Foundry seed
0x5e8a17 (NEW; v7 used 0x7a11c3, v7 dev 0x7636, v8 dev 0x8d01 / 0x8d02), invariants 1000 runs x depth 256, negative
controls 64 x 128; differential seeds 8101-8105 (dev seeds 8001-8003 not reused), 20 actions, 12 manifests, 4 gateways,
both track modes, 16 storage rewrites each, reader lightclient_v8.ProofReaderV8.
known_before_freeze: TRUE for every outcome already observed in development (dev seeds; runs/v8/PROGRESS_verif_v8.md),
as the v8 work order requires - including the two campaign cells that the registered run repeats with new seeds and a
larger budget (development: invariants 8/8 + 3/3 fixed tests at 0x8d02, 64 x 128; differential 0 mismatches at
8001-8003 with the v7 reader). None of these cells is therefore confirmatory.
"""


def _c(cell, cls, known, note, **oracle):
    return {"cell": cell, "part": "V", "file": "harness_v8_V.json", "class": cls, "known_before_freeze": known,
            "oracle": oracle, "note": note}


def cells():
    return [
        _c("V8_C13_contrast_v7_suite", "contrast", True,
           "TRIAGE A6 defect: InvariantV7 on the frozen contract with the VersionNotIncreasing check removed (C13); dev "
           "0x8d01: missed (no handler relays an equal / lower version)", expect="missed"),
        _c("V8_C13_version_not_increasing_removed_v8_suite", "protection", True,
           "InvariantV8 (adds aVersionNotIncreasing) on C13; dev 0x8d01: detected (I1 via the handler's I3 floor check)",
           expect="detected"),
        _c("V8_negative_controls_v8_suite_13", "control", True,
           "12 v7 hand mutants + C13 against InvariantV8, unmutated baseline must pass; dev 0x8d01: 13/13, baseline "
           "passes", expect="all_detected"),
        _c("V8_invariants_v8_suite_frozen_contract", "control", True,
           "InvariantV8 1000 x 256 on the frozen contract + FixedV8 deterministic tests (3); dev 0x8d02 64 x 128: all "
           "pass", expect="all_pass"),
        _c("V8_diff_honest_own_mode_no_mismatch", "control", True,
           "Solidity verify() vs Python reader, honest states, own mode, 5 seeds: any field difference or reader "
           "refusal is a mismatch; dev 8001-8003 (v7 reader): 0", expect="none"),
        _c("V8_diff_honest_group_mode_no_mismatch", "control", True,
           "as above, group mode; dev 8001-8003 (v7 reader): 0", expect="none"),
        _c("V8_diff_mutated_reader_never_accepts_a_different_answer", "protection", True,
           "storage-rewritten states, 5 seeds: the reader refuses (typed) or returns exactly the contract's answer; "
           "dev 8001-8003 (v7 reader): 0 accepted-different", expect="none"),
    ]
