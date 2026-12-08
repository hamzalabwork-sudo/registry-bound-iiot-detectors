"""Mutation testing of the v7 ledger reader over SEVERAL files (round-6 R2 M2 (d); v7 targeted fix round).

Mutated files (each mutant replaces exactly ONE of them; the originals are never edited):
  v7  lightclient_v7.py   the v7 rules: A3 observed supersession / superseded set / floor, A4 monotonic re-anchor
                          (seq, checkpoint, issued_at, persistence), A9 push channel = current epoch, A10 anchor age bound
                          and restore of a refused sync, A11 typed MALFORMED_RESPONSE wrapper, v7 _verify_at
  v6  lightclient_v6.py   the v6 guard code REACHED by ProofReaderV7 (ids G.. = the v6 study's M.. mutants minus those in
                          ProofReaderV6.reanchor / _verify_at, which v7 overrides) and the v6 header / proof parsing code
                          (_fetch, _link_full, _tip_sync, _check_signer, _time_ok, _header_at, _proof, _prove, LayoutV6)
  v4  lightclient_v4.py   parsing primitives: header_fields, Header.__init__ (hash recomputation, seal recovery),
                          signer_list, _nibbles, _hp, mpt_get, recover_words
Each mutant is written under its own file name into a fresh temporary directory together with ModelRegistryV6.json and
ModelRegistryV4.json (the readers load their artefacts from their own directory). A subprocess puts that directory FIRST
on sys.path, imports the mutated module, then lightclient_v4 / _v6 / _v7, and ASSERTS that the mutated module is the
file in the temporary directory and the other two are the originals in chain/; then it runs the kill suite with
pytest -x:
  tests/test_reader_guards_v7.py, tests/test_regression_v7.py, tests/test_lyingnode_v7.py, tests/test_lightclient_v6.py
The v6 variants of tests/test_regression_v7.py (xfail strict: they document v6 bugs) are DESELECTED, so that a mutant of
shared code cannot be "killed" by an XPASS of a v6 contrast test.
A mutant is KILLED when the suite fails (failing test, error, timeout), SURVIVED when it passes. The unmutated files are
run first (baseline must pass) and last (stability). Mutants are static and ordered; each locates its line by a unique
anchor text in its file (optionally inside a scope = the region of one def/class), so a changed source makes the
script stop with an error instead of silently mutating something else. Operators: replace `old` by `new` inside the
anchor span (`old` must occur exactly once there; it may span lines), or DROP a raise (raise ReadError(...) ->
expression statement).
EQUIVALENT mutants are declared below BEFORE any run, with the reason; any other survivor is a test gap.

  ANVIL=<anvil> python mutate_reader_v7.py --out runs/v7/dev/mutation_reader_v7_dev.json --label dev [--workers 4]
         [--only V01,P05]
Writes <out> (JSON) and <out with .md>.
"""
import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
FILES = {"v7": HERE / "lightclient_v7.py", "v6": HERE / "lightclient_v6.py", "v4": HERE / "lightclient_v4.py"}
ARTEFACTS = [HERE / "ModelRegistryV6.json", HERE / "ModelRegistryV4.json"]
SUITE = ["tests/test_reader_guards_v7.py", "tests/test_regression_v7.py", "tests/test_lyingnode_v7.py",
         "tests/test_lightclient_v6.py"]
DROP = "drop_raise"

# (id, file, rule, anchor, old | DROP, new[, scope])
MUTANTS = [
    # ================================================================ v7 rules (lightclient_v7.py)
    # ---------------------------------------------------------------- A10 anchor age bound
    ("V01", "v7", "A10 bound applied when provisioned", "if self.max_anchor_age_s is None:",
     "self.max_anchor_age_s is None", "True"),
    ("V02", "v7", "A10 trust includes the own checkpoint time", "t_trust = max(self.trust_issued, int(self.ckpt_ts or 0))",
     "max(self.trust_issued, int(self.ckpt_ts or 0))", "self.trust_issued"),
    ("V03", "v7", "A10 trust includes anchor / re-anchor issued_at",
     "t_trust = max(self.trust_issued, int(self.ckpt_ts or 0))", "max(self.trust_issued, int(self.ckpt_ts or 0))",
     "int(self.ckpt_ts or 0)"),
    ("V04", "v7", "A10 age uses the head time", "age = max(float(self.wall()), float(T.ts)) - t_trust",
     "max(float(self.wall()), float(T.ts))", "float(self.wall())"),
    ("V05", "v7", "A10 age uses the wall clock", "age = max(float(self.wall()), float(T.ts)) - t_trust",
     "max(float(self.wall()), float(T.ts))", "float(T.ts)"),
    ("V06", "v7", "A10 age boundary", "if age > self.max_anchor_age_s:", "age >", "age >="),
    ("V07", "v7", "A10 refusal (raise dropped)", 'raise ReadError("ANCHOR_STALE"', DROP, None),
    ("V08", "v7", "A10 refused sync restored",
     "            (self.ckpt, self.ckpt_ts, self.recent, self.pending, self.pending_recent, self.max_block,\n",
     "(self.ckpt, self.ckpt_ts, self.recent, self.pending, self.pending_recent, self.max_block,\n"
     "             self.max_block_ts, self._mono_at_max, self.cold) = saved", "_restore = saved"),
    ("V09", "v7", "A10 refused sync drops the cached view",
     "            self.last = None\n            self._persist()\n            raise ReadError(\"ANCHOR_STALE\"",
     "self.last = None", "pass"),
    ("V10", "v7", "A10 restored state persisted",
     "            self.last = None\n            self._persist()\n            raise ReadError(\"ANCHOR_STALE\"",
     "self._persist()", "pass"),
    ("V11", "v7", "A10 trust starts at the anchor issued_at", 'self.trust_issued = int(a.get("issued_at", 0))',
     'int(a.get("issued_at", 0))', "0"),
    ("V12", "v7", "A10 trust restored after restart",
     'self.trust_issued = max(self.trust_issued, int(d.get("trust_issued", 0)))',
     'max(self.trust_issued, int(d.get("trust_issued", 0)))', "self.trust_issued"),
    ("V13", "v7", "A10 re-anchor refreshes the trust", "self.trust_issued = max(self.trust_issued, issued)",
     "max(self.trust_issued, issued)", "self.trust_issued"),
    ("V14", "v7", "A10 trust persisted", '"trust_issued": getattr(self, "trust_issued", 0),',
     'getattr(self, "trust_issued", 0)', "0"),
    # ---------------------------------------------------------------- A4 monotonic re-anchor
    ("V15", "v7", "A4 schema p4-re-anchor/7", 'if b.get("schema") != REANCHOR_SCHEMA_V7 or to_checksum_address',
     'b.get("schema") != REANCHOR_SCHEMA_V7 or ', ""),
    ("V16", "v7", "A4 seq rule removed", "if seq <= self.reanchor_seq or ck[0] <= self.reanchor_ckpt_n",
     "seq <= self.reanchor_seq or ", ""),
    ("V17", "v7", "A4 seq boundary", "if seq <= self.reanchor_seq or ck[0] <= self.reanchor_ckpt_n",
     "seq <= self.reanchor_seq", "seq < self.reanchor_seq"),
    ("V18", "v7", "A4 checkpoint rule removed", "if seq <= self.reanchor_seq or ck[0] <= self.reanchor_ckpt_n",
     " or ck[0] <= self.reanchor_ckpt_n", ""),
    ("V19", "v7", "A4 checkpoint boundary", "if seq <= self.reanchor_seq or ck[0] <= self.reanchor_ckpt_n",
     "ck[0] <= self.reanchor_ckpt_n", "ck[0] < self.reanchor_ckpt_n"),
    ("V20", "v7", "A4 issued_at rule removed", "if seq <= self.reanchor_seq or ck[0] <= self.reanchor_ckpt_n",
     " or issued < self.reanchor_issued", ""),
    ("V21", "v7", "A4 issued_at boundary", "if seq <= self.reanchor_seq or ck[0] <= self.reanchor_ckpt_n",
     "issued < self.reanchor_issued", "issued <= self.reanchor_issued"),
    ("V22", "v7", "A4 replay refusal (raise dropped)", 'raise ReadError("REANCHOR_REPLAY"', DROP, None),
    ("V23", "v7", "A4 accepted re-anchor recorded",
     "self.reanchor_seq, self.reanchor_ckpt_n, self.reanchor_issued = seq, ck[0], issued",
     "self.reanchor_seq, self.reanchor_ckpt_n, self.reanchor_issued = seq, ck[0], issued", "pass"),
    ("V24", "v7", "A4 anchor checkpoint = first checkpoint floor",
     'self.reanchor_ckpt_n = int(a["checkpoint"]["number"]) if a.get("checkpoint") else -1',
     'int(a["checkpoint"]["number"]) if a.get("checkpoint") else -1', "-1"),
    ("V25", "v7", "A4 seq restored after restart", 'self.reanchor_seq = int(d.get("reanchor_seq", 0))',
     'int(d.get("reanchor_seq", 0))', "0"),
    ("V26", "v7", "A4 checkpoint floor restored", 'self.reanchor_ckpt_n = int(d.get("reanchor_ckpt_n", self.reanchor_ckpt_n))',
     'int(d.get("reanchor_ckpt_n", self.reanchor_ckpt_n))', "self.reanchor_ckpt_n"),
    ("V27", "v7", "A4 issued_at floor restored", 'self.reanchor_issued = int(d.get("reanchor_issued", self.reanchor_issued))',
     'int(d.get("reanchor_issued", self.reanchor_issued))', "self.reanchor_issued"),
    ("V28", "v7", "A4 seq persisted", '"reanchor_seq": getattr(self, "reanchor_seq", 0),',
     'getattr(self, "reanchor_seq", 0)', "0"),
    ("V29", "v7", "A4 checkpoint floor persisted", '"reanchor_ckpt_n": getattr(self, "reanchor_ckpt_n", -1),',
     'getattr(self, "reanchor_ckpt_n", -1)', "-1"),
    ("V30", "v7", "A4 issued_at floor persisted", '"reanchor_issued": getattr(self, "reanchor_issued", 0),',
     'getattr(self, "reanchor_issued", 0)', "0"),
    ("V31", "v7", "re-anchor format check first", "            check_sig_format(sigs)\n", "check_sig_format(sigs)",
     "pass"),
    ("V32", "v7", "re-anchor registry", 'if b.get("schema") != REANCHOR_SCHEMA_V7 or to_checksum_address',
     'to_checksum_address(b["registry"]) != self.address or', "False or"),
    ("V33", "v7", "re-anchor chain id", 'int(b["chain_id"]) != self.chain_id:', 'int(b["chain_id"]) != self.chain_id',
     "False"),
    ("V34", "v7", "re-anchor current epoch", "if E != max(self.sets):", "E != max(self.sets)", "E > max(self.sets)"),
    ("V35", "v7", "re-anchor sealers (clique)", 'if self.mode == "clique" and len(sealers) < 1:', "len(sealers) < 1",
     "len(sealers) < 0"),
    ("V36", "v7", "re-anchor checkpoint age boundary", "if ck[2] < self.max_block_ts - 7 * 86400:", "ck[2] <",
     "ck[2] <="),
    ("V37", "v7", "re-anchor checkpoint age (raise dropped)", 'raise ReadError("ANCHOR_INVALID", "re-anchor checkpoint far older',
     DROP, None),
    ("V38", "v7", "re-anchor signer membership", "good = {s for s in (recover65(d, x) for x in sigs) if s in appr}",
     "if s in appr}", "if s is not None}"),
    ("V39", "v7", "re-anchor quorum (raise dropped)", 'raise ReadError("ANCHOR_INVALID", f"re-anchor: {len(good)} valid',
     DROP, None),
    ("V40", "v7", "re-anchor signed by the CURRENT set", "k, appr = self._set(E)", "self._set(E)", "self._set(0)"),
    ("V41", "v7", "A4 seq is a required signed field", 'seq = int(b["seq"])', 'int(b["seq"])', 'int(b.get("seq", 1))'),
    # ---------------------------------------------------------------- A9 push channel
    ("V42", "v7", "A9 current epoch only", "if ep != max(self.sets):", "ep != max(self.sets)", "ep > max(self.sets)"),
    ("V43", "v7", "A9 refusal (raise dropped)", 'raise ReadError("SIGNATURE_INVALID", f"external revocation signed in epoch {ep}',
     DROP, None),
    ("V44", "v7", "A9 rule applied to revocations", 'if isinstance(msg, dict) and msg.get("type") == "revocation":',
     'isinstance(msg, dict) and msg.get("type") == "revocation"', "False"),
    ("V45", "v7", "A9 malformed epoch typed", 'raise ReadError("SIGNATURE_INVALID", "external revocation malformed: epoch")',
     DROP, None),
    # ---------------------------------------------------------------- A11 typed malformed answers
    ("V46", "v7", "A11 MALFORMED_RESPONSE raised", 'raise ReadError("MALFORMED_RESPONSE",', DROP, None),
    ("V47", "v7", "A11 every exception class wrapped", "except Exception as ex:  # noqa: BLE001 - lying node",
     "except Exception as ex:", "except ArithmeticError as ex:"),
    ("V48", "v7", "A11 typed errors passed through unchanged",
     "        except ReadError:\n            raise\n        except Exception as ex:  # noqa: BLE001 - lying node",
     "except ReadError:\n            raise\n        ", ""),
    ("V49", "v7", "A11 event recorded", 'self.events.append(("MALFORMED_RESPONSE",', "self.events.append(",
     "(lambda *a: None)("),
    # ---------------------------------------------------------------- A3 observed supersession
    ("V50", "v7", "A3 observed record on its track", 'if rec["track"] != track or rec["status"] != 1:',
     'rec["track"] != track or ', ""),
    ("V51", "v7", "A3 observed record status Active", 'if rec["track"] != track or rec["status"] != 1:',
     ' or rec["status"] != 1', ""),
    ("V52", "v7", "A3 superseded set checked", "if fp in self.superseded.get(th, {}):",
     "fp in self.superseded.get(th, {})", "False"),
    ("V53", "v7", "A3 superseded refusal (raise dropped)", 'raise ReadError("ROLLBACK", f"release {aid} (version',
     DROP, None),
    ("V54", "v7", "A3 floor boundary", '        if rec["version"] < fl:\n            raise ReadError("ROLLBACK", f"track version',
     'rec["version"] < fl', 'rec["version"] <= fl'),
    ("V55", "v7", "A3 floor refusal (raise dropped)", 'raise ReadError("ROLLBACK", f"track version', DROP, None),
    ("V56", "v7", "A3 observed record verified (k signatures)", "self._check_release(T, aid, rec, acc, other_ts)",
     "self._check_release(T, aid, rec, acc, other_ts)", "pass"),
    ("V57", "v7", "A3 previous active recorded as superseded", "if prev is not None and prev != fp:",
     "prev is not None and prev != fp", "False"),
    ("V58", "v7", "A3 superseded version value", 'pv = int(prev.rsplit(":", 2)[-2]) if prev.count(":") >= 5 else 0',
     'int(prev.rsplit(":", 2)[-2]) if prev.count(":") >= 5 else 0', "0"),
    ("V59", "v7", "A3 active record tracked", "        if prev != fp:\n            self.track_active[th] = fp",
     "if prev != fp:", "if False:"),
    ("V60", "v7", "A3 floor raised by an observed record", 'if rec["version"] > fl:', 'rec["version"] > fl', "False"),
    ("V61", "v7", "A3 observation persisted (important)", "        if changed:\n            self._persist()",
     "self._persist()", "pass"),
    ("V62", "v7", "A3 superseded set restored", 'self.superseded = {k: dict(v) for k, v in d.get("superseded", {}).items()}',
     '{k: dict(v) for k, v in d.get("superseded", {}).items()}', "{}"),
    ("V63", "v7", "A3 tracked active record restored", 'self.track_active = dict(d.get("track_active", {}))',
     'dict(d.get("track_active", {}))', "{}"),
    ("V64", "v7", "A3 superseded set persisted", '"superseded": getattr(self, "superseded", {}),',
     'getattr(self, "superseded", {})', "{}"),
    ("V65", "v7", "A3 tracked active record persisted", '"track_active": getattr(self, "track_active", {})}',
     'getattr(self, "track_active", {})', "{}"),
    # ---------------------------------------------------------------- v7 _verify_at
    ("V66", "v7", "A3 observation on every path (v6: OK only)", "if rec is not None and code in (0, 2, 5):",
     "code in (0, 2, 5)", "code in (0,)"),
    ("V67", "v7", "A3 observation on the MISMATCH path", "if rec is not None and code in (0, 2, 5):",
     "code in (0, 2, 5)", "code in (0, 5)"),
    ("V68", "v7", "A3 observation on the NOT_ACTIVE path", "if rec is not None and code in (0, 2, 5):",
     "code in (0, 2, 5)", "code in (0, 2)"),
    ("V69", "v7", "A6 trackOf reset after an accepted assignment", 'raise ReadError("ROLLBACK", "trackOf reset to 0',
     DROP, None),
    ("V70", "v7", "A6 assignment checked in group mode",
     "        if code == 0 and self.group_mode:\n            self._check_assignment(T, gw, track, v[s_asg], acc)",
     "self._check_assignment(T, gw, track, v[s_asg], acc)", "pass"),
    ("V71", "v7", "A6 group mode never falls back to own track", "        if self.group_mode:\n            aid_x = v[s_asg]",
     "if self.group_mode:", "if self.group_mode and v[s_track] != 0:"),
    ("V72", "v7", "A8 revocation signatures (group, unassigned)",
     "                if v[s_rev]:\n                    self._check_revocation(T, mh)", "self._check_revocation(T, mh)",
     "pass"),
    ("V73", "v7", "A8 on-chain revocation signatures", "        if code == 4:\n            self._check_revocation(T, mh)",
     "self._check_revocation(T, mh)", "pass"),
    ("V74", "v7", "code NOT_ACTIVE", "        elif rid != aid:\n            code = 5", "code = 5", "code = 0"),
    ("V75", "v7", "code NO_ACTIVE / MISMATCH", "code = 1 if aid == 0 else 2", "code = 1 if aid == 0 else 2",
     "code = 2 if aid == 0 else 1"),
    ("V76", "v7", "release id of the queried manifest",
     'rid = aid if (rec is not None and rec["mh"] == mh) else v2[s_rof]',
     'aid if (rec is not None and rec["mh"] == mh) else v2[s_rof]', "v2[s_rof]"),
    ("V77", "v7", "code REVOKED", "        if v[s_rev]:\n            code = 4", "if v[s_rev]:", "if False:"),
    ("V78", "v7", "A4 slot view of the active id", 'self._slot_seen(gk, f"aid:{track.hex()}", aid, T.ts)',
     'self._slot_seen(gk, f"aid:{track.hex()}", aid, T.ts)', "pass"),
    ("V79", "v7", "A4 slot view of the assignment id", 'self._slot_seen(gk, "asg", aid_x, T.ts)',
     'self._slot_seen(gk, "asg", aid_x, T.ts)', "pass"),
    ("V80", "v7", "A4 new-since for the observed record",
     'self._observe_active(T, track, aid, rec, acc, acc.get(f"aid:{track.hex()}_other_ts", 0))',
     'acc.get(f"aid:{track.hex()}_other_ts", 0)', "0"),
    ("V81", "v7", "expiry of the active release", 'out["version"], out["expires_at"] = rec["version"], rec["expires"]',
     'rec["expires"]', 'rec["expires"] + 1'),
    # added 14:40 UTC with the complete-header-batch fix (found by the A11 lying-node work)
    ("V82", "v7", "A11 complete header batch (raise dropped)", 'raise ReadError("HEADER_BATCH_INCOMPLETE"', DROP, None),
    ("V83", "v7", "A11 complete header batch (comparison)", "if [h.number for h in out] != numbers:",
     "!= numbers", "!= numbers[:len(out)]"),

    # ================================================================ v6 guard code reached by v7 (lightclient_v6.py)
    ('G01', "v6", 'A1 anchor k >= 2', 'if k < 2 or len(set(appr)) != len(appr) or len(appr) < k + 1:', 'k < 2', 'k < 1'),
    ('G02', "v6", 'A1 anchor n >= k + 1', 'if k < 2 or len(set(appr)) != len(appr) or len(appr) < k + 1:', 'len(appr) < k + 1', 'len(appr) < k'),
    ('G03', "v6", 'A1 anchor distinct approvers', 'if k < 2 or len(set(appr)) != len(appr) or len(appr) < k + 1:', 'len(set(appr)) != len(appr) or ', ''),
    ('G04', "v6", 'A1 anchor config', 'raise ReadError("ANCHOR_INVALID", f"k={k} n={len(appr)}', DROP, None),
    ('G05', "v6", 'A1 anchor signature cap', 'for x in doc.get("sigs", [])[:MAX_SIGS]) if s in appr}', '[:MAX_SIGS]', ''),
    ('G06', "v6", 'A1 anchor signer membership', 'for x in doc.get("sigs", [])[:MAX_SIGS]) if s in appr}', 'if s in appr}', 'if s is not None}'),
    ('G07', "v6", 'A1 anchor quorum (raise dropped)', 'raise ReadError("ANCHOR_INVALID", f"{len(good)} valid approver', DROP, None),
    ('G08', "v6", 'A1 anchor quorum threshold', '    if len(good) < k:\n', 'len(good) < k', 'len(good) < k - 1'),
    ('G09', "v6", 'A1 anchor code hash', 'raise ReadError("ANCHOR_INVALID", "anchor code hash differs', DROP, None),
    ('G10', "v6", 'A1 clique needs sealers', 'if mode == "clique" and not self.signers:', 'not self.signers', 'False'),
    ('G11', "v6", 'A1 chain id', 'raise ReadError("CHAIN_ID", f"{cid} != {self.chain_id}")', DROP, None),
    ('G12', "v6", 'A1 code hash of the proven account', 'raise ReadError("CODE_MISMATCH", "account code is not', DROP, None),
    ('G24', "v6", 'cold floor includes persist interval', 'self.cold_floor = max(self.ckpt_ts, (persisted_ts + self.persist_min_s)', '(persisted_ts + self.persist_min_s)', 'persisted_ts'),
    ('G25', "v6", 'cold start strict', 'if self.cold and T.ts > self.cold_floor:', 'T.ts > self.cold_floor', 'T.ts >= self.cold_floor'),
    ('G26', "v6", 'cold start rule removed', 'if self.cold and T.ts > self.cold_floor:', ' and T.ts > self.cold_floor', ''),
    ('G27', "v6", 'secure now(): monotonic floor', 'return max(wall, self.max_block_ts + (time.monotonic() - self._mono_at_max))', 'max(wall, self.max_block_ts + (time.monotonic() - self._mono_at_max))', 'wall'),
    ('G28', "v6", 'expiry boundary', 'elif c == 0 and tnow >= out["expires_at"]:', 'tnow >=', 'tnow >'),
    ('G29', "v6", 'expiry uses secure now', 'tnow = max(int(out["now_eff"]), T.ts)', 'max(int(out["now_eff"]), T.ts)', 'T.ts'),
    ('G30', "v6", 'A2 stored word cap', 'if nw > 2 * MAX_SIGS or nw % 2:', 'nw > 2 * MAX_SIGS or ', ''),
    ('G31', "v6", 'A2 stored word parity', 'if nw > 2 * MAX_SIGS or nw % 2:', ' or nw % 2', ''),
    ('G32', "v6", 'A2 quorum word check', 'if len(words) > 2 * MAX_SIGS or len(words) % 2:', 'len(words) > 2 * MAX_SIGS or len(words) % 2', 'False'),
    ('G33', "v6", 'A2 signer membership', 'good = {s for s in signers if s is not None and s in appr}', ' and s in appr', ''),
    ('G34', "v6", 'A2 distinct signers', 'good = {s for s in signers if s is not None and s in appr}', '{s for s in signers if s is not None and s in appr}', '[s for s in signers if s is not None and s in appr]'),
    ('G35', "v6", 'A2 quorum (raise dropped)', 'raise ReadError("SIGNATURE_INVALID", f"{what}: {len(good)} valid signature(s)', DROP, None),
    ('G36', "v6", 'A2 threshold boundary', '        if len(good) < k:\n            raise ReadError("SIGNATURE_INVALID", f"{what}', 'len(good) < k', 'len(good) < k - 1'),
    ('G37', "v6", 'A3 unverified epoch', 'raise ReadError("SIGNATURE_INVALID", f"{what}: signed in unverified epoch', DROP, None),
    ('G38', "v6", 'A3 epoch rule removed', '        if ep < E:\n', 'if ep < E:', 'if False:'),
    ('G39', "v6", 'A3 high-water boundary', 'if hw is None or nonce < 1 or nonce > hw:', 'nonce > hw', 'nonce >= hw'),
    ('G40', "v6", 'A3 high-water removed', 'raise ReadError("SIGNATURE_INVALID", f"{what}: epoch {ep} counter {nonce}', DROP, None),
    ('G41', "v6", 'A3 counter >= 1', 'if hw is None or nonce < 1 or nonce > hw:', 'nonce < 1 or ', ''),
    ('G42', "v6", 'A3 digest in the closed chain', 'raise ReadError("SIGNATURE_INVALID", f"{what}: digest not in epoch', DROP, None),
    ('G43', "v6", 'A3 digest list folds to the signed chain', 'f"epoch {ep} digest list does not hash to its signed chain"', DROP, None),
    ('G44', "v6", 'A4 deadline >= recordedAt boundary', 'if au["deadline"] < au["recorded"]:', 'au["deadline"] <', 'au["deadline"] <='),
    ('G45', "v6", 'A4 deadline >= recordedAt removed', '(expired signature)")', DROP, None),
    ('G46', "v6", 'A4 recordedAt <= ts(T) boundary', 'if au["recorded"] > T.ts:', 'au["recorded"] >', 'au["recorded"] >='),
    ('G47', "v6", 'A4 recordedAt <= ts(T) removed', 'f"{what}: recordedAt in the future of block', DROP, None),
    ('G48', "v6", 'A4 new-since boundary', 'if new_since and au["recorded"] < new_since:', 'au["recorded"] <', 'au["recorded"] <='),
    ('G49', "v6", 'A4 new-since removed (releases)', 'is_new = acc.get("active") != fp and other_ts', 'acc.get("active") != fp and other_ts', 'False'),
    ('G50', "v6", 'A4 new-since removed (assignments)', 'new_since = o if (acc.get("assign") != fp and o) else None', 'o if (acc.get("assign") != fp and o) else None', 'None'),
    ('G51', "v6", 'A5 epoch never rolls back', 'raise ReadError("ROLLBACK", f"registry epoch {epoch} <', DROP, None),
    ('G52', "v6", 'A5 set k >= 2', 'if na > MAX_SIGS or k < 2 or na < k + 1:', 'k < 2', 'k < 1'),
    ('G53', "v6", 'A5 set n >= k + 1', 'if na > MAX_SIGS or k < 2 or na < k + 1:', 'na < k + 1', 'na < k'),
    ('G54', "v6", 'A5 set size cap', 'if na > MAX_SIGS or k < 2 or na < k + 1:', 'na > MAX_SIGS or ', ''),
    ('G55', "v6", 'A5 set distinct approvers', 'if len(set(appr)) != na or ZERO_ADDR in appr:', 'len(set(appr)) != na or ', ''),
    ('G56', "v6", 'A5 set no zero approver', 'if len(set(appr)) != na or ZERO_ADDR in appr:', ' or ZERO_ADDR in appr', ''),
    ('G57', "v6", 'A5 set signed in epoch e-1', 'if au["epoch"] != e - 1 or au["nonce"] != hwa + 1', 'au["epoch"] != e - 1 or ', ''),
    ('G58', "v6", 'A5 set signed at counter hwA+1', 'if au["epoch"] != e - 1 or au["nonce"] != hwa + 1', 'au["nonce"] != hwa + 1 or ', ''),
    ('G59', "v6", 'A5 set deadline', 'if au["epoch"] != e - 1 or au["nonce"] != hwa + 1', ' or au["deadline"] < au["recorded"]', ''),
    ('G60', "v6", 'A5 set quorum of set e-1', 'self._quorum(d, au["words"], e - 1, f"approver set {e}")', 'self._quorum(d, au["words"], e - 1, f"approver set {e}")', 'pass'),
    ('G61', "v6", 'A5 epoch floor raised', 'if epoch > self.floor_epoch:', 'epoch > self.floor_epoch', 'False'),
    ('G70', "v6", 'A6 assignment group namespace', 'if aid_x == 0 or group_track(name) != track or v[s_gw] > 256:', 'group_track(name) != track or ', ''),
    ('G71', "v6", 'A6 gateway listed in its assignment', 'if bytes(gw) not in gws:', 'bytes(gw) not in gws', 'False'),
    ('G72', "v6", 'A6 assignment floor', 'if sig_seq < self.floor_assign:', 'sig_seq < self.floor_assign', 'False'),
    ('G73', "v6", 'A6 assignment signatures', 'self._check_auth(T, base + A["auth"][0], K_ASSIGN, ph,', 'self._check_auth(', '(lambda *a, **kw: None)('),
    ('G74', "v6", 'A7 equivocation compare', 'if old is not None and old != d.hex():', 'old != d.hex()', 'old == d.hex()'),
    ('G75', "v6", 'A7 equivocation raise', 'f"EQUIVOCATION: two signed actions under counter', DROP, None),
    ('G76', "v6", 'A7 counters recorded', '        if self._note_seen(ep, cls, nonce, d):', 'self._note_seen(ep, cls, nonce, d)', 'False'),
    ('G79', "v6", 'A8 external revocation honoured', 'if bytes(manifest_hash).hex() in self.revoked_ext:', 'bytes(manifest_hash).hex() in self.revoked_ext', 'False'),
    ('G80', "v6", 'A8 external message type', 'if t != "revocation":', 't != "revocation"', 'False'),
    ('G81', "v6", 'A8 external nonce >= 1', '0 < nonce < 2 ** 64', '0 < nonce', '0 <= nonce'),
    ('G82', "v6", 'A8 external mh length', 'if len(mh) != 32 or len(reason) != 32', 'len(mh) != 32 or ', ''),
    ('G83', "v6", 'A8 external format check first', 'check_sig_format(msg.get("sigs"), limit=MAX_SIGS)', 'check_sig_format(msg.get("sigs"), limit=MAX_SIGS)', 'pass'),
    ('G84', "v6", 'A8 external epoch rule', 'self._epoch_rule(None, ep, nonce, "R", d, "external revocation")', 'self._epoch_rule(None, ep, nonce, "R", d, "external revocation")', 'pass'),
    ('G85', "v6", 'A8 external quorum', 'self._quorum(d, None, ep, "external revocation", signers=signers)', 'self._quorum(d, None, ep, "external revocation", signers=signers)', 'pass'),
    ('G86', "v6", 'A8 external equivocation record', 'self._note_seen(ep, "R", nonce, d)', 'self._note_seen(ep, "R", nonce, d)', 'pass'),
    ('G87', "v6", 'format: count >= 1', 'if not isinstance(sigs, list) or not 1 <= len(sigs) <= limit:', '1 <= len(sigs)', '0 <= len(sigs)'),
    ('G88', "v6", 'format: count <= limit', 'if not isinstance(sigs, list) or not 1 <= len(sigs) <= limit:', '<= limit:', '<= limit + 1:'),
    ('G89', "v6", 'format: list type', 'if not isinstance(sigs, list) or not 1 <= len(sigs) <= limit:', 'not isinstance(sigs, list) or ', ''),
    ('G90', "v6", 'format: element type', 'raise ReadError("SIGNATURE_INVALID", "signature format")', DROP, None),
    ('G91', "v6", 'format: length', 'if len(h) != 130:', 'len(h) != 130', 'len(h) < 130'),
    ('G92', "v6", 'format: hex', 'raise ReadError("SIGNATURE_INVALID", "signature hex")', DROP, None),

    # ================================================================ parsing / layout (lightclient_v4.py, lightclient_v6.py)
    # ---------------------------------------------------------------- header RLP + hash recomputation (v4)
    ("P01", "v4", "seal hash strips exactly the 65 seal bytes", "        extra = extra[:-65]", "extra[:-65]", "extra[:-64]"),
    ("P02", "v4", "header field order", '_i(blk["number"]), _i(blk["gasLimit"]), _i(blk["gasUsed"]), _i(blk["timestamp"]), extra,',
     '_i(blk["gasLimit"]), _i(blk["gasUsed"])', '_i(blk["gasUsed"]), _i(blk["gasLimit"])'),
    ("P03", "v4", "optional header fields hashed", "        if blk.get(k) is not None:", "if blk.get(k) is not None:",
     'if blk.get(k) is not None and k != "baseFeePerGas":'),
    ("P04", "v4", "header hash recomputed and compared", 'if h != _b(blk["hash"]):', 'h != _b(blk["hash"])', "False"),
    ("P05", "v4", "header hash mismatch (raise dropped)", 'raise ReadError("HEADER_INVALID", f"block {self.number}: hash does not',
     DROP, None),
    ("P06", "v4", "header hash = recomputed hash", "        self.hash = h\n", "self.hash = h", 'self.hash = _b(blk["hash"])'),
    # ---------------------------------------------------------------- seal recovery (v4)
    ("P07", "v4", "seal length >= 97 bytes", "if len(self.extra) < 97:", "< 97", "< 66"),
    ("P08", "v4", "no seal (raise dropped)", 'raise ReadError("SEAL_INVALID", f"block {self.number}: no seal")', DROP,
     None),
    ("P09", "v4", "seal = last 65 bytes", "seal = self.extra[-65:]", "[-65:]", "[-66:-1]"),
    ("P10", "v4", "recovery id in {0, 1}", "if v not in (0, 1):", "v not in (0, 1)", "v not in (0, 1, 2, 3)"),
    ("P11", "v4", "seal recovery failure typed",
     "            except Exception as ex:  # noqa: BLE001\n                raise ReadError(\"SEAL_INVALID\", f\"block {self.number}: {type(ex)",
     "except Exception as ex:", "except ValueError as ex:"),
    ("P12", "v4", "seal checked in clique mode", "        if clique:\n", "if clique:", "if False:"),
    ("P13", "v4", "seal hash over the header without the seal",
     "keccak(rlp.encode(header_fields(blk, strip_seal=True)))).to_checksum_address()", "strip_seal=True",
     "strip_seal=False"),
    ("P14", "v4", "signer list = extraData[32:-65]", "lst = self.extra[32:-65]", "[32:-65]", "[33:-65]"),
    ("P15", "v4", "signer list: every 20-byte entry", "for i in range(0, len(lst), 20)), key=addr_key)",
     "range(0, len(lst), 20)", "range(0, len(lst) - 20, 20)"),
    # ---------------------------------------------------------------- Merkle-Patricia proofs (v4)
    ("P16", "v4", "nibble order", "out += [x >> 4, x & 15]", "[x >> 4, x & 15]", "[x & 15, x >> 4]"),
    ("P17", "v4", "HP leaf flag", "leaf = flag >= 2", ">= 2", "> 2"),
    ("P18", "v4", "HP odd-length path", "return (n[1:] if flag % 2 == 1 else n[2:]), leaf", "flag % 2 == 1",
     "flag % 2 == 0"),
    ("P19", "v4", "HP even-length path skips the pad nibble", "return (n[1:] if flag % 2 == 1 else n[2:]), leaf",
     "n[2:]", "n[1:]"),
    ("P20", "v4", "nodes looked up BY HASH (positional fallback)",
     "            if len(want) != 32 or want not in nodes:\n",
     "            if len(want) != 32 or want not in nodes:\n"
     "                raise ReadError(\"PROOF_INVALID\", \"missing or unreferenced node\")\n"
     "            node = rlp.decode(nodes[want])",
     "            node = rlp.decode(nodes[want] if want in nodes else proof[min(_, len(proof) - 1)])"),
    ("P21", "v4", "missing node typed", "if len(want) != 32 or want not in nodes:", " or want not in nodes", ""),
    ("P22", "v4", "empty trie", "    if root == EMPTY_TRIE:\n        return None", "root == EMPTY_TRIE", "False"),
    ("P23", "v4", "branch child by path nibble", "child = node[path[i]]", "node[path[i]]", "node[path[i] ^ 1]"),
    ("P24", "v4", "absence through an empty branch child", '            if child == b"":\n                return None',
     'if child == b"":', "if False:"),
    ("P25", "v4", "leaf path must equal the rest of the key", "return node[1] if path[i:] == seg else None",
     "node[1] if path[i:] == seg else None", "node[1]"),
    ("P26", "v4", "absence through an extension mismatch", "if path[i:i + len(seg)] != seg:",
     "path[i:i + len(seg)] != seg", "False"),
    ("P27", "v4", "extension consumes its path", "            i += len(seg)\n", "i += len(seg)", "i += len(seg) + 1"),
    ("P28", "v4", "node arity (raise dropped)", 'raise ReadError("PROOF_INVALID", f"node with {len(node)} items")', DROP,
     None),
    ("P29", "v4", "proof depth bound", "    for _ in range(200):\n        if isinstance(want, (bytes, bytearray)):",
     "range(200)", "range(3)"),
    ("P30", "v4", "branch value at the end of the path", "return node[16] or None", "node[16] or None", "node[16]"),
    # ---------------------------------------------------------------- EIP-2098 signature words (v4)
    ("P31", "v4", "every signature word pair", "for i in range(0, len(words) - 1, 2):", "len(words) - 1",
     "len(words) - 2"),
    ("P32", "v4", "y-parity bit", "v, s = vs >> 255, vs & ((1 << 255) - 1)", "vs >> 255", "vs >> 254"),
    ("P33", "v4", "s mask", "v, s = vs >> 255, vs & ((1 << 255) - 1)", "(1 << 255) - 1", "(1 << 256) - 1"),
    ("P34", "v4", "r / vs word order", 'r, vs = int.from_bytes(words[i], "big"), int.from_bytes(words[i + 1], "big")',
     'words[i], "big"), int.from_bytes(words[i + 1]', 'words[i + 1], "big"), int.from_bytes(words[i]'),
    ("P35", "v4", "invalid signature word -> None (typed)", "        except Exception:  # noqa: BLE001\n            out.append(None)",
     "except Exception:", "except ValueError:"),
    # ---------------------------------------------------------------- LayoutV6 slot arithmetic / field unpacking (v6)
    ("P36", "v6", "mapping key: int big-endian", '            return x.to_bytes(32, "big")', '"big"', '"little"',
     "class LayoutV6:"),
    ("P37", "v6", "mapping key: bytes left-padded", 'return bytes(x).rjust(32, b"\\0")', "rjust", "ljust",
     "class LayoutV6:"),
    ("P38", "v6", "mapping slot = keccak(key . slot)", 's = int.from_bytes(keccak(self._pad(k) + self._pad(s)), "big")',
     "self._pad(k) + self._pad(s)", "self._pad(s) + self._pad(k)", "class LayoutV6:"),
    ("P39", "v6", "mapping base slot", "        s = self.base[label][0]\n", "self.base[label][0]", "self.base[label][0] + 1",
     "class LayoutV6:"),
    ("P40", "v6", "array element offset", 'return int.from_bytes(keccak(slot.to_bytes(32, "big")), "big") + i', "+ i",
     "+ i + 1", "class LayoutV6:"),
    ("P41", "v6", "array data at keccak(slot)", 'return int.from_bytes(keccak(slot.to_bytes(32, "big")), "big") + i',
     'int.from_bytes(keccak(slot.to_bytes(32, "big")), "big") + i', "slot + 1 + i", "class LayoutV6:"),
    ("P42", "v6", "field byte offset", "return (word >> (8 * off)) & ((1 << (8 * nb)) - 1)", "(word >> (8 * off))",
     "(word >> off)", "class LayoutV6:"),
    ("P43", "v6", "field width", "return (word >> (8 * off)) & ((1 << (8 * nb)) - 1)", "((1 << (8 * nb)) - 1)",
     "((1 << (8 * nb + 8)) - 1)", "class LayoutV6:"),
    ("P44", "v6", "top-level packed variable offset", 'return self.field(w, off, int(self.types[t]["numberOfBytes"]))',
     "self.field(w, off,", "self.field(w, 0,", "class LayoutV6:"),
    ("P45", "v6", "struct member offset",
     'return {m["label"]: (int(m["slot"]), m["offset"], int(self.types[m["type"]]["numberOfBytes"]))',
     'm["offset"]', "0", "class LayoutV6:"),
    ("P46", "v6", "struct member slot",
     'return {m["label"]: (int(m["slot"]), m["offset"], int(self.types[m["type"]]["numberOfBytes"]))',
     'int(m["slot"])', "0", "class LayoutV6:"),
    # ---------------------------------------------------------------- account / storage proofs (v6 reader)
    ("P47", "v6", "account RLP field order", "_nonce, _bal, sroot, chash = rlp.decode(acc)", "_nonce, _bal, sroot, chash",
     "_nonce, _bal, chash, sroot"),
    ("P48", "v6", "absent account typed", 'raise ReadError("CODE_MISMATCH", "no account at the registry address")', DROP,
     None),
    ("P49", "v6", "storage proofs matched BY KEY", 'sp = {int(x["key"], 16): x for x in r["storageProof"]}',
     '{int(x["key"], 16): x for x in r["storageProof"]}', 'dict(zip(slots, r["storageProof"]))'),
    ("P50", "v6", "storage value from the proof, not the JSON",
     'got[s] = int.from_bytes(rlp.decode(v), "big") if v is not None else 0',
     'int.from_bytes(rlp.decode(v), "big") if v is not None else 0', 'int(x["value"], 16)'),
    ("P51", "v6", "missing storage proof typed", 'raise ReadError("PROOF_INVALID", f"slot {s:#x} missing")', DROP, None),
    # ---------------------------------------------------------------- header following (v6 reader)
    ("P52", "v6", "null header retried", "if all(blk is not None for blk in blks):",
     "all(blk is not None for blk in blks)", "True"),
    ("P53", "v6", "lagging node exhausted (raise dropped)",
     'raise ReadError("UNREACHABLE", "header missing on the serving node (lagging node)")', DROP, None),
    ("P54", "v6", "tip window hash-linked", "if prev is not None and h.parent != prev:", " and h.parent != prev",
     " and False"),
    ("P55", "v6", "full linking: parent hash", "if h.parent != prev or h.number != prev_n + 1:", "h.parent != prev or ",
     ""),
    ("P56", "v6", "in-turn difficulty", "in_turn = self.signers.index(h.signer) == h.number % n", "h.number % n",
     "(h.number + 1) % n"),
    ("P57", "v6", "epoch header signer list (linked)",
     "if h.number % epoch_len() == 0 and h.signer_list() != self.signers:", " and h.signer_list() != self.signers",
     " and False"),
    ("P58", "v6", "epoch header signer list (tip sync)",
     'if self.mode == "clique" and (h.signer not in self.signers or h.signer_list() != self.signers):',
     " or h.signer_list() != self.signers", ""),
    ("P59", "v6", "recency window", "if lim and h.signer in recent[-lim:]:", "recent[-lim:]", "recent[-lim:-1]"),
    ("P60", "v6", "unknown sealer typed", "        if h.signer not in self.signers:\n", "if h.signer not in self.signers:",
     "if False:"),
    ("P61", "v6", "header time never decreases", "if h.ts < prev_ts:", "h.ts < prev_ts", "h.ts < prev_ts - 3600"),
    ("P62", "v6", "header time future tolerance", "if h.ts > self.now() + self.future_tol:", "+ self.future_tol",
     "+ self.future_tol + 7200"),
    ("P63", "v6", "checkpoint header unchanged", "        if H.hash != h:\n", "H.hash != h", "False"),
]

# Survivors that no test can kill because the observable behaviour is identical (same answers, same ReadError codes);
# decided by reading the code and stated BEFORE the first development run of this script.
EQUIVALENT = {
    "G32": "(v6 study) _quorum's word check is only reachable with words from _auth_at, which already enforced count "
           "and parity",
    "G37": "(v6 study) a record signed in an epoch > E is then refused by _set(ep) in _quorum with the same "
           "SIGNATURE_INVALID",
    "G41": "(v6 study) counter 0 of a closed epoch: ds[-1] is the closed chain's last digest, never the forged one -> "
           "refused by the digest-chain rule with the same SIGNATURE_INVALID",
    "G84": "v7 A9 lets only revocations of the CURRENT epoch E reach the v6 push path; _epoch_rule(ep == E) does "
           "nothing (its ep > E and ep < E branches are unreachable from the push channel)",
    "V09": "after the restore, self.last (if any) refers to the restored checkpoint block; sync() then returns that "
           "same header object instead of re-fetching the identical header",
    "V58": "the superseded set is only tested for MEMBERSHIP of the fingerprint; the stored version value is never read",
    "P06": "self.hash is only assigned after h == the served hash was checked",
    "P10": "a recovery id 2 / 3 makes eth_keys raise in the seal recovery, which is reported as the same SEAL_INVALID",
    "P28": "a node with another arity is decoded from the same hash again in the next loop iteration and ends in "
           "'proof too deep' (the same PROOF_INVALID); besides, hash-referenced nodes are genuine trie nodes",
    "P30": "a value in a branch's 17th slot at the END of the path needs a key that is a prefix of another key; all "
           "keys are 32-byte keccak hashes (64 nibbles), so the branch is unreachable",
    "P37": "every bytes mapping key the reader uses (manifest hash, gateway id, track) is exactly 32 bytes, so rjust "
           "and ljust are the identity",
}


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def _scope(lines, scope):
    if scope is None:
        return 0, len(lines)
    st = [i for i, ln in enumerate(lines) if ln.strip().startswith(scope)]
    if len(st) != 1:
        raise SystemExit(f"scope {scope!r} found {len(st)} times")
    i0 = st[0]
    ind = len(lines[i0]) - len(lines[i0].lstrip())
    j = i0 + 1
    while j < len(lines):
        ln = lines[j]
        if ln.strip() and len(ln) - len(ln.lstrip()) <= ind and not ln.lstrip().startswith((")", "]", "}", "#")):
            break
        j += 1
    return i0, j


def apply(src, m):
    mid, fk, rule, anchor, old, new = m[:6]
    scope = m[6] if len(m) > 6 else None
    lines = src.splitlines(keepends=True)
    lo, hi = _scope(lines, scope)
    span = anchor.count("\n") + (0 if anchor.endswith("\n") else 1)
    if "\n" in anchor:            # multi-line / whole-line anchor: the lines starting at i begin with the anchor text
        pos = [i for i in range(lo, hi) if "".join(lines[i:i + max(span, 1)]).startswith(anchor)]
    else:
        pos = [i for i in range(lo, hi) if anchor in lines[i]]
    if len(pos) != 1:
        raise SystemExit(f"{mid}: anchor found {len(pos)} times in {fk}: {anchor!r}")
    i = pos[0]
    if old == DROP:
        j = i
        while "raise ReadError(" not in lines[j]:
            j -= 1
        if i - j > 2:
            raise SystemExit(f"{mid}: raise not found near anchor")
        i = j
        k, depth = i, 0
        while True:
            depth += lines[k].count("(") - lines[k].count(")")
            if depth <= 0:
                break
            k += 1
        orig = "".join(lines[i:k + 1])
        mut = orig.replace("raise ReadError(", "ReadError(", 1)
        mut = re.sub(r"\) from None(\s*)$", r")\1", mut)
        lines[i:k + 1] = [mut]
        line_no = i + 1
    else:
        # region = the anchor span, extended to the end of the statement if `old` runs past it
        end = i + max(span, 1)
        region = "".join(lines[i:end])
        while region.count(old) == 0 and end < len(lines) and end - i < 6:
            end += 1
            region = "".join(lines[i:end])
        if region.count(old) != 1:
            raise SystemExit(f"{mid}: {old!r} occurs {region.count(old)} times in the anchor span (line {i + 1})")
        off = region.index(old)
        line_no = i + 1 + region[:off].count("\n")
        orig = region
        mut = region.replace(old, new)
        lines[i:end] = [mut]
    out = "".join(lines)
    compile(out, FILES[fk].name, "exec")
    return out, line_no, orig.rstrip("\n"), mut.rstrip("\n")


BOOT = r"""
import importlib, os, sys
tmp, chain, mod = sys.argv[1], sys.argv[2], sys.argv[3]
sys.argv = ['pytest'] + sys.argv[4:]
sys.path[:0] = [tmp, chain]
sys.dont_write_bytecode = True
m = importlib.import_module(mod)
assert os.path.dirname(os.path.abspath(m.__file__)) == os.path.abspath(tmp), m.__file__
for other in ('lightclient_v4', 'lightclient_v6', 'lightclient_v7'):
    o = importlib.import_module(other)
    want = tmp if other == mod else chain
    assert os.path.dirname(os.path.abspath(o.__file__)) == os.path.abspath(want), (other, o.__file__)
import pytest
rc = pytest.main(sys.argv[1:])
assert os.path.dirname(os.path.abspath(sys.modules[mod].__file__)) == os.path.abspath(tmp)
sys.exit(rc)
"""
INFRA = ("anvil did not start", "Address already in use", "ConnectionRefusedError", "Max retries exceeded")
DESELECT = []


def deselect_v6_variants():
    """node ids of the v6 (xfail-strict contrast) variants of tests/test_regression_v7.py"""
    p = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", "-o",
                        "addopts=", "tests/test_regression_v7.py"], cwd=HERE, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    ids = [ln.strip() for ln in p.stdout.splitlines() if "::" in ln and re.search(r"[\[-]v6[\]-]", ln)]
    if not ids:
        raise SystemExit("could not collect the v6 variants of tests/test_regression_v7.py:\n" + p.stdout[-500:])
    return ids


def run_one(fk, src, timeout, tag):
    d = Path(tempfile.mkdtemp(prefix=f"mut7_{tag}_"))
    try:
        (d / FILES[fk].name).write_text(src, encoding="utf-8")
        for a in ARTEFACTS:
            shutil.copy(a, d / a.name)
        cmd = [sys.executable, "-c", BOOT, str(d), str(HERE), FILES[fk].stem, "-x", "-q", "-rf", "-p",
               "no:cacheprovider", "-o", "addopts=", *SUITE] + [x for i in DESELECT for x in ("--deselect", i)]
        t0 = time.time()
        for attempt in range(2):
            try:
                p = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                   timeout=timeout, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
            except subprocess.TimeoutExpired:
                return {"status": "killed", "killed_by": f"timeout {timeout}s", "rc": None,
                        "seconds": round(time.time() - t0, 1)}
            out = p.stdout + p.stderr
            if p.returncode != 0 and any(x in out for x in INFRA) and attempt == 0:
                continue                                   # infrastructure flake: retry once
            break
        failed = [ln.split(" ", 1)[1].split(" - ")[0] for ln in out.splitlines() if ln.startswith(("FAILED ", "ERROR "))]
        status = "survived" if p.returncode == 0 else "killed"
        tail = "\n".join(out.strip().splitlines()[-3:])
        return {"status": status, "rc": p.returncode, "killed_by": failed[0] if failed else (None if status ==
                "survived" else tail[-300:]), "seconds": round(time.time() - t0, 1), "summary": tail[-200:]}
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--only", default="")
    ap.add_argument("--label", default="")
    ap.add_argument("--list", action="store_true", help="build every mutant, print the table, run nothing")
    a = ap.parse_args()
    srcs = {k: f.read_text(encoding="utf-8") for k, f in FILES.items()}
    ids = [m[0] for m in MUTANTS]
    assert len(ids) == len(set(ids)), "duplicate mutant id"
    assert set(EQUIVALENT) <= set(ids), set(EQUIVALENT) - set(ids)
    sel = [m for m in MUTANTS if not a.only or m[0] in a.only.split(",")]
    built = []
    for m in sel:
        s, ln, o, n = apply(srcs[m[1]], m)
        built.append((m, s, ln, o, n))
    if a.list:
        for m, s, ln, o, n in built:
            print(f"{m[0]} {m[1]} L{ln} {m[2]} | {o.strip()[:70]!r} -> {n.strip()[:70]!r}")
        print(len(built), "mutants")
        return
    if not os.environ.get("ANVIL"):
        raise SystemExit("set ANVIL=<anvil executable>")
    DESELECT[:] = deselect_v6_variants()
    t_start = time.time()
    base = run_one("v7", srcs["v7"], a.timeout, "base")
    print(f"baseline: {base['status']} ({base['seconds']} s); deselected v6 contrast variants: {len(DESELECT)}",
          flush=True)
    if base["status"] != "survived":
        raise SystemExit(f"unmutated reader fails the suite: {base}")
    res = {}
    with cf.ThreadPoolExecutor(a.workers) as ex:
        futs = {ex.submit(run_one, m[1], s, a.timeout, m[0]): (m, ln, o, n) for m, s, ln, o, n in built}
        for f in cf.as_completed(futs):
            m, ln, o, n = futs[f]
            r = f.result()
            res[m[0]] = {"id": m[0], "file": FILES[m[1]].name, "rule": m[2], "line": ln, "original": o, "mutant": n,
                         "operator": "drop raise (-> expression statement)" if m[4] == DROP else
                         f"replace {m[4]!r} -> {m[5]!r}", **r}
            print(f"{m[0]} {m[1]} L{ln} {r['status']:8s} {r['seconds']:6.1f}s  {m[2]}  <- {r.get('killed_by')}",
                  flush=True)
    end = run_one("v7", srcs["v7"], a.timeout, "end")
    rows = [res[m[0]] for m, *_ in built]
    surv = [r for r in rows if r["status"] == "survived"]
    for r in surv:
        r["classification"] = ("equivalent: " + EQUIVALENT[r["id"]]) if r["id"] in EQUIVALENT else "test gap"
    for r in rows:
        if r["status"] == "killed" and r["id"] in EQUIVALENT:
            r["classification"] = "declared equivalent but KILLED (declaration wrong)"
    killed = sum(r["status"] == "killed" for r in rows)
    eq = sum(r["id"] in EQUIVALENT for r in surv)
    by_file = {}
    for r in rows:
        d = by_file.setdefault(r["file"], {"n": 0, "killed": 0, "survived": 0, "equivalent": 0})
        d["n"] += 1
        d[r["status"]] += 1
        d["equivalent"] += r["status"] == "survived" and r["id"] in EQUIVALENT
    doc = {"what": "mutation testing of the v7 ledger reader over lightclient_v7.py, the v6 code it reaches and the "
                   "v4 parsing primitives (round-6 R2 M2 (d))",
           "label": a.label, "phase": "development (pre-freeze)" if a.label.startswith("dev") else "registered",
           "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "files_sha256": {f.name: sha(f) for f in FILES.values()}, "suite": {s: sha(HERE / s) for s in SUITE},
           "deselected": DESELECT, "python": sys.version.split()[0], "workers": a.workers, "timeout_s": a.timeout,
           "baseline": base, "baseline_end": end, "runtime_s": round(time.time() - t_start, 1),
           "n_mutants": len(rows), "killed": killed, "survived": len(surv), "equivalent_survivors": eq,
           "score_all": round(killed / len(rows), 4) if rows else None,
           "score_excl_equivalent": round(killed / (len(rows) - eq), 4) if rows and len(rows) > eq else None,
           "by_file": by_file,
           "survivors": [{"id": r["id"], "file": r["file"], "line": r["line"], "rule": r["rule"],
                          "classification": r["classification"]} for r in surv],
           "equivalent_declared": EQUIVALENT, "mutants": rows}
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    md = [f"# Reader mutation study v7 (lightclient_v7 / _v6 / _v4) - {doc['phase']}{' - ' + a.label if a.label else ''}",
          "", f"- UTC {doc['utc']}; runtime {doc['runtime_s']} s ({a.workers} workers); baseline {base['status']} / "
              f"end {end['status']}",
          "- files: " + ", ".join(f"`{k}` ({v[:12]})" for k, v in doc["files_sha256"].items()),
          "- kill suite: " + ", ".join(f"`{s}` ({v[:12]})" for s, v in doc["suite"].items()) +
          f"; {len(DESELECT)} v6 contrast variants of test_regression_v7.py deselected",
          f"- **{killed}/{len(rows)} killed** (score {doc['score_all']}); survivors {len(surv)}, of which declared "
          f"equivalent {eq} -> score excluding equivalent mutants {doc['score_excl_equivalent']}",
          "- per file: " + "; ".join(f"{k}: {v['killed']}/{v['n']} killed, {v['equivalent']} equivalent"
                                    for k, v in by_file.items()), "",
          "Survivors: " + (", ".join(f"{x['id']} ({x['classification'].split(':')[0]})" for x in doc["survivors"])
                           or "none"), "",
          "| id | file | line | rule | operator | result | killed by / classification |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        why = r.get("classification") or (r.get("killed_by") or "")
        md.append(f"| {r['id']} | {r['file']} | {r['line']} | {r['rule']} | {r['operator'].replace('|', '/')[:90]} | "
                  f"{r['status']} | {str(why).replace('|', '/')[:120]} |")
    out.with_suffix(".md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(json.dumps({k: doc[k] for k in ("n_mutants", "killed", "survived", "equivalent_survivors", "score_all",
                                          "score_excl_equivalent", "runtime_s")}))
    print("survivors:", [(s["id"], s["classification"][:40]) for s in doc["survivors"]])


if __name__ == "__main__":
    main()
