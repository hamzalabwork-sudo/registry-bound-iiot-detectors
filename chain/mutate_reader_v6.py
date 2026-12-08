"""Mutation testing of the gateway-side reader's guards (lightclient_v6.py; round-5 R2 M3 (b)).

Hand-made, mutmut-style operators, applied ONE AT A TIME to a COPY of lightclient_v6.py (the original is never edited).
Each mutant is written as lightclient_v6.py into a fresh temporary directory (with a copy of ModelRegistryV6.json, which
the reader loads from its own directory); a subprocess puts that directory FIRST on sys.path, imports the mutant as
module `lightclient_v6` (asserting that the mutant file is the one loaded), then runs the kill suite with pytest -x:
  tests/test_reader_guards_v6.py, tests/test_lightclient_v6.py, tests/test_r2_regression_v6.py
A mutant is KILLED when the suite fails (any failing test, error or timeout), SURVIVED when it passes. The unmutated
reader is run first (baseline must pass) and again last (stability). The mutant list is static and ordered; each entry
locates its line by a unique anchor text (the line number is reported from the file actually mutated), so a changed
reader makes the script stop with an error instead of silently mutating something else.

  ANVIL=<anvil.exe> python mutate_reader_v6.py --out runs/v6/mutation_reader_v6_dev.json [--workers 4] [--only M01,M02]
Writes <out> (JSON) and <out with .md> (summary). Survivors listed in EQUIVALENT are reported as equivalent (reason given);
any other survivor is a test gap.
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
READER = HERE / "lightclient_v6.py"
ARTEFACT = HERE / "ModelRegistryV6.json"
SUITE = ["tests/test_reader_guards_v6.py", "tests/test_lightclient_v6.py", "tests/test_r2_regression_v6.py"]
DROP = "drop_raise"

# (id, rule, anchor = text identifying exactly one line, old (exactly once in that line) | DROP, new)
MUTANTS = [
    # ---------------------------------------------------------------- A1 trust anchor
    ("M01", "A1 anchor k >= 2", "if k < 2 or len(set(appr)) != len(appr) or len(appr) < k + 1:", "k < 2", "k < 1"),
    ("M02", "A1 anchor n >= k + 1", "if k < 2 or len(set(appr)) != len(appr) or len(appr) < k + 1:",
     "len(appr) < k + 1", "len(appr) < k"),
    ("M03", "A1 anchor distinct approvers", "if k < 2 or len(set(appr)) != len(appr) or len(appr) < k + 1:",
     "len(set(appr)) != len(appr) or ", ""),
    ("M04", "A1 anchor config", 'raise ReadError("ANCHOR_INVALID", f"k={k} n={len(appr)}', DROP, None),
    ("M05", "A1 anchor signature cap", 'for x in doc.get("sigs", [])[:MAX_SIGS]) if s in appr}', "[:MAX_SIGS]", ""),
    ("M06", "A1 anchor signer membership", 'for x in doc.get("sigs", [])[:MAX_SIGS]) if s in appr}',
     "if s in appr}", "if s is not None}"),
    ("M07", "A1 anchor quorum (raise dropped)", 'raise ReadError("ANCHOR_INVALID", f"{len(good)} valid approver', DROP, None),
    ("M08", "A1 anchor quorum threshold", "    if len(good) < k:\n", "len(good) < k", "len(good) < k - 1"),
    ("M09", "A1 anchor code hash", 'raise ReadError("ANCHOR_INVALID", "anchor code hash differs', DROP, None),
    ("M10", "A1 clique needs sealers", 'if mode == "clique" and not self.signers:', "not self.signers", "False"),
    ("M11", "A1 chain id", 'raise ReadError("CHAIN_ID", f"{cid} != {self.chain_id}")', DROP, None),
    ("M12", "A1 code hash of the proven account", 'raise ReadError("CODE_MISMATCH", "account code is not', DROP, None),
    # ---------------------------------------------------------------- re-anchor (A1)
    ("M13", "re-anchor format check first", "            check_sig_format(sigs)\n", "check_sig_format(sigs)", "pass"),
    ("M14", "re-anchor schema", 'if b.get("schema") != "p4-reanchor/6" or to_checksum_address',
     'b.get("schema") != "p4-reanchor/6" or ', ""),
    ("M15", "re-anchor registry", 'if b.get("schema") != "p4-reanchor/6" or to_checksum_address',
     'to_checksum_address(b["registry"]) != self.address or', "False or"),
    ("M16", "re-anchor chain id", 'int(b["chain_id"]) != self.chain_id:', 'int(b["chain_id"]) != self.chain_id',
     "False"),
    ("M17", "re-anchor current epoch", "if E != max(self.sets):", "E != max(self.sets)", "E > max(self.sets)"),
    ("M18", "re-anchor sealers", 'if self.mode == "clique" and len(sealers) < 1:', "len(sealers) < 1",
     "len(sealers) < 0"),
    ("M19", "re-anchor checkpoint age boundary", "if ck[2] < self.max_block_ts - 7 * 86400:", "ck[2] <", "ck[2] <="),
    ("M20", "re-anchor checkpoint age", 'raise ReadError("ANCHOR_INVALID", "re-anchor checkpoint far older', DROP, None),
    ("M21", "re-anchor signer membership", "good = {s for s in (recover65(d, x) for x in sigs) if s in appr}",
     "if s in appr}", "if s is not None}"),
    ("M22", "re-anchor quorum", 'raise ReadError("ANCHOR_INVALID", f"re-anchor: {len(good)} valid', DROP, None),
    ("M23", "re-anchor signed by the CURRENT set", "k, appr = self._set(E)", "self._set(E)", "self._set(0)"),
    # ---------------------------------------------------------------- secure time
    ("M24", "cold floor includes persist interval", "self.cold_floor = max(self.ckpt_ts, (persisted_ts + self.persist_min_s)",
     "(persisted_ts + self.persist_min_s)", "persisted_ts"),
    ("M25", "cold start strict", "if self.cold and T.ts > self.cold_floor:", "T.ts > self.cold_floor",
     "T.ts >= self.cold_floor"),
    ("M26", "cold start rule removed", "if self.cold and T.ts > self.cold_floor:", " and T.ts > self.cold_floor", ""),
    ("M27", "secure now(): monotonic floor", "return max(wall, self.max_block_ts + (time.monotonic() - self._mono_at_max))",
     "max(wall, self.max_block_ts + (time.monotonic() - self._mono_at_max))", "wall"),
    ("M28", "expiry boundary", 'elif c == 0 and tnow >= out["expires_at"]:', "tnow >=", "tnow >"),
    ("M29", "expiry uses secure now", 'tnow = max(int(out["now_eff"]), T.ts)', 'max(int(out["now_eff"]), T.ts)', "T.ts"),
    # ---------------------------------------------------------------- A2 quorum, signature words
    ("M30", "A2 stored word cap", "if nw > 2 * MAX_SIGS or nw % 2:", "nw > 2 * MAX_SIGS or ", ""),
    ("M31", "A2 stored word parity", "if nw > 2 * MAX_SIGS or nw % 2:", " or nw % 2", ""),
    ("M32", "A2 quorum word check", "if len(words) > 2 * MAX_SIGS or len(words) % 2:",
     "len(words) > 2 * MAX_SIGS or len(words) % 2", "False"),
    ("M33", "A2 signer membership", "good = {s for s in signers if s is not None and s in appr}", " and s in appr", ""),
    ("M34", "A2 distinct signers", "good = {s for s in signers if s is not None and s in appr}",
     "{s for s in signers if s is not None and s in appr}", "[s for s in signers if s is not None and s in appr]"),
    ("M35", "A2 quorum (raise dropped)", 'raise ReadError("SIGNATURE_INVALID", f"{what}: {len(good)} valid signature(s)', DROP,
     None),
    ("M36", "A2 threshold boundary", "        if len(good) < k:\n            raise ReadError(\"SIGNATURE_INVALID\", f\"{what}",
     "len(good) < k", "len(good) < k - 1"),
    # ---------------------------------------------------------------- A3 epoch currency
    ("M37", "A3 unverified epoch", 'raise ReadError("SIGNATURE_INVALID", f"{what}: signed in unverified epoch', DROP,
     None),
    ("M38", "A3 epoch rule removed", "        if ep < E:\n", "if ep < E:", "if False:"),
    ("M39", "A3 high-water boundary", "if hw is None or nonce < 1 or nonce > hw:", "nonce > hw", "nonce >= hw"),
    ("M40", "A3 high-water removed", 'raise ReadError("SIGNATURE_INVALID", f"{what}: epoch {ep} counter {nonce}', DROP,
     None),
    ("M41", "A3 counter >= 1", "if hw is None or nonce < 1 or nonce > hw:", "nonce < 1 or ", ""),
    ("M42", "A3 digest in the closed chain", 'raise ReadError("SIGNATURE_INVALID", f"{what}: digest not in epoch', DROP,
     None),
    ("M43", "A3 digest list folds to the signed chain", 'f"epoch {ep} digest list does not hash to its signed chain"',
     DROP, None),
    # ---------------------------------------------------------------- A4 relay time
    ("M44", "A4 deadline >= recordedAt boundary", 'if au["deadline"] < au["recorded"]:', 'au["deadline"] <',
     'au["deadline"] <='),
    ("M45", "A4 deadline >= recordedAt removed", '(expired signature)")', DROP, None),
    ("M46", "A4 recordedAt <= ts(T) boundary", 'if au["recorded"] > T.ts:', 'au["recorded"] >', 'au["recorded"] >='),
    ("M47", "A4 recordedAt <= ts(T) removed", 'f"{what}: recordedAt in the future of block', DROP, None),
    ("M48", "A4 new-since boundary", 'if new_since and au["recorded"] < new_since:', 'au["recorded"] <',
     'au["recorded"] <='),
    # coordinator, pre-freeze: anchors follow the A4 first-record fix in lightclient_v6.py
    ("M49", "A4 new-since removed (releases)", "is_new = acc.get(\"active\") != fp and other_ts",
     'acc.get("active") != fp and other_ts', "False"),
    ("M50", "A4 new-since removed (assignments)", 'new_since = o if (acc.get("assign") != fp and o) else None',
     'o if (acc.get("assign") != fp and o) else None', "None"),
    # ---------------------------------------------------------------- A5 approver sets
    ("M51", "A5 epoch never rolls back", 'raise ReadError("ROLLBACK", f"registry epoch {epoch} <', DROP, None),
    ("M52", "A5 set k >= 2", "if na > MAX_SIGS or k < 2 or na < k + 1:", "k < 2", "k < 1"),
    ("M53", "A5 set n >= k + 1", "if na > MAX_SIGS or k < 2 or na < k + 1:", "na < k + 1", "na < k"),
    ("M54", "A5 set size cap", "if na > MAX_SIGS or k < 2 or na < k + 1:", "na > MAX_SIGS or ", ""),
    ("M55", "A5 set distinct approvers", "if len(set(appr)) != na or ZERO_ADDR in appr:", "len(set(appr)) != na or ", ""),
    ("M56", "A5 set no zero approver", "if len(set(appr)) != na or ZERO_ADDR in appr:", " or ZERO_ADDR in appr", ""),
    ("M57", "A5 set signed in epoch e-1", 'if au["epoch"] != e - 1 or au["nonce"] != hwa + 1', 'au["epoch"] != e - 1 or ',
     ""),
    ("M58", "A5 set signed at counter hwA+1", 'if au["epoch"] != e - 1 or au["nonce"] != hwa + 1',
     'au["nonce"] != hwa + 1 or ', ""),
    ("M59", "A5 set deadline", 'if au["epoch"] != e - 1 or au["nonce"] != hwa + 1',
     ' or au["deadline"] < au["recorded"]', ""),
    ("M60", "A5 set quorum of set e-1", 'self._quorum(d, au["words"], e - 1, f"approver set {e}")',
     'self._quorum(d, au["words"], e - 1, f"approver set {e}")', "pass"),
    ("M61", "A5 epoch floor raised", "if epoch > self.floor_epoch:", "epoch > self.floor_epoch", "False"),
    # ---------------------------------------------------------------- A6 track mode, floors, assignments
    ("M62", "A6 group mode never falls back to own track", "        if self.group_mode:\n            aid_x = v[s_asg]",
     "if self.group_mode:", "if self.group_mode and v[s_track] != 0:"),
    ("M63", "A6 trackOf reset after an accepted assignment", 'raise ReadError("ROLLBACK", "trackOf reset to 0', DROP,
     None),
    ("M64", "A6 assignment checked in group mode", "                self._check_assignment(T, gw, track, v[s_asg], acc)",
     "self._check_assignment(T, gw, track, v[s_asg], acc)", "pass"),
    ("M65", "A6 active record on its track", 'if rec["track"] != track or rec["status"] != 1:',
     'rec["track"] != track or ', ""),
    ("M66", "A6 active record status Active", 'if rec["track"] != track or rec["status"] != 1:',
     ' or rec["status"] != 1', ""),
    ("M67", "A6 per-track floor boundary", 'if rec["version"] < fl:', 'rec["version"] < fl', 'rec["version"] <= fl'),
    ("M68", "A6 per-track floor removed", 'raise ReadError("ROLLBACK", f"track version', DROP, None),
    ("M69", "A6 per-track floor never raised", 'if rec["version"] > fl:', 'rec["version"] > fl', "False"),
    ("M70", "A6 assignment group namespace", 'if aid_x == 0 or group_track(name) != track or v[s_gw] > 256:',
     "group_track(name) != track or ", ""),
    ("M71", "A6 gateway listed in its assignment", "if bytes(gw) not in gws:", "bytes(gw) not in gws", "False"),
    ("M72", "A6 assignment floor", "if sig_seq < self.floor_assign:", "sig_seq < self.floor_assign", "False"),
    ("M73", "A6 assignment signatures", 'self._check_auth(T, base + A["auth"][0], K_ASSIGN, ph,', "self._check_auth(",
     "(lambda *a, **kw: None)("),
    # ---------------------------------------------------------------- A7 equivocation
    ("M74", "A7 equivocation compare", "if old is not None and old != d.hex():", "old != d.hex()", "old == d.hex()"),
    ("M75", "A7 equivocation raise", 'f"EQUIVOCATION: two signed actions under counter', DROP, None),
    ("M76", "A7 counters recorded", "        if self._note_seen(ep, cls, nonce, d):", "self._note_seen(ep, cls, nonce, d)",
     "False"),
    # ---------------------------------------------------------------- A8 revocations
    ("M77", "A8 on-chain revocation signatures", "        if code == 4:\n            self._check_revocation(T, mh)",
     "self._check_revocation(T, mh)", "pass"),
    ("M78", "A8 revocation signatures (group, unassigned)", "                    self._check_revocation(T, mh)\n",
     "self._check_revocation(T, mh)", "pass"),
    ("M79", "A8 external revocation honoured", "if bytes(manifest_hash).hex() in self.revoked_ext:",
     "bytes(manifest_hash).hex() in self.revoked_ext", "False"),
    ("M80", "A8 external message type", 'if t != "revocation":', 't != "revocation"', "False"),
    ("M81", "A8 external nonce >= 1", "0 < nonce < 2 ** 64", "0 < nonce", "0 <= nonce"),
    ("M82", "A8 external mh length", "if len(mh) != 32 or len(reason) != 32", "len(mh) != 32 or ", ""),
    ("M83", "A8 external format check first", "check_sig_format(msg.get(\"sigs\"), limit=MAX_SIGS)",
     'check_sig_format(msg.get("sigs"), limit=MAX_SIGS)', "pass"),
    ("M84", "A8 external epoch rule", 'self._epoch_rule(None, ep, nonce, "R", d, "external revocation")',
     'self._epoch_rule(None, ep, nonce, "R", d, "external revocation")', "pass"),
    ("M85", "A8 external quorum", 'self._quorum(d, None, ep, "external revocation", signers=signers)',
     'self._quorum(d, None, ep, "external revocation", signers=signers)', "pass"),
    ("M86", "A8 external equivocation record", 'self._note_seen(ep, "R", nonce, d)', 'self._note_seen(ep, "R", nonce, d)',
     "pass"),
    # ---------------------------------------------------------------- check_sig_format
    ("M87", "format: count >= 1", "if not isinstance(sigs, list) or not 1 <= len(sigs) <= limit:", "1 <= len(sigs)",
     "0 <= len(sigs)"),
    ("M88", "format: count <= limit", "if not isinstance(sigs, list) or not 1 <= len(sigs) <= limit:", "<= limit:",
     "<= limit + 1:"),
    ("M89", "format: list type", "if not isinstance(sigs, list) or not 1 <= len(sigs) <= limit:",
     "not isinstance(sigs, list) or ", ""),
    ("M90", "format: element type", 'raise ReadError("SIGNATURE_INVALID", "signature format")', DROP, None),
    ("M91", "format: length", "if len(h) != 130:", "len(h) != 130", "len(h) < 130"),
    ("M92", "format: hex", 'raise ReadError("SIGNATURE_INVALID", "signature hex")', DROP, None),
]

# Survivors that cannot be killed by any test because another guard yields the same observable behaviour (same
# ReadError code); decided by reading the code, stated before the run (development). M31 (odd word count) was listed
# here before the first development run; it is NOT equivalent (the mutant proves the word slots before refusing, an
# observable loss of the count-before-work order) and is killed by test_a2_word_count_refused_before_word_proofs.
EQUIVALENT = {
    "M32": "_quorum's word check is only reachable with words from _auth_at, which already enforced count and parity",
    "M37": "a record signed in an epoch > E is then refused by _set(ep) in _quorum with the same SIGNATURE_INVALID",
    "M41": "counter 0 of a closed epoch: ds[-1] is the closed chain's last digest, never the forged one -> refused by "
           "the digest-chain rule with the same SIGNATURE_INVALID",
}


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def apply(src, m):
    mid, rule, anchor, old, new = m
    lines = src.splitlines(keepends=True)
    span = anchor.count("\n") + 1
    if "\n" in anchor:            # multi-line / whole-line anchor: the lines starting at i begin with the anchor text
        pos = [i for i in range(len(lines)) if "".join(lines[i:i + span]).startswith(anchor)]
    else:
        pos = [i for i, ln in enumerate(lines) if anchor in ln]
    if len(pos) != 1:
        raise SystemExit(f"{mid}: anchor found {len(pos)} times: {anchor!r}")
    i = pos[0]
    if old != DROP:               # target = first line of the anchor span that contains `old`
        cand = [j for j in range(i, i + span) if old in lines[j]]
        if not cand:
            raise SystemExit(f"{mid}: {old!r} not in the anchor span")
        i = cand[0]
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
    else:
        if lines[i].count(old) != 1:
            raise SystemExit(f"{mid}: {old!r} occurs {lines[i].count(old)} times in line {i + 1}")
        orig = lines[i]
        mut = orig.replace(old, new)
        lines[i] = mut
    out = "".join(lines)
    compile(out, "lightclient_v6.py", "exec")
    return out, i + 1, orig.rstrip("\n"), mut.rstrip("\n")


BOOT = ("import sys; tmp, chain = sys.argv[1], sys.argv[2]; sys.argv = ['pytest'] + sys.argv[3:]; "
        "sys.path[:0] = [tmp, chain]; sys.dont_write_bytecode = True; import os; "
        "import lightclient_v6 as m; assert os.path.dirname(os.path.abspath(m.__file__)) == os.path.abspath(tmp), "
        "m.__file__; import pytest; sys.exit(pytest.main(sys.argv[1:]))")
INFRA = ("anvil did not start", "Address already in use", "ConnectionRefusedError", "Max retries exceeded")


def run_one(src, timeout, tag):
    d = Path(tempfile.mkdtemp(prefix=f"mut_{tag}_"))
    try:
        (d / "lightclient_v6.py").write_text(src, encoding="utf-8")
        shutil.copy(ARTEFACT, d / "ModelRegistryV6.json")
        cmd = [sys.executable, "-c", BOOT, str(d), str(HERE), "-x", "-q", "-rf", "-p", "no:cacheprovider",
               "-o", "addopts=", *SUITE]
        t0 = time.time()
        for attempt in range(2):
            try:
                p = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
                                   env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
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
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--only", default="")
    ap.add_argument("--label", default="")
    ap.add_argument("--before", default="", help="JSON of an earlier run (survivors listed before / after)")
    a = ap.parse_args()
    if not os.environ.get("ANVIL"):
        raise SystemExit("set ANVIL=<anvil executable>")
    src0 = READER.read_text(encoding="utf-8")
    sel = [m for m in MUTANTS if not a.only or m[0] in a.only.split(",")]
    built = []
    for m in sel:
        s, ln, o, n = apply(src0, m)
        built.append((m, s, ln, o, n))
    t_start = time.time()
    base = run_one(src0, a.timeout, "base")
    print(f"baseline: {base['status']} ({base['seconds']} s)", flush=True)
    if base["status"] != "survived":
        raise SystemExit(f"unmutated reader fails the suite: {base}")
    res = {}
    with cf.ThreadPoolExecutor(a.workers) as ex:
        futs = {ex.submit(run_one, s, a.timeout, m[0]): (m, ln, o, n) for m, s, ln, o, n in built}
        for f in cf.as_completed(futs):
            m, ln, o, n = futs[f]
            r = f.result()
            res[m[0]] = {"id": m[0], "rule": m[1], "line": ln, "original": o, "mutant": n,
                         "operator": "drop raise (-> expression statement)" if m[3] == DROP else
                         f"replace {m[3]!r} -> {m[4]!r}", **r}
            print(f"{m[0]} L{ln} {r['status']:8s} {r['seconds']:6.1f}s  {m[1]}  <- {r.get('killed_by')}", flush=True)
    end = run_one(src0, a.timeout, "end")
    rows = [res[m[0]] for m, *_ in built]
    surv = [r for r in rows if r["status"] == "survived"]
    for r in surv:
        r["classification"] = ("equivalent: " + EQUIVALENT[r["id"]]) if r["id"] in EQUIVALENT else "test gap"
    killed = sum(r["status"] == "killed" for r in rows)
    eq = sum(r["id"] in EQUIVALENT for r in surv)
    doc = {"what": "mutation testing of the v6 reader guards (lightclient_v6.py), round-5 R2 M3 (b)",
           "label": a.label, "phase": "development (pre-freeze)",
           "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "reader_sha256": sha(READER), "suite": {s: sha(HERE / s) for s in SUITE},
           "python": sys.version.split()[0], "workers": a.workers, "timeout_s": a.timeout,
           "baseline": base, "baseline_end": end, "runtime_s": round(time.time() - t_start, 1),
           "n_mutants": len(rows), "killed": killed, "survived": len(surv), "equivalent_survivors": eq,
           "score_all": round(killed / len(rows), 4) if rows else None,
           "score_excl_equivalent": round(killed / (len(rows) - eq), 4) if rows and len(rows) > eq else None,
           "survivors": [{"id": r["id"], "line": r["line"], "rule": r["rule"], "classification": r["classification"]}
                         for r in surv],
           "mutants": rows}
    if a.before:
        b = json.loads(Path(a.before).read_text(encoding="utf-8"))
        doc["before"] = {k: b.get(k) for k in ("label", "utc", "reader_sha256", "suite", "killed", "survived",
                                                "equivalent_survivors", "score_all", "survivors")}
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    md = [f"# Reader mutation study (lightclient_v6.py) - {doc['phase']}{' - ' + a.label if a.label else ''}", "",
          f"- UTC {doc['utc']}; reader sha256 `{doc['reader_sha256']}`; runtime {doc['runtime_s']} s "
          f"({a.workers} workers); baseline {base['status']} / end {end['status']}",
          "- kill suite: " + ", ".join(f"`{s}` ({v[:12]})" for s, v in doc["suite"].items()),
          f"- **{killed}/{len(rows)} killed** (score {doc['score_all']}); survivors {len(surv)}, of which equivalent "
          f"{eq} -> score excluding equivalent mutants {doc['score_excl_equivalent']}", "",
          ""]
    if a.before:
        bd = doc["before"]
        md += [f"Survivors BEFORE ({bd['label']}; guard-suite sha256 "
               f"{bd['suite'].get('tests/test_reader_guards_v6.py', '')[:12]}): {bd['killed']} killed, "
               f"{bd['survived']} survived: " + ", ".join(f"{x['id']} ({x['classification'].split(':')[0]})"
                                                     for x in bd["survivors"]), "",
               f"Survivors AFTER ({a.label}): " + (", ".join(f"{x['id']} ({x['classification'].split(':')[0]})"
                                                          for x in doc["survivors"]) or "none"), ""]
    md += ["| id | line | rule | operator | result | killed by / classification |", "|---|---|---|---|---|---|"]
    for r in rows:
        why = r.get("classification") or (r.get("killed_by") or "")
        md.append(f"| {r['id']} | {r['line']} | {r['rule']} | {r['operator'].replace('|', '/')} | {r['status']} | "
                  f"{str(why).replace('|', '/')[:120]} |")
    out.with_suffix(".md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(json.dumps({k: doc[k] for k in ("n_mutants", "killed", "survived", "equivalent_survivors", "score_all",
                                          "score_excl_equivalent", "runtime_s")}))
    print("survivors:", [(s["id"], s["classification"][:40]) for s in doc["survivors"]])


if __name__ == "__main__":
    main()
