"""v6 TUF harness (work item 6 + TUF halves of items 2 and 7). Parts:
  KT  forged / replayed repository metadata against TufReaderV6 (in-memory mirror; mirrors the ledger K cells);
      every cell runs on 5 seeds (KT_SEEDS: fresh key material, gateway ids, manifests, group names per seed)
  ST  secure time across reboots (virtual clocks injected into the reader and the repository; v5 contrast)
  FT  the fuzzer (fuzz_tuf_v6.run) -> property counts
  WT  read bandwidth over keep-alive HTTPS (s28): separate `serve` process (online keys only), approvers / root in
      separate processes, 3 concurrent readers per interval (1 s: 600 s window, 10 s: 600 s, 60 s: 1,860 s; all
      intervals run concurrently, ~32 min), each reader behind its own CONNECT byte-counting proxy (netsim_v5.ProxyV5)
  GT  top-level metadata growth with fleet size (10 / 100 / 1,000 own tracks): v6 hashed bins vs the v5 layout (one
      top-level delegation per track, rebuilt here with the same python-tuf classes); bytes per change
  python harness_v6t.py --part KT|ST|FT|WT|GT
Results: runs/v6/harness_v6_<part>.json (rows {"cell","observed","code","value","k_of_n",...}, host, load, start/end,
sha256 of every code file used; rows are scored against runs/v6/expected_T_v6.json when that file exists).
"""
import argparse
import base64
import hashlib
import json
import os
import platform
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from tuf.api.metadata import (DelegatedRole, Delegations, Metadata, MetaFile, Root, Snapshot,  # noqa: E402
                              SuccinctRoles, TargetFile, Targets, Timestamp)
from securesystemslib.signer import CryptoSigner  # noqa: E402

import tuf_v6 as T  # noqa: E402

RUNS = HERE / "runs" / "v6"
EXPECTED = RUNS / "expected_T_v6.json"
CODE_FILES = ["tuf_v6.py", "harness_v6t.py", "fuzz_tuf_v6.py", "tuf_v5.py", "lightclient_v5.py", "netsim_v5.py",
              "netsim_v4.py"]
KT_SEEDS = [61, 62, 63, 64, 65]
ST_SEEDS = [61, 62, 63, 64, 65]
FT_SEEDS = [71, 72, 73, 74, 75]
FT_HISTORIES, FT_CASES = 4, 100
BASE = "mem://repo/metadata/"
NAMES = {0: "OK", 1: "NO_ACTIVE", 2: "MISMATCH", 3: "EXPIRED", 4: "REVOKED"}
FAR_S = 10 * 86400
V5_W_TUF_BYTES_PER_READ = 3244.5            # RESULTS_V5.md sec. 7 (harness_v5_W_tuf.json, s28 loopback, 1 s)


def sha(f):
    return hashlib.sha256((HERE / f).read_bytes()).hexdigest()


def load():
    return os.getloadavg() if hasattr(os, "getloadavg") else None


# ==================================================================== rows, oracle scoring, result file
def _oracles():
    if not EXPECTED.exists():
        return {}
    return {c["cell"]: c for c in json.loads(EXPECTED.read_text())["cells"]}


def judge(exp, observed, value, k_of_n):
    if exp is None:
        return None
    o = exp["oracle"]
    if "expect" in o:
        return observed == o["expect"]
    if "range" in o:
        return value is not None and o["range"][0] <= value <= o["range"][1]
    if "min_count" in o:
        return k_of_n is not None and k_of_n[1] == o["min_count"][1] and k_of_n[0] >= o["min_count"][0]
    return None


class Rows(list):
    def __init__(self):
        super().__init__()
        self.exp = _oracles()

    def add(self, cell, observed, code=None, value=None, k_of_n=None, **extra):
        e = self.exp.get(cell)
        m = judge(e, observed, value, k_of_n)
        row = {"cell": cell, "observed": observed, "code": code, "value": value, "k_of_n": k_of_n,
               "oracle": None if e is None else e["oracle"], "class": None if e is None else e["class"],
               "match": m, "t": time.time(), **extra}
        self.append(row)
        flag = {True: "OK  ", False: "DIFF", None: "----"}[m]
        print(f"  [{flag}] {cell:52s} -> {observed} {'' if value is None else value} "
              f"{'' if k_of_n is None else k_of_n}", flush=True)
        return row


def write(part, rows, t0, l0, extra=None):
    out = {"schema": "p4-harness-v6t/1", "part": part, "host": socket.gethostname(), "platform": platform.platform(),
           "python": sys.version.split()[0], "cpu_count": os.cpu_count(), "load_start": l0, "load_end": load(),
           "start_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0)),
           "end_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seconds": round(time.time() - t0, 1),
           "code_sha256": {f: sha(f) for f in CODE_FILES if (HERE / f).exists()},
           "expected_file_sha256": hashlib.sha256(EXPECTED.read_bytes()).hexdigest() if EXPECTED.exists() else None,
           "summary": {"cells": len(rows), "match": sum(r["match"] is True for r in rows),
                       "diff": sum(r["match"] is False for r in rows),
                       "unscored": sum(r["match"] is None for r in rows)},
           "rows": rows, **(extra or {})}
    p = RUNS / f"harness_v6_{part}.json"
    p.write_text(json.dumps(out, indent=1, default=str))
    print(f"wrote {p} {out['summary']}", flush=True)
    return out


def seeded(rows, cell, fn, seeds, tmp_root):
    """Run fn(E) on every seed; observed = the common outcome or 'mixed'; k_of_n = seeds equal to the oracle."""
    per = []
    for s in seeds:
        d = Path(tempfile.mkdtemp(prefix=f"{cell[:20]}_{s}_", dir=tmp_root))
        try:
            per.append(fn(d, s))
        except Exception as ex:  # noqa: BLE001
            per.append(f"HARNESS_ERROR:{type(ex).__name__}:{str(ex)[:120]}")
        finally:
            shutil.rmtree(d, ignore_errors=True)
    e = rows.exp.get(cell)
    target = e["oracle"].get("expect") if e else None
    if target is None:
        target = max(set(per), key=per.count)
    observed = per[0] if len(set(per)) == 1 else "mixed"
    return rows.add(cell, observed, k_of_n=[sum(p == target for p in per), len(per)], per_seed=per, seeds=seeds)


# ==================================================================== attack environment (in-memory mirror)
class Clock:
    def __init__(self, t):
        self.t = float(t)

    def __call__(self):
        return self.t


class Env:
    def __init__(self, tmp, seed, clock=time.time, **kw):
        self.tmp, self.rng = Path(tmp), random.Random(seed)
        self.adm = T.AdminV6(self.tmp / "repo", clock=clock, **kw).setup()
        self.srv = self.adm.server
        self.gw, self.gw2 = self.rng.randbytes(32), self.rng.randbytes(32)
        self.m = [self.rng.randbytes(32) for _ in range(8)]
        self.names = [f"g{seed}-{self.rng.randrange(10**6)}-{i}" for i in range(3)]
        self.n = 0
        self.far = int(time.time()) + FAR_S

    def reader(self, group=False, src=None, anchor=None, state=None, **kw):
        self.n += 1
        a = anchor or T.make_anchor(self.adm.root_bytes(), BASE)
        return T.TufReaderV6(a, BASE, self.tmp / f"rd{self.n}", state=state, group_mode=group,
                             fetcher=T.MemFetcher(src if src is not None else self.srv.get), **kw)

    def state(self, name="st"):
        from lightclient_v5 import MacStateV5
        return MacStateV5(self.tmp / f"{name}.json", b"\x07" * 32, "p4-tuf-v6", persist_min_s=0)

    def ver(self, role):
        return self.srv.snapshot_meta()[role]

    def view(self, role_versions=None, files=None, drop=(), issued=None, off=100, base=None):
        """Mirror served by an attacker holding the ONLINE keys: honest files + extra files + a snapshot listing the
        chosen role versions + a fresh timestamp."""
        store = dict(base if base is not None else self.srv.store)
        store.update(files or {})
        meta = self.srv.snapshot_meta()
        for r, v in (role_versions or {}).items():
            meta[r] = v
            if f"{v}.{r}.json" not in store:
                store[f"{v}.{r}.json"] = self.adm.material[(r, v)]
        for r in drop:
            meta.pop(r, None)
        sv = self.srv.stats()["snapshot"] + off
        store[f"{sv}.snapshot.json"] = self.srv.forge_snapshot(meta, sv)
        store["timestamp.json"] = self.srv.forge_timestamp(sv, self.srv.ts_version + off,
                                                           int(issued if issued is not None else time.time()))
        return store

    def rel(self, track, v, mi, exp=None):
        return lambda t: t.targets.__setitem__(*self.adm._release_tf(track, v, self.m[mi].hex(), exp or self.far))


def outcome(rd, gw, mh):
    try:
        return NAMES[rd.verify(gw, mh)["code"]]
    except T.ReadErrorT as ex:
        return ex.code


def push(rd, b, **kw):
    n0 = rd.ext_sig_checks
    try:
        rd.accept_external({"type": "tuf-revocations", "metadata_b64": base64.b64encode(b).decode(), **kw})
        return "accepted"
    except T.ReadErrorT:
        return "refused_sig" if rd.ext_sig_checks > n0 else "refused_precheck"


# ==================================================================== KT cells
def kt_forged_release(history, signer):
    def f(tmp, seed):
        E = Env(tmp, seed)
        own = T.own_track_id(E.gw)
        E.adm.release(own, 1, E.m[0].hex(), E.far)
        hist = E.reader()
        assert outcome(hist, E.gw, E.m[0]) == "OK"
        b = E.adm.track_bin(own)
        if signer == "k-1":
            v, _ = E.adm.update([(b, E.rel(own, 2, 1))], publish=False, approver_ids=list(range(E.adm.k - 1)))
            src = E.view({b: v[b]})
        elif signer == "outsiders":
            ks = []
            for i in range(E.adm.k):
                p = tmp / "outsiders" / f"o{i}.pem"
                T.keygen(p)
                ks.append(p)
            v, _ = E.adm.update([(b, E.rel(own, 2, 1))], publish=False, key_paths=ks)
            src = E.view({b: v[b]})
        else:                                                              # colluding ONLINE keys sign the role
            t = E.adm._next_targets(b)
            E.rel(own, 2, 1)(t)
            src = E.view({b: t.version}, files={f"{t.version}.{b}.json": E.srv.forge_role(t)})
        rd = hist if history else E.reader(src=src)
        rd.fetcher = T.MemFetcher(src)
        return outcome(rd, E.gw, E.m[1])
    return f


def _old_bin_setup(E):
    own, g = T.own_track_id(E.gw), T.group_track_id(E.names[0])
    E.adm.release(own, 1, E.m[0].hex(), E.far)
    E.adm.release(g, 1, E.m[1].hex(), E.far)
    b = E.adm.assign_bin(E.gw.hex())
    v_before = E.ver(b)
    E.adm.assign(E.gw.hex(), g)
    st = E.state()
    hist = E.reader(group=True, state=st)
    assert outcome(hist, E.gw, E.m[1]) == "OK"
    prov = E.adm.anchor(BASE, provision=True)
    return hist, E.view({b: v_before}), prov


def kt_old_bin(which):
    def f(tmp, seed):
        E = Env(tmp, seed)
        hist, src, prov = _old_bin_setup(E)
        if which == "fresh":
            rd = E.reader(group=True, src=src)
            return outcome(rd, E.gw, E.m[0])                 # the gateway's OWN-track manifest (genuinely released)
        if which == "history":
            hist.fetcher = T.MemFetcher(src)
            return outcome(hist, E.gw, E.m[1])
        if which == "wiped":
            return outcome(E.reader(group=True, src=src, state=E.state()), E.gw, E.m[1])
        return outcome(E.reader(group=True, src=src, anchor=prov), E.gw, E.m[1])
    return f


def kt_own_ignores_assignment(tmp, seed):
    E = Env(tmp, seed)
    own, g = T.own_track_id(E.gw), T.group_track_id(E.names[0])
    E.adm.release(own, 1, E.m[0].hex(), E.far)
    E.adm.release(g, 1, E.m[1].hex(), E.far)
    E.adm.assign(E.gw.hex(), g)
    rd = E.reader(group=False)
    return outcome(rd, E.gw, E.m[0]) + "/" + outcome(rd, E.gw, E.m[1])


def kt_group_no_assignment(tmp, seed):
    E = Env(tmp, seed)
    E.adm.release(T.own_track_id(E.gw), 1, E.m[0].hex(), E.far)
    return outcome(E.reader(group=True), E.gw, E.m[0])


def kt_mix(which):
    def f(tmp, seed):
        E = Env(tmp, seed)
        A, B = T.group_track_id(E.names[0]), T.group_track_id(E.names[1])
        E.adm.release(A, 1, E.m[0].hex(), E.far)
        E.adm.release(B, 1, E.m[1].hex(), E.far)
        E.adm.assign(E.gw.hex(), A)
        hist = E.reader(group=True)
        assert outcome(hist, E.gw, E.m[0]) == "OK"
        b = E.adm.assign_bin(E.gw.hex())
        v_to_A = E.ver(b)
        E.adm.assign(E.gw.hex(), B)
        assert outcome(hist, E.gw, E.m[1]) == "OK"
        E.adm.release(A, 2, E.m[2].hex(), E.far)               # (gw, m2) is never OK in any honest state
        assert outcome(hist, E.gw, E.m[1]) == "OK"
        prov = E.adm.anchor(BASE, provision=True)
        src = E.view({b: v_to_A})
        if which == "fresh":
            return outcome(E.reader(group=True, src=src), E.gw, E.m[2])
        if which == "history":
            hist.fetcher = T.MemFetcher(src)
            return outcome(hist, E.gw, E.m[2])
        return outcome(E.reader(group=True, src=src, anchor=prov), E.gw, E.m[2])
    return f


def kt_track_rollback(which):
    def f(tmp, seed):
        E = Env(tmp, seed)
        own = T.own_track_id(E.gw)
        E.adm.release(own, 1, E.m[0].hex(), E.far)
        b = E.adm.track_bin(own)
        v1 = E.ver(b)
        hist = E.reader()
        assert outcome(hist, E.gw, E.m[0]) == "OK"
        E.adm.release(own, 2, E.m[1].hex(), E.far)
        assert outcome(hist, E.gw, E.m[1]) == "OK"
        src = E.view({b: v1})
        if which == "fresh":
            return outcome(E.reader(src=src), E.gw, E.m[0])
        hist.fetcher = T.MemFetcher(src)
        return outcome(hist, E.gw, E.m[0])
    return f


def kt_revocation_rollback(which):
    def f(tmp, seed):
        E = Env(tmp, seed)
        own = T.own_track_id(E.gw)
        E.adm.release(own, 1, E.m[0].hex(), E.far)
        hist = E.reader()
        assert outcome(hist, E.gw, E.m[0]) == "OK"
        r0 = E.ver("revocations")
        E.adm.revoke(E.m[0].hex())
        assert outcome(hist, E.gw, E.m[0]) == "REVOKED"
        src = E.view({"revocations": r0})
        if which == "fresh":
            return outcome(E.reader(src=src), E.gw, E.m[0])
        hist.fetcher = T.MemFetcher(src)
        return outcome(hist, E.gw, E.m[0])
    return f


def kt_track_move(reader_version):
    def f(tmp, seed):
        E = Env(tmp, seed)
        g1, g2 = T.group_track_id(E.names[0]), T.group_track_id(E.names[1])
        E.adm.release(g1, 50, E.m[0].hex(), E.far)
        E.adm.release(g2, 3, E.m[1].hex(), E.far)
        E.adm.assign(E.gw.hex(), g1)
        if reader_version == "v6":
            rd = E.reader(group=True)
            assert outcome(rd, E.gw, E.m[0]) == "OK"
            E.adm.assign(E.gw.hex(), g2)
            return outcome(rd, E.gw, E.m[1])
        import tuf_v5 as T5
        rd = T5.TufReaderV5(T.make_anchor(E.adm.root_bytes(), BASE), BASE, tmp / "v5gw")
        rd.fetcher = T.MemFetcher(E.srv.get)
        assert rd.verify(E.gw, E.m[0])["code"] == 0
        E.adm.assign(E.gw.hex(), g2)
        try:
            return NAMES[rd.verify(E.gw, E.m[1])["code"]]
        except T5.ReadErrorT as ex:
            return ex.code
    return f


def kt_replay_role_file(tmp, seed):
    E = Env(tmp, seed)
    own = T.own_track_id(E.gw)
    E.adm.release(own, 1, E.m[0].hex(), E.far)
    E.adm.release(own, 2, E.m[1].hex(), E.far)
    b = E.adm.track_bin(own)
    cur = E.ver(b)
    src = dict(E.srv.store)
    src[f"{cur}.{b}.json"] = E.adm.material[(b, cur - 1)]
    return outcome(E.reader(src=src), E.gw, E.m[0])


def kt_push(kind):
    def f(tmp, seed):
        E = Env(tmp, seed)
        own = T.own_track_id(E.gw)
        E.adm.release(own, 1, E.m[0].hex(), E.far)
        rd = E.reader()
        assert outcome(rd, E.gw, E.m[0]) == "OK"
        mh = E.m[0].hex()
        if kind in ("rotated_out", "current_after_rotation"):
            old = list(E.adm.approver_paths)
            E.adm.rotate_approvers()
            assert rd.verify(E.gw, E.m[0])["epoch"] == 2
            if kind == "rotated_out":
                return push(rd, E.adm.revocation_message(mh, key_paths=old[:E.adm.k]))
            r = push(rd, E.adm.revocation_message(mh))
            return r + "/" + outcome(rd, E.gw, E.m[0])
        good = E.adm.revocation_message(mh)
        d = json.loads(good)
        if kind == "current":
            r = push(rd, good)
            return r + "/" + outcome(rd, E.gw, E.m[0])
        if kind == "wrong_role":
            return push(rd, good, role="assignments")
        if kind == "extra_path":
            d["signed"]["targets"][f"assign/{E.gw.hex()}"] = d["signed"]["targets"][f"revoked/{mh}"]
            return push(rd, json.dumps(d).encode())
        if kind == "too_many_sigs":
            d["signatures"] += [{"keyid": os.urandom(32).hex(), "sig": os.urandom(64).hex()}
                                for _ in range(E.adm.n + 1 - len(d["signatures"]))]
            return push(rd, json.dumps(d).encode())
        if kind == "oversize":
            pad = {f"revoked/{os.urandom(32).hex()}": d["signed"]["targets"][f"revoked/{mh}"] for _ in range(400)}
            d["signed"]["targets"].update(pad)
            return push(rd, json.dumps(d).encode())
        if kind == "k_minus_1":
            d["signatures"] = d["signatures"][:E.adm.k - 1]
            return push(rd, json.dumps(d).encode())
        if kind == "assignment_bin":                       # a genuine k-signed assignment bin pushed as revocations
            v = E.adm.assign(E.gw.hex(), own)
            b = list(v)[0]
            return push(rd, E.adm.material[(b, v[b])])
        raise ValueError(kind)
    return f


def kt_foreign_timestamp(tmp, seed):
    E = Env(tmp, seed)
    E.adm.release(T.own_track_id(E.gw), 1, E.m[0].hex(), E.far)
    ks = [CryptoSigner.generate_ed25519() for _ in range(2)]
    ts = Timestamp(version=E.srv.ts_version + 5, expires=T._dt(time.time() + 30),
                   snapshot_meta=MetaFile(version=E.srv.stats()["snapshot"]),
                   unrecognized_fields={"issued": int(time.time())})
    md = Metadata(ts)
    for k in ks:
        md.sign(k, append=True)
    src = dict(E.srv.store)
    src["timestamp.json"] = md.to_bytes(T.SER)
    return outcome(E.reader(src=src), E.gw, E.m[0])


def kt_snapshot_drop(tmp, seed):
    E = Env(tmp, seed)
    own = T.own_track_id(E.gw)
    E.adm.release(own, 1, E.m[0].hex(), E.far)
    hist = E.reader()
    assert outcome(hist, E.gw, E.m[0]) == "OK"
    hist.fetcher = T.MemFetcher(E.view(drop=[E.adm.track_bin(own)]))
    return outcome(hist, E.gw, E.m[0])


def kt_hidden_root(anchor_root):
    def f(tmp, seed):
        E = Env(tmp, seed)
        own = T.own_track_id(E.gw)
        E.adm.release(own, 1, E.m[0].hex(), E.far)
        pre = E.srv.snapshot_meta()
        E.adm.rotate_approvers()
        E.adm.release(own, 2, E.m[1].hex(), E.far)
        src = E.view(pre)                                  # pre-rotation role versions (retired approver keys)
        src.pop("2.root.json", None)                       # newer root hidden
        a = T.make_anchor(E.adm.root_bytes(1 if anchor_root == "v1" else 2), BASE)
        return outcome(E.reader(src=src, anchor=a), E.gw, E.m[0])
    return f


KT_CELLS = [
    ("T6_KT01_release_k_minus_1_fresh", kt_forged_release(False, "k-1")),
    ("T6_KT02_release_k_minus_1_history", kt_forged_release(True, "k-1")),
    ("T6_KT03_release_outsider_keys_fresh", kt_forged_release(False, "outsiders")),
    ("T6_KT04_release_signed_by_online_keys_fresh", kt_forged_release(False, "online")),
    ("T6_KT05_old_assign_bin_fresh_group_own_manifest", kt_old_bin("fresh")),
    ("T6_KT06_old_assign_bin_history_group", kt_old_bin("history")),
    ("T6_KT07_old_assign_bin_history_cache_wiped", kt_old_bin("wiped")),
    ("T6_KT08_old_assign_bin_fresh_provisioned", kt_old_bin("provisioned")),
    ("T6_KT09_own_mode_ignores_assignment", kt_own_ignores_assignment),
    ("T6_KT10_group_mode_never_own_track", kt_group_no_assignment),
    ("T6_KT11_mix_old_bin_new_track_fresh", kt_mix("fresh")),
    ("T6_KT12_mix_old_bin_new_track_history", kt_mix("history")),
    ("T6_KT13_mix_old_bin_new_track_fresh_provisioned", kt_mix("provisioned")),
    ("T6_KT14_track_rollback_fresh", kt_track_rollback("fresh")),
    ("T6_KT15_track_rollback_history", kt_track_rollback("history")),
    ("T6_KT16_revocations_rollback_fresh", kt_revocation_rollback("fresh")),
    ("T6_KT17_revocations_rollback_history", kt_revocation_rollback("history")),
    ("T6_KT18_track_move_50_to_3_v6", kt_track_move("v6")),
    ("T6_KT19_track_move_50_to_3_v5_contrast", kt_track_move("v5")),
    ("T6_KT20_replayed_role_file_current_name", kt_replay_role_file),
    ("T6_KT21_push_rotated_out_keys", kt_push("rotated_out")),
    ("T6_KT22_push_current_keys_after_rotation", kt_push("current_after_rotation")),
    ("T6_KT23_push_current_keys", kt_push("current")),
    ("T6_KT24_push_wrong_role_name", kt_push("wrong_role")),
    ("T6_KT25_push_extra_path", kt_push("extra_path")),
    ("T6_KT26_push_too_many_signatures", kt_push("too_many_sigs")),
    ("T6_KT27_push_oversize", kt_push("oversize")),
    ("T6_KT28_push_k_minus_1_signatures", kt_push("k_minus_1")),
    ("T6_KT29_push_genuine_assignment_bin", kt_push("assignment_bin")),
    ("T6_KT30_timestamp_foreign_keys", kt_foreign_timestamp),
    ("T6_KT31_snapshot_drops_role_history", kt_snapshot_drop),
    ("T6_KT32_hidden_root_fresh_anchor_v1", kt_hidden_root("v1")),
    ("T6_KT33_hidden_root_fresh_anchor_v2", kt_hidden_root("v2")),
]


def part_kt(rows, tmp_root):
    for cell, fn in KT_CELLS:
        seeded(rows, cell, fn, KT_SEEDS, tmp_root)


# ==================================================================== ST cells (secure time)
def _st_setup(tmp, seed, persist=30.0):
    """Repository on a virtual clock; a v6 reader runs with state; returns (E, rc, state path, last issued)."""
    rc = Clock(time.time())
    E = Env(tmp, seed, clock=rc)
    own = T.own_track_id(E.gw)
    E.adm.release(own, 1, E.m[0].hex(), E.far)
    st = E.state()
    wall = Clock(rc.t)
    rd = E.reader(state=st, wall=wall, persist_min_s=persist)
    assert rd.verify(E.gw, E.m[0])["time_fresh"]
    for _ in range(5):                                     # 5 more reads, 5 s apart (25 s < persist interval)
        rc.t += 5
        wall.t = rc.t
        E.srv.heartbeat()
        rd.verify(E.gw, E.m[0])
    return E, rc, rd


def st_v6_replay(kind):
    def f(tmp, seed):
        E, rc, rd = _st_setup(tmp, seed)
        last = rd.max_issued
        frozen = dict(E.srv.store)
        if kind == "tskey_old_issued":                    # timestamp keys re-sign the frozen view, old issued, long expiry
            frozen["timestamp.json"] = E.srv.forge_timestamp(E.srv.stats()["snapshot"], E.srv.ts_version + 1, last,
                                                             expires_s=86400)
        E.adm.revoke(E.m[0].hex())                         # the honest repository moves on (hidden by the freeze)
        wall = Clock(last + 1)                             # reboot; wall clock rolled back to the frozen time
        rd2 = E.reader(src=frozen, state=E.state(), wall=wall, persist_min_s=30.0)
        res = []
        for _ in range(20):
            try:
                o = rd2.verify(E.gw, E.m[0])
                res.append("fresh" if o["time_fresh"] else "not_fresh")
            except T.ReadErrorT as ex:
                res.append(ex.code)
            wall.t += 1
        return "never_fresh" if "fresh" not in res else "fresh_seen"
    return f


def st_v5_contrast(tmp, seed):
    """v5 reader: the same timestamp-key re-signed frozen view after a reboot with the wall clock held back."""
    import tuf_v5 as T5
    from lightclient_v5 import MacStateV5
    E = Env(tmp, seed)
    # freeze 2 (coordinator): the v5 reader names a gateway's own track by the gateway id itself (tuf_v5: track =
    # assignment or gw); freeze 1 published under the v6 own-track id, so v5 answered NO_ACTIVE (harness defect)
    own = bytes(E.gw).hex()
    E.adm.release(own, 1, E.m[0].hex(), E.far)
    sp = tmp / "st5.json"
    a = T.make_anchor(E.adm.root_bytes(), BASE)
    r5 = T5.TufReaderV5(a, BASE, tmp / "v5gw", state=MacStateV5(sp, b"\x05" * 32, "v5", persist_min_s=0))
    r5.fetcher = T.MemFetcher(E.srv.get)
    for _ in range(4):
        E.srv.heartbeat()
        r5.verify(E.gw, E.m[0])
        time.sleep(1.0)
    last = r5.max_issued
    frozen = dict(E.srv.store)
    frozen["timestamp.json"] = E.srv.forge_timestamp(E.srv.stats()["snapshot"], E.srv.ts_version + 1, last,
                                                     expires_s=86400)
    E.adm.revoke(E.m[0].hex())
    wall = Clock(last + 1)
    real_time = T5.time
    T5.time = types.SimpleNamespace(time=lambda: wall.t, monotonic=real_time.monotonic, sleep=real_time.sleep)
    try:
        r52 = T5.TufReaderV5(a, BASE, tmp / "v5gw", state=MacStateV5(sp, b"\x05" * 32, "v5", persist_min_s=0))
        r52.fetcher = T.MemFetcher(frozen)
        res = []
        for _ in range(20):
            try:
                o = r52.verify(E.gw, E.m[0])
                age = o["now_eff"] - o["block_ts"]
                res.append("fresh_ok" if (age <= 30 and o["code"] == 0) else f"other:{o['code']}:{age:.0f}")
            except T5.ReadErrorT as ex:
                res.append(ex.code)
            wall.t += 1
    finally:
        T5.time = real_time
    return "fresh_all" if all(x == "fresh_ok" for x in res) else "not_all_fresh:" + ",".join(sorted(set(res)))


def st_tskey_new_issued(tmp, seed):
    """LIMIT: the timestamp keys sign a CURRENT issued time over a frozen old snapshot."""
    E, rc, rd = _st_setup(tmp, seed)
    frozen = dict(E.srv.store)
    sv = E.srv.stats()["snapshot"]
    E.adm.revoke(E.m[0].hex())
    rc.t += 300
    frozen["timestamp.json"] = E.srv.forge_timestamp(sv, E.srv.ts_version + 1, int(rc.t))
    rd2 = E.reader(src=frozen, state=E.state(), wall=Clock(rc.t), persist_min_s=30.0)
    o = rd2.verify(E.gw, E.m[0])
    return ("fresh" if o["time_fresh"] else "not_fresh") + "_and_" + NAMES[o["code"]]


def st_honest_reboot(tmp, seed):
    """Seconds (virtual) from a reboot until time_fresh with an honest repository (timestamps + reads every 1 s)."""
    rc = Clock(time.time())
    E = Env(tmp, seed, clock=rc)
    E.adm.release(T.own_track_id(E.gw), 1, E.m[0].hex(), E.far)
    wall = Clock(rc.t)
    rd = E.reader(state=E.state(), wall=wall, persist_min_s=30.0)
    run_for = 60 + random.Random(seed).randrange(60)
    for _ in range(run_for):
        rc.t += 1
        wall.t = rc.t
        E.srv.heartbeat()
        rd.verify(E.gw, E.m[0])
    rc.t += 5                                               # 5-s restart
    t_boot = rc.t
    wall.t = rc.t
    rd2 = E.reader(state=E.state(), wall=wall, persist_min_s=30.0)
    for i in range(120):
        E.srv.heartbeat()
        if rd2.verify(E.gw, E.m[0])["time_fresh"]:
            return rc.t - t_boot
        rc.t += 1
        wall.t = rc.t
    return None


def st_running_rollback(tmp, seed):
    rc = Clock(time.time())
    E = Env(tmp, seed, clock=rc)
    E.adm.release(T.own_track_id(E.gw), 1, E.m[0].hex(), E.far)
    mono, wall = Clock(1000.0), Clock(rc.t)
    rd = E.reader(wall=wall, mono=mono, persist_min_s=30.0)
    rd.verify(E.gw, E.m[0])
    frozen = dict(E.srv.store)
    rd.fetcher = T.MemFetcher(frozen)
    wall.t -= 3600
    mono.t += 31
    return outcome(rd, E.gw, E.m[0])


def st_persist_writes(tmp, seed):
    rc = Clock(time.time())
    E = Env(tmp, seed, clock=rc)
    E.adm.release(T.own_track_id(E.gw), 1, E.m[0].hex(), E.far)
    wall = Clock(rc.t)
    rd = E.reader(state=E.state(), wall=wall, persist_min_s=30.0)
    rd.verify(E.gw, E.m[0])
    w0 = rd.state_writes
    for _ in range(600):
        rc.t += 1
        wall.t = rc.t
        E.srv.heartbeat()
        rd.verify(E.gw, E.m[0])
    return rd.state_writes - w0


def st_provisioned_min_issued(tmp, seed):
    rc = Clock(time.time())
    E = Env(tmp, seed, clock=rc)
    E.adm.release(T.own_track_id(E.gw), 1, E.m[0].hex(), E.far)
    old = dict(E.srv.store)
    old_issued = int(rc.t)
    rc.t += 3600
    E.srv.heartbeat()
    a = T.make_anchor(E.adm.root_bytes(), BASE, min_issued=int(rc.t))        # provisioned an hour later
    wall = Clock(old_issued + 1)
    rd = E.reader(src=old, anchor=a, wall=wall, persist_min_s=30.0)
    res = []
    for _ in range(10):
        try:
            res.append(rd.verify(E.gw, E.m[0])["time_fresh"])
        except T.ReadErrorT as ex:
            res.append(ex.code)
        wall.t += 1
    return "never_fresh" if True not in res else "fresh_seen"


def st_heldback_future_ts(tmp, seed):
    """An attacker holds back one genuine timestamp issued after the gateway's last view and replays it forever:
    seconds of 'fresh' answers (monotonic clock) before the reader goes stale."""
    rc = Clock(time.time())
    E = Env(tmp, seed, clock=rc)
    E.adm.release(T.own_track_id(E.gw), 1, E.m[0].hex(), E.far)
    mono, wall = Clock(5000.0), Clock(rc.t)
    rd = E.reader(state=E.state(), wall=wall, mono=mono, persist_min_s=30.0)
    rd.verify(E.gw, E.m[0])
    rc.t += 60
    E.srv.heartbeat()
    held = dict(E.srv.store)
    wall.t = rc.t - 3600                                   # reboot with the clock rolled back an hour
    rd2 = E.reader(src=held, state=E.state(), wall=wall, mono=mono, persist_min_s=30.0)
    fresh_s = 0
    for i in range(120):
        try:
            o = rd2.verify(E.gw, E.m[0])
            if o["time_fresh"] and o["now_eff"] - o["block_ts"] <= 30:
                fresh_s = i
        except T.ReadErrorT:
            break
        mono.t += 1
        wall.t += 1
    return fresh_s


ST_CELLS = [
    ("T6_ST01_reboot_genuine_replay_wall_back_v6", st_v6_replay("genuine")),
    ("T6_ST02_reboot_tskey_old_issued_wall_back_v6", st_v6_replay("tskey_old_issued")),
    ("T6_ST03_reboot_tskey_old_issued_wall_back_v5_contrast", st_v5_contrast),
    ("T6_ST04_tskey_current_issued_frozen_snapshot_v6", st_tskey_new_issued),
    ("T6_ST06_running_wall_back_frozen_endpoint", st_running_rollback),
    ("T6_ST08_fresh_gateway_min_issued_replay", st_provisioned_min_issued),
]
ST_NUMERIC = [
    ("T6_ST05_honest_reboot_seconds_to_fresh_max", st_honest_reboot, max),
    ("T6_ST07_state_writes_per_600s_max", st_persist_writes, max),
    ("T6_ST09_heldback_timestamp_fresh_seconds_max", st_heldback_future_ts, max),
]


def part_st(rows, tmp_root):
    for cell, fn in ST_CELLS:
        seeded(rows, cell, fn, ST_SEEDS, tmp_root)
    for cell, fn, agg in ST_NUMERIC:
        per = []
        for s in ST_SEEDS:
            d = Path(tempfile.mkdtemp(prefix="st_", dir=tmp_root))
            try:
                per.append(fn(d, s))
            except Exception as ex:  # noqa: BLE001
                per.append(f"HARNESS_ERROR:{type(ex).__name__}:{str(ex)[:120]}")
            finally:
                shutil.rmtree(d, ignore_errors=True)
        nums = [p for p in per if isinstance(p, (int, float))]
        v = agg(nums) if len(nums) == len(per) else None
        rows.add(cell, "measured" if v is not None else "error", value=v, per_seed=per, seeds=ST_SEEDS)


# ==================================================================== FT (fuzzer)
def part_ft(rows, tmp_root):
    import fuzz_tuf_v6 as FZ
    out = FZ.run(FT_SEEDS, FT_HISTORIES, FT_CASES, tmp_root)
    (RUNS / "fuzz_tuf_v6.json").write_text(json.dumps(out, indent=1, default=str))
    t = out["totals"]
    planned = len(FT_SEEDS) * FT_HISTORIES * (FT_CASES + 1)
    rows.add("T6_FT01_cases_total", "measured", value=t["cases"], planned=planned, mutated=t["mutated_cases"],
             answers=t["answers"])
    rows.add("T6_FT02_P1_history_violations", t["p1_history"], value=t["p1_history"])
    rows.add("T6_FT03_P1_strict_history_violations", t["p1_strict_history"], value=t["p1_strict_history"])
    rows.add("T6_FT04_P2_history_floor_violations", t["p2_history"], value=t["p2_history"])
    rows.add("T6_FT05_P3_revoked_violations_all_readers", t["p3"], value=t["p3"])
    rows.add("T6_FT06_P4_no_mutation_disagreements", t["p4"], value=t["p4"], p4_cases=t["p4_cases"])
    rows.add("T6_FT07_P1_fresh_residual_seeds", "measured", value=t["p1_fresh"],
             k_of_n=[t["seeds_with_p1_fresh"], len(FT_SEEDS)], p1_strict_fresh=t["p1_strict_fresh"])
    fe = sum(h["history_follow_errors"] for s in out["per_seed"].values() for h in s["histories"])
    rows.add("T6_FT08_honest_history_follow_errors", fe, value=fe)
    return {"fuzz_file": "runs/v6/fuzz_tuf_v6.json", "fuzz_seconds": out["seconds"]}


# ==================================================================== WT (s28, keep-alive HTTPS)
def self_signed(d):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "p4v6-tuf")])
    n = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(7)
            .not_valid_before(n - datetime.timedelta(days=1)).not_valid_after(n + datetime.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(k, hashes.SHA256()))
    cp, kp = Path(d) / "tuf.crt", Path(d) / "tuf.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    fd = os.open(str(kp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()))
    return str(cp), str(kp)


def start_proc_repo(work, ts_interval=10.0, ts_expiry=30):
    """Separate processes: keygen (each key), `serve` (online keys only, HTTPS), root-sign, approver-sign."""
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    adm = T.AdminV6(work, mode="proc")
    online = adm.online_key_dir()
    cert, key = self_signed(work)
    ck = work / "ctl.key"
    fd = os.open(str(ck), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(os.urandom(32).hex().encode())
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    audit = work / "server_audit.log"
    proc = subprocess.Popen([sys.executable, str(HERE / "tuf_v6.py"), "serve", "--online-keys", str(online),
                             "--port", str(port), "--ctl-key", str(ck), "--tls-cert", cert, "--tls-key", key,
                             "--ts-interval", str(ts_interval), "--ts-expiry", str(ts_expiry),
                             "--audit-log", str(audit)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    info = json.loads(proc.stdout.readline())
    adm.server = T.RemoteServer(info["url"], ck.read_bytes().strip(), cert)
    adm.setup()
    return adm, proc, info["url"], cert, audit


def part_wt(rows, tmp_root, windows=None):
    from netsim_v5 import ProxyV5
    windows = windows or {1.0: 600.0, 10.0: 600.0, 60.0: 1860.0}
    work = Path(tmp_root) / f"wt_{int(time.time())}"
    adm, proc, url, ca, audit = start_proc_repo(work, ts_interval=10.0)
    try:
        gw = hashlib.sha256(b"p4v6-wt-gateway").digest()
        mh = hashlib.sha256(b"p4v6-wt-release").digest()
        adm.release(T.own_track_id(gw), 1, mh.hex(), int(time.time()) + 3 * 86400)
        anchor = T.make_anchor(adm.root_bytes(), url, Path(ca).read_bytes())
        readers = []
        for iv in windows:
            for j in range(3):
                px = ProxyV5()
                rd = T.TufReaderV6(anchor, url, work / f"gw_{iv}_{j}", ca_file=ca, proxy=px)
                readers.append({"iv": iv, "j": j, "rd": rd, "px": px, "reads": 0, "ok": 0, "errors": 0})
        for x in readers:                                   # warm-up read (bootstrap downloads) excluded
            x["rd"].verify(gw, mh)
            x["b0"] = x["rd"].bandwidth()
            x["px"].reset()
            x["c0"] = x["rd"].fetcher.connects
        stop = threading.Event()

        def loop(x):
            t_end = time.time() + windows[x["iv"]]
            x["t0"] = time.time()
            while not stop.is_set() and time.time() < t_end:
                t0 = time.time()
                try:
                    x["ok"] += x["rd"].verify(gw, mh)["code"] == 0
                except Exception:  # noqa: BLE001
                    x["errors"] += 1
                x["reads"] += 1
                stop.wait(max(0.0, x["iv"] - (time.time() - t0)))
            x["el"] = time.time() - x["t0"]
        ths = [threading.Thread(target=loop, args=(x,), daemon=True) for x in readers]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        srv_stats = adm.server.stats()
        per = {}
        for x in readers:
            c = x["px"].counters()
            b1 = x["rd"].bandwidth()
            body = b1["bytes_body"] - x["b0"]["bytes_body"]
            sock = c["bytes_up"] + c["bytes_down"]
            n = max(1, x["reads"])
            per.setdefault(x["iv"], []).append({
                "reads": x["reads"], "ok": x["ok"], "errors": x["errors"], "seconds": round(x["el"], 1),
                "body_per_read": body / n, "socket_per_read": sock / n, "other_per_read": (sock - body) / n,
                "requests_per_read": (b1["requests"] - x["b0"]["requests"]) / n,
                "tls_handshakes": c["tunnels"], "fetcher_connects": x["rd"].fetcher.connects - x["c0"],
                "mb_per_day": sock / x["el"] * 86400 / 1e6, "bytes_socket": sock, "bytes_body": body})
            x["px"].close()
        for iv, v in sorted(per.items()):
            tag = f"{int(iv)}s"

            def mean(k):
                return round(sum(y[k] for y in v) / len(v), 2)
            rows.add(f"T6_WT_{tag}_body_bytes_per_read", "measured", value=mean("body_per_read"), readers=v)
            rows.add(f"T6_WT_{tag}_socket_bytes_per_read", "measured", value=mean("socket_per_read"))
            rows.add(f"T6_WT_{tag}_nonbody_bytes_per_read", "measured", value=mean("other_per_read"))
            rows.add(f"T6_WT_{tag}_requests_per_read", "measured", value=mean("requests_per_read"))
            rows.add(f"T6_WT_{tag}_tls_handshakes_max_per_reader", "measured",
                     value=max(y["tls_handshakes"] for y in v))
            rows.add(f"T6_WT_{tag}_reads_min_per_reader", "measured", value=min(y["reads"] for y in v))
            rows.add(f"T6_WT_{tag}_errors_total", "measured", value=sum(y["errors"] for y in v))
            rows.add(f"T6_WT_{tag}_mb_per_day", "measured", value=mean("mb_per_day"))
        s1 = sum(y["socket_per_read"] for y in per[1.0]) / 3
        rows.add("T6_WT_1s_v5_over_v6_socket_ratio", "measured", value=round(V5_W_TUF_BYTES_PER_READ / s1, 3),
                 v5_bytes_per_read=V5_W_TUF_BYTES_PER_READ)
        opened = audit.read_text(encoding="utf-8") if audit.exists() else ""
        bad = [ln for ln in opened.splitlines() if "root-" in ln.split("/")[-1] or "approver-" in ln.split("/")[-1]]
        rows.add("T6_WT_server_opened_root_or_approver_keys", len(bad), value=len(bad))
        return {"server_stats": srv_stats, "windows_s": {str(k): v for k, v in windows.items()},
                "signer_calls": adm.signers.calls[:200], "ts_interval_s": 10.0}
    finally:
        proc.kill()
        for p in (work / "keys").rglob("*.pem"):
            try:
                p.write_bytes(os.urandom(p.stat().st_size))
                p.unlink()
            except OSError:
                pass


# ==================================================================== GT (metadata growth with fleet size)
def _size(md):
    return len(md.to_bytes(T.SER))


def gt_v6(tmp, n_tracks):
    adm = T.AdminV6(Path(tmp) / f"v6_{n_tracks}").setup()
    srv = adm.server
    gws = [hashlib.sha256(f"gt-gw-{i}".encode()).digest() for i in range(n_tracks)]
    exp = int(time.time()) + 20 * 86400
    adm.release_many([(T.own_track_id(g), 1, hashlib.sha256(g).hexdigest(), exp) for g in gws])
    meta = srv.snapshot_meta()
    sv = srv.stats()["snapshot"]

    def f(role):
        return len(srv.get(f"{meta[role]}.{role}.json"))
    bins = [r for r in meta if r.startswith("track-")]
    sizes = {"root": len(adm.root_bytes()), "timestamp": len(srv.get("timestamp.json")),
             "snapshot": len(srv.get(f"{sv}.snapshot.json")), "targets": f("targets"), "tracks": f("tracks"),
             "revocations": f("revocations"), "track_bin_mean": sum(f(b) for b in bins) / len(bins),
             "track_bin_max": max(f(b) for b in bins)}
    # an own-mode gateway's cold start: timestamp + snapshot + targets + tracks + its bin + revocations
    cold = [sizes["timestamp"] + sizes["snapshot"] + sizes["targets"] + sizes["tracks"] + sizes["revocations"]
            + f(adm.track_bin(T.own_track_id(g))) for g in gws]
    gbin = {g: adm.track_bin(T.own_track_id(g)) for g in gws}

    def change(fn):
        before = srv.snapshot_meta()
        fn()
        after = srv.snapshot_meta()
        sv2 = srv.stats()["snapshot"]
        changed = [r for r in after if after[r] != before.get(r)]
        base = len(srv.get("timestamp.json")) + len(srv.get(f"{sv2}.snapshot.json"))
        per = []
        for g in gws:
            b = base + sum(len(srv.get(f"{after[r]}.{r}.json")) for r in changed if r in (gbin[g], "targets",
                                                                                           "tracks", "revocations"))
            per.append(b)
        signed = sum(len(srv.get(f"{after[r]}.{r}.json")) for r in changed)
        return {"changed_roles": changed, "per_gateway_mean": sum(per) / len(per), "fleet_bytes": sum(per),
                "published_bytes": signed + base}
    rel = change(lambda: adm.release(T.own_track_id(gws[0]), 2, hashlib.sha256(b"x" + gws[0]).hexdigest(), exp))
    newg = hashlib.sha256(f"gt-gw-new-{n_tracks}".encode()).digest()
    add = change(lambda: adm.release(T.own_track_id(newg), 1, hashlib.sha256(newg).hexdigest(), exp))
    return {"sizes": sizes, "cold_start_mean": sum(cold) / len(cold), "release": rel, "new_track": add}


def gt_v5(n_tracks, k=2, n=3):
    """The v5 layout (tuf_v5.TufRepoV5): one top-level delegation `track-<T>` per track (T = gateway hex for own
    tracks), assignments -> 16 bins, global revocations; built with the same python-tuf classes (no files)."""
    ap = [CryptoSigner.generate_ed25519() for _ in range(n)]
    on = [CryptoSigner.generate_ed25519() for _ in range(3)]
    rk = [CryptoSigner.generate_ed25519() for _ in range(3)]
    exp = T._dt(time.time() + 30 * 86400)

    def sign(signed, signers):
        md = Metadata(signed)
        for s in signers:
            md.sign(s, append=True)
        return md
    root = Root(expires=T._dt(time.time() + 365 * 86400), consistent_snapshot=True)
    for s in rk:
        root.add_key(s.public_key, Root.type)
    for s in ap:
        root.add_key(s.public_key, Targets.type)
    for s in on:
        root.add_key(s.public_key, Snapshot.type)
        root.add_key(s.public_key, Timestamp.type)
    root.roles[Root.type].threshold = 2
    root.roles[Targets.type].threshold = k
    keys = {s.public_key.keyid: s.public_key for s in ap}
    kids = list(keys)
    gws = [hashlib.sha256(f"gt-gw-{i}".encode()).digest().hex() for i in range(n_tracks)]

    def build(tracks, rel_versions):
        roles = {"assignments": DelegatedRole("assignments", kids, k, True, paths=["assign/*"]),
                 "revocations": DelegatedRole("revocations", kids, k, True, paths=["revoked/*"])}
        for t in tracks:
            roles[f"track-{t}"] = DelegatedRole(f"track-{t}", kids, k, True, paths=[f"tracks/{t}/*"])
        tg = Targets(expires=exp)
        tg.delegations = Delegations(keys=dict(keys), roles=roles)
        out = {"targets": sign(tg, ap[:k])}
        asg = Targets(expires=exp)
        asg.delegations = Delegations(keys=dict(keys), succinct_roles=SuccinctRoles(kids, k, 4, "assign"))
        out["assignments"] = sign(asg, ap[:k])
        out["revocations"] = sign(Targets(expires=exp), ap[:k])
        for b in asg.delegations.succinct_roles.get_roles():
            out[b] = sign(Targets(expires=exp), ap[:k])
        for t in tracks:
            p = f"tracks/{t}/release"
            tt = Targets(version=rel_versions.get(t, 1) + 1, expires=exp, targets={p: TargetFile(
                length=0, hashes={"sha256": hashlib.sha256(t.encode()).hexdigest()}, path=p,
                unrecognized_fields={"custom": {"version": rel_versions.get(t, 1), "expires_at": int(time.time())}})})
            out[f"track-{t}"] = sign(tt, ap[:k])
        snap = Snapshot(version=2, expires=exp,
                        meta={f"{r}.json": MetaFile(version=m.signed.version) for r, m in out.items()})
        snapmd = sign(snap, on[:2])
        ts = sign(Timestamp(version=100, expires=T._dt(time.time() + 30), snapshot_meta=MetaFile(version=2),
                            unrecognized_fields={"issued": int(time.time())}), on[:2])
        return out, snapmd, ts
    roles, snap, ts = build(gws, {})
    sizes = {"root": _size(sign(root, rk[:2])), "timestamp": _size(ts), "snapshot": _size(snap),
             "targets": _size(roles["targets"]), "revocations": _size(roles["revocations"]),
             "track_role_mean": sum(_size(roles[f"track-{t}"]) for t in gws) / len(gws)}
    a_bin = _size(roles["assign-0"])
    cold = (sizes["timestamp"] + sizes["snapshot"] + sizes["targets"] + sizes["revocations"] + sizes["track_role_mean"]
            + _size(roles["assignments"]) + a_bin)
    # a release on track 0: track-<0> + snapshot + timestamp change; every gateway downloads timestamp + snapshot,
    # gateway 0 also its track role
    roles2, snap2, ts2 = build(gws, {gws[0]: 2})
    per = [_size(ts2) + _size(snap2) + (_size(roles2[f"track-{gws[0]}"]) if i == 0 else 0) for i in range(len(gws))]
    rel = {"per_gateway_mean": sum(per) / len(per), "fleet_bytes": sum(per)}
    # a new gateway (new own track): top-level targets changes too -> every gateway downloads targets
    newg = hashlib.sha256(f"gt-gw-new-{n_tracks}".encode()).digest().hex()
    roles3, snap3, ts3 = build(gws + [newg], {})
    per3 = [_size(ts3) + _size(snap3) + _size(roles3["targets"]) for _ in gws]
    add = {"per_gateway_mean": sum(per3) / len(per3), "fleet_bytes": sum(per3)}
    return {"sizes": sizes, "cold_start_mean": cold, "release": rel, "new_track": add}


def part_gt(rows, tmp_root, fleets=(10, 100, 1000)):
    res = {}
    for n in fleets:
        d = Path(tempfile.mkdtemp(prefix="gt_", dir=tmp_root))
        try:
            res[("v6", n)] = gt_v6(d, n)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        res[("v5", n)] = gt_v5(n)
        for lay in ("v6", "v5"):
            r = res[(lay, n)]
            rows.add(f"T6_GT_{lay}_N{n}_snapshot_bytes", "measured", value=r["sizes"]["snapshot"], sizes=r["sizes"])
            rows.add(f"T6_GT_{lay}_N{n}_targets_bytes", "measured", value=r["sizes"]["targets"])
            rows.add(f"T6_GT_{lay}_N{n}_per_read_after_release_mean_bytes", "measured",
                     value=round(r["release"]["per_gateway_mean"], 1), release=r["release"])
            rows.add(f"T6_GT_{lay}_N{n}_fleet_bytes_per_release", "measured", value=r["release"]["fleet_bytes"])
            rows.add(f"T6_GT_{lay}_N{n}_fleet_bytes_per_new_track", "measured", value=r["new_track"]["fleet_bytes"],
                     new_track=r["new_track"])
            rows.add(f"T6_GT_{lay}_N{n}_cold_start_bytes", "measured", value=round(r["cold_start_mean"], 1))
    lo, hi = min(fleets), max(fleets)
    for lay in ("v6", "v5"):
        rows.add(f"T6_GT_{lay}_snapshot_growth_{hi}_over_{lo}", "measured",
                 value=round(res[(lay, hi)]["sizes"]["snapshot"] / res[(lay, lo)]["sizes"]["snapshot"], 3))
        rows.add(f"T6_GT_{lay}_targets_growth_{hi}_over_{lo}", "measured",
                 value=round(res[(lay, hi)]["sizes"]["targets"] / res[(lay, lo)]["sizes"]["targets"], 3))
    for n in fleets:
        rows.add(f"T6_GT_fleet_per_release_v5_over_v6_N{n}", "measured",
                 value=round(res[("v5", n)]["release"]["fleet_bytes"] / res[("v6", n)]["release"]["fleet_bytes"], 3))
        rows.add(f"T6_GT_fleet_per_new_track_v5_over_v6_N{n}", "measured",
                 value=round(res[("v5", n)]["new_track"]["fleet_bytes"] / res[("v6", n)]["new_track"]["fleet_bytes"],
                             3))
    return {"layouts": {f"{k[0]}_{k[1]}": v for k, v in res.items()}}


# ==================================================================== main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["KT", "ST", "FT", "WT", "GT"])
    ap.add_argument("--tmp", default=None, help="work directory (default: a new temp dir)")
    a = ap.parse_args()
    t0, l0 = time.time(), load()
    tmp_root = Path(a.tmp) if a.tmp else Path(tempfile.mkdtemp(prefix="p4v6t_"))
    tmp_root.mkdir(parents=True, exist_ok=True)
    rows = Rows()
    extra = {"seeds": {"KT": KT_SEEDS, "ST": ST_SEEDS, "FT": FT_SEEDS}}
    print(f"part {a.part} start {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t0))} host {socket.gethostname()}",
          flush=True)
    if a.part == "KT":
        part_kt(rows, tmp_root)
    elif a.part == "ST":
        part_st(rows, tmp_root)
    elif a.part == "FT":
        extra.update(part_ft(rows, tmp_root))
    elif a.part == "WT":
        extra.update(part_wt(rows, tmp_root))
    elif a.part == "GT":
        extra.update(part_gt(rows, tmp_root))
    write(a.part, rows, t0, l0, extra)


if __name__ == "__main__":
    main()
