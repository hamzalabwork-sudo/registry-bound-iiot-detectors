"""Adversarial differential fuzzing of TufReaderV6 (R8 M1: the K/F methodology applied to the TUF reader).

For each seed and each of H GENERATED honest histories (random.Random(seed * 1000 + h)):
  4 gateways (g0, g1 own-mode; g2, g3 group-mode), 2 group tracks (A, B), 10 manifests; an in-process AdminV6
  (separation emulated) applies 12-18 published steps: releases on own and group tracks (some already expired),
  assignments, re-assignments / track moves (always including g2: A -> B followed by a new release on A), an
  approver assignment of an own-mode gateway (must be ignored), revocations, at most one root-signed approver rotation,
  and WITHDRAWN versions (k approvers sign a role version that is never published; the role is then superseded by a
  published version + 2). After every published step the honest answers of the reference model are recorded:
    HONEST_OK  = {(g, m)} answered OK or EXPIRED in some published honest state
    SIGNED_OK  = HONEST_OK + pairs OK / EXPIRED in "honest state at signing time + one withdrawn version"
    HONEST_REV = manifests revoked in some honest state
  and one HISTORY reader per gateway follows the history (one read per gateway per step).
Each fuzz case (hypothesis, shrinking disabled) starts from the final honest repository and applies 0..3 mutations an
attacker can produce WITHOUT approver keys: online-key-signed snapshot + timestamp pointing at ANY existing approver-
signed role version (mix-and-match / rollback, incl. withdrawn and pre-rotation versions), timestamps pointing at old
snapshots, replayed old timestamps, replayed old role files under the current name, bit flips, dropped / added /
duplicated / retired-key / online-key signatures, role swaps, roles signed by the online keys or by RETIRED approver
keys, snapshots dropping a role. Then a FRESH reader (anchor = current root only) and a copy of each HISTORY reader
read every (gateway, manifest) pair. Properties:
  P1  reader answers OK / EXPIRED for (g, m) => (g, m) in SIGNED_OK (P1 strict: in HONEST_OK)
  P2  HISTORY reader answers OK / EXPIRED for (g, m) => version >= its per-track floor before the case
  P3  reader answers REVOKED for m => m in HONEST_REV
  P4  no mutation: reader code == reference-model code for every pair (errors count as disagreement)
The fresh-reader residual (mix-and-match / rollback within approver-role expiry under colluding online keys) is
EXPECTED to violate P1 for fresh readers; it is counted separately.
  python fuzz_tuf_v6.py --seeds 71,72,73,74,75 --histories 4 --cases 100 --out runs/v6/fuzz_tuf_v6.json
"""
import argparse
import hashlib
import json
import os
import random
import shutil
import socket
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from hypothesis import HealthCheck, Phase, given, seed, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402
from tuf.api.metadata import Metadata  # noqa: E402

import tuf_v6 as T  # noqa: E402

BASE = "mem://repo/metadata/"
OKS = (0, 3)
TTL = 20 * 86400
CODE_FILES = ["tuf_v6.py", "fuzz_tuf_v6.py"]


class DictState:
    """In-memory stand-in for lightclient_v5.MacStateV5 (same .status / .data / .save interface)."""

    def __init__(self, data=None):
        self.status = "ok" if data is not None else "missing"
        self.data = json.loads(json.dumps(data)) if data is not None else {}
        self.writes = 0

    def save(self, data, important=True):
        self.data = json.loads(json.dumps(data))
        self.status = "ok"
        self.writes += 1
        return True


def model_code(model, gw_hex, mode, mh_hex, now):
    if mh_hex in model["revoked"]:
        return 4
    track = T.own_track_id(bytes.fromhex(gw_hex)) if mode == "own" else model["assign"].get(gw_hex)
    if track is None:
        return 1
    rel = model["releases"].get(track)
    if rel is None:
        return 1
    if rel[0] != mh_hex:
        return 2
    return 3 if now >= rel[2] else 0


def _copy_model(m):
    return {"releases": dict(m["releases"]), "assign": dict(m["assign"]), "revoked": set(m["revoked"])}


class History:
    def __init__(self, work, rng):
        self.work, self.rng = Path(work), rng
        self.adm = T.AdminV6(self.work / "repo").setup()
        self.gws = [(rng.randbytes(32), "own"), (rng.randbytes(32), "own"), (rng.randbytes(32), "group"),
                    (rng.randbytes(32), "group")]
        names = [f"grp{rng.randrange(10**6)}a", f"grp{rng.randrange(10**6)}b"]
        self.A, self.B = T.group_track_id(names[0]), T.group_track_id(names[1])
        self.mans = [rng.randbytes(32) for _ in range(10)]
        self.model = {"releases": {}, "assign": {}, "revoked": set()}
        self.versions = {}
        self.honest_ok, self.signed_ok, self.honest_rev = set(), set(), set()
        self.steps, self.withdrawn = [], []
        self.unused = list(range(len(self.mans)))
        self.rotated = False
        self.hist = {}
        for g, mode in self.gws:
            d = self.work / f"hist_{g.hex()[:8]}"
            st_ = DictState()
            self.hist[g.hex()] = {"dir": d, "state": st_, "rd": self._reader(g, mode, d, st_), "errors": 0}

    def _reader(self, g, mode, d, state):
        a = T.make_anchor(self.adm.root_bytes(), BASE)
        return T.TufReaderV6(a, BASE, d, state=state, group_mode=(mode == "group"),
                             fetcher=T.MemFetcher(self.adm.server.get))

    def own(self, i):
        return T.own_track_id(self.gws[i][0])

    def snap(self, model=None, into=None):
        model = model or self.model
        now = time.time()
        for g, mode in self.gws:
            for x in self.mans:
                c = model_code(model, g.hex(), mode, x.hex(), now)
                if c in OKS:
                    (into if into is not None else self.honest_ok).add((g.hex(), x.hex()))
                if c == 4 and into is None:
                    self.honest_rev.add(x.hex())

    def follow(self):
        for g, mode in self.gws:
            h = self.hist[g.hex()]
            try:
                h["rd"].verify(g, self.mans[0])
            except T.ReadErrorT:
                h["errors"] += 1

    def _manifest(self):
        if self.unused and self.rng.random() < 0.8:
            return self.mans[self.unused.pop(self.rng.randrange(len(self.unused)))]
        return self.rng.choice(self.mans)

    # -------------------------------------------------------------- honest steps (published)
    def release(self, track, label):
        v = self.versions.get(track, 0) + self.rng.randint(1, 3)
        m = self._manifest()
        exp = int(time.time()) - 10 if self.rng.random() < 0.1 else int(time.time()) + TTL
        self.adm.release(track, v, m.hex(), exp)
        self.versions[track] = v
        self.model["releases"][track] = (m.hex(), v, exp)
        self._done(f"release {label} v{v}")

    def assign(self, gi, track, label):
        g = self.gws[gi][0]
        self.adm.assign(g.hex(), track)
        if self.gws[gi][1] == "group":
            self.model["assign"][g.hex()] = track
        else:
            self.model.setdefault("own_assigned", {})[g.hex()] = track          # ignored by own-mode
        self._done(f"assign g{gi} -> {label}")

    def revoke(self):
        rel = [r[0] for r in self.model["releases"].values()]
        if not rel:
            return
        m = self.rng.choice(rel)
        self.adm.revoke(m)
        self.model["revoked"].add(m)
        self._done(f"revoke {m[:8]}")

    def rotate(self):
        self.adm.rotate_approvers()
        self.rotated = True
        self._done("rotate approvers (root v2)")

    def withdraw(self):
        """k approvers sign a role version that is never published; the role is then superseded (version + 2)."""
        kind = self.rng.choice(["release", "assign"])
        if kind == "release":
            track = self.rng.choice([self.own(0), self.own(1), self.A, self.B])
            v = self.versions.get(track, 0) + 1
            m = self._manifest()
            p, tf = self.adm._release_tf(track, v, m.hex(), int(time.time()) + TTL)
            role = self.adm.track_bin(track)
            self.adm.update([(role, lambda t: t.targets.__setitem__(p, tf))], publish=False)
            alt = _copy_model(self.model)
            alt["releases"][track] = (m.hex(), v, int(time.time()) + TTL)
        else:
            gi = self.rng.choice([2, 3])
            g = self.gws[gi][0]
            track = self.rng.choice([self.A, self.B])
            self.adm.seq += 1
            p = f"assign/{g.hex()}"
            tf = T.TargetFile(length=0, hashes={"sha256": "00" * 32}, path=p,
                              unrecognized_fields={"custom": {"track": track, "seq": self.adm.seq}})
            role = self.adm.assign_bin(g.hex())
            self.adm.update([(role, lambda t: t.targets.__setitem__(p, tf))], publish=False)
            alt = _copy_model(self.model)
            alt["assign"][g.hex()] = track
        self.snap(alt, into=self.signed_ok)
        self.withdrawn.append(role)
        self.adm.update([(role, lambda t: None)], publish=True)                 # superseding published version
        self._done(f"withdrawn {kind} on {role} (superseded)")

    def _done(self, what):
        self.steps.append(what)
        self.snap()
        self.follow()

    def build(self):
        r = self.rng
        self.release(self.own(0), "own0")
        self.release(self.A, "A")
        self.assign(2, self.A, "A")
        self.release(self.B, "B")
        self.assign(3, self.B, "B")
        n = r.randint(7, 12)
        move_at = r.randrange(n)
        for i in range(n):
            if i == move_at:                            # guaranteed track move g2: A -> B, then a release on A
                self.assign(2, self.B, "B (move)")
                self.release(self.A, "A (after move)")
                continue
            x = r.random()
            if x < 0.35:
                t, lab = r.choice([(self.own(0), "own0"), (self.own(1), "own1"), (self.A, "A"), (self.B, "B")])
                self.release(t, lab)
            elif x < 0.55:
                gi = r.choice([2, 3])
                t, lab = r.choice([(self.A, "A"), (self.B, "B")])
                self.assign(gi, t, lab)
            elif x < 0.62:
                self.assign(0, self.A, "A (own-mode gateway, ignored)")
            elif x < 0.75:
                self.revoke()
            elif x < 0.85 and not self.rotated:
                self.rotate()
            else:
                self.withdraw()
        self.signed_ok |= self.honest_ok
        self.adm.server.heartbeat()
        self.follow()
        self.saved = {}
        for g, mode in self.gws:
            h = self.hist[g.hex()]
            dst = self.work / f"saved_{g.hex()[:8]}"
            shutil.copytree(h["dir"], dst)
            self.saved[g.hex()] = (dst, json.loads(json.dumps(h["state"].data)), dict(h["rd"].track_floors))
        return self


# ==================================================================== mutations
OPS = ["mix", "old_snapshot", "old_snapshot_direct", "old_timestamp", "replay_role", "bitflip", "drop_sig",
       "add_sig", "role_swap", "online_forge_role", "retired_sign", "snapshot_drop"]


def interesting_roles(H):
    a = H.adm
    rs = {"targets", "tracks", "assignments", "revocations"}
    for g, _ in H.gws:
        rs.add(a.assign_bin(g.hex()))
        rs.add(a.track_bin(T.own_track_id(g)))
    for t in (H.A, H.B):
        rs.add(a.track_bin(t))
    return sorted(rs)


# freeze 2 (coordinator): every draw whose range depended on mutable state (timestamp history, snapshot version)
# now draws from a FIXED range and reduces modulo the current size (hypothesis FlakyStrategyDefinition in freeze 1)
def make_case(H, data):
    """Returns (mirror dict, list of applied ops)."""
    a, srv = H.adm, H.adm.server
    store = dict(srv.store)
    meta = srv.snapshot_meta()
    cur_sv = srv.stats()["snapshot"]
    roles = interesting_roles(H)
    n = data.draw(st.integers(0, 3), label="n_mut")
    ops = [data.draw(st.sampled_from(OPS), label="op") for _ in range(n)]
    applied, forged, file_ops, ts_override = [], False, [], None
    for op in ops:
        if op == "mix":
            for r in roles:
                if data.draw(st.booleans(), label=f"mix {r}"):
                    vs = sorted(v for (rr, v) in a.material if rr == r)
                    v = vs[data.draw(st.integers(0, 10 ** 6), label="ver") % len(vs)]
                    meta[r] = v
                    store[f"{v}.{r}.json"] = a.material[(r, v)]
                    applied.append(("mix", r, v))
            forged = True
        elif op == "old_snapshot":
            old = 1 + data.draw(st.integers(0, 10 ** 6), label="old sv") % max(1, cur_sv - 1)
            om = Metadata.from_bytes(store[f"{old}.snapshot.json"]).signed.meta
            meta = {k[:-5]: v.version for k, v in om.items()}
            applied.append(("old_snapshot", old))
            forged = True
        elif op == "old_snapshot_direct":
            old = 1 + data.draw(st.integers(0, 10 ** 6), label="old sv") % max(1, cur_sv - 1)
            ts_override = srv.forge_timestamp(old, srv.ts_version + 50, int(time.time()))
            applied.append(("old_snapshot_direct", old))
        elif op == "old_timestamp":
            i = data.draw(st.integers(0, 10 ** 6), label="old ts") % len(srv.ts_history)
            ts_override = srv.ts_history[i][2]
            applied.append(("old_timestamp", srv.ts_history[i][0]))
        elif op in ("online_forge_role", "retired_sign"):
            if op == "retired_sign" and not a.retired_approver_paths:
                continue
            r = data.draw(st.sampled_from([x for x in roles if x.startswith(("track-", "assign-"))]), label="role")
            t = a._next_targets(r)
            t.version = max(v for (rr, v) in a.material if rr == r) + 1 + data.draw(st.integers(0, 1))
            if r.startswith("assign-"):
                gi = data.draw(st.integers(0, 3), label="gw")
                g = H.gws[gi][0]
                tr = data.draw(st.sampled_from([H.A, H.B, H.own(0), H.own(1)]), label="tr")
                p = f"assign/{g.hex()}"
                t.targets[p] = T.TargetFile(length=0, hashes={"sha256": "00" * 32}, path=p,
                                            unrecognized_fields={"custom": {"track": tr, "seq": 10**6}})
            else:
                tr = data.draw(st.sampled_from([H.A, H.B, H.own(0), H.own(1)]), label="tr")
                mi = data.draw(st.integers(0, len(H.mans) - 1), label="m")
                p, tf = a._release_tf(tr, 10**6, H.mans[mi].hex(), int(time.time()) + TTL)
                t.targets[p] = tf
            if op == "online_forge_role":
                b = srv.forge_role(t)
            else:
                md = Metadata(t)
                for kp in a.retired_approver_paths[:a.k]:
                    md.sign(T.load_signer(kp), append=True)
                b = md.to_bytes(T.SER)
            meta[r] = t.version
            store[f"{t.version}.{r}.json"] = b
            applied.append((op, r, t.version))
            forged = True
        elif op == "snapshot_drop":
            r = data.draw(st.sampled_from(roles), label="drop")
            meta.pop(r, None)
            applied.append(("snapshot_drop", r))
            forged = True
        else:
            file_ops.append(op)
    if forged:
        sv = cur_sv + 1 + data.draw(st.integers(0, 2), label="sv+")
        store[f"{sv}.snapshot.json"] = srv.forge_snapshot(meta, sv)
        store["timestamp.json"] = srv.forge_timestamp(sv, srv.ts_version + 10, int(time.time()))
    else:
        srv.heartbeat()
        store["timestamp.json"] = srv.store["timestamp.json"]
        sv = cur_sv
    if ts_override is not None:
        store["timestamp.json"] = ts_override
    fetched = ["timestamp.json", f"{sv}.snapshot.json"] + [f"{meta[r]}.{r}.json" for r in roles if r in meta]
    for op in file_ops:
        if op == "replay_role":
            r = data.draw(st.sampled_from(roles), label="replay")
            vs = sorted(v for (rr, v) in a.material if rr == r and v < meta.get(r, 0))
            if not vs:
                continue
            v = vs[data.draw(st.integers(0, 10 ** 6), label="ver") % len(vs)]
            store[f"{meta[r]}.{r}.json"] = a.material[(r, v)]
            applied.append(("replay_role", r, v))
        elif op == "bitflip":
            f = data.draw(st.sampled_from(fetched), label="file")
            if f not in store:
                continue
            b = bytearray(store[f])
            i = data.draw(st.integers(0, len(b) - 1), label="pos")
            b[i] ^= 1 << data.draw(st.integers(0, 7), label="bit")
            store[f] = bytes(b)
            applied.append(("bitflip", f, i))
        elif op in ("drop_sig", "add_sig", "role_swap"):
            f = data.draw(st.sampled_from(fetched), label="file")
            if f not in store:
                continue
            if op == "role_swap":
                g2 = data.draw(st.sampled_from(fetched), label="file2")
                if g2 in store:
                    store[f] = store[g2]
                    applied.append(("role_swap", f, g2))
                continue
            try:
                d = json.loads(store[f])        # freeze 3: an earlier bit flip in the same case can make it unparsable
            except ValueError:
                applied.append((op, f, "skipped_unparsable"))
                continue
            if not isinstance(d, dict) or not isinstance(d.get("signatures"), list):
                applied.append((op, f, "skipped_unparsable"))
                continue
            if op == "drop_sig":
                d["signatures"] = d["signatures"][:max(0, len(d["signatures"]) - 1)]
            else:
                kind = data.draw(st.sampled_from(["garbage", "duplicate", "retired", "online"]), label="sig")
                if kind == "garbage":
                    d["signatures"].append({"keyid": os.urandom(32).hex(), "sig": os.urandom(64).hex()})
                elif kind == "duplicate" and d["signatures"]:
                    d["signatures"].append(dict(d["signatures"][0]))
                else:
                    try:
                        md = Metadata.from_bytes(store[f])
                    except Exception:  # noqa: BLE001 - freeze 3: metadata broken by an earlier flip in this case
                        applied.append((op, f, "skipped_unparsable"))
                        continue
                    kp = (a.retired_approver_paths or a.approver_paths) if kind == "retired" else a.online_paths
                    sig = T.load_signer(kp[-1]).sign(md.signed_bytes)
                    d["signatures"].append(sig.to_dict())
            store[f] = json.dumps(d, separators=(",", ":")).encode()
            applied.append((op, f))
    return store, applied


# ==================================================================== one history: run the cases
def run_history(H, hseed, cases, tmp):
    stats = {"cases": 0, "mutated_cases": 0, "answers": 0, "ok_answers": {"fresh": 0, "history": 0},
             "codes": {}, "errors": {}, "violations": [], "p1_fresh": 0, "p1_strict_fresh": 0,
             "p1_history": 0, "p1_strict_history": 0, "p2_history": 0, "p3": 0, "p4": 0, "p4_cases": 0}
    anchor = T.make_anchor(H.adm.root_bytes(), BASE)
    counter = [0]

    def check(store, applied):
        stats["cases"] += 1
        stats["mutated_cases"] += bool(applied)
        counter[0] += 1
        cdir = Path(tmp) / f"c{counter[0]}"
        if not applied:
            stats["p4_cases"] += 1
        now = time.time()
        try:
            for g, mode in H.gws:
                saved_dir, saved_state, floors = H.saved[g.hex()]
                hd = cdir / f"h_{g.hex()[:8]}"
                shutil.copytree(saved_dir, hd)
                rds = {"fresh": T.TufReaderV6(anchor, BASE, cdir / f"f_{g.hex()[:8]}", group_mode=(mode == "group"),
                                              fetcher=T.MemFetcher(store)),
                       "history": T.TufReaderV6(anchor, BASE, hd, state=DictState(saved_state),
                                                group_mode=(mode == "group"), fetcher=T.MemFetcher(store))}
                for who, rd in rds.items():
                    for x in H.mans:
                        stats["answers"] += 1
                        try:
                            r = rd.verify(g, x)
                            c = r["code"]
                            stats["codes"][str(c)] = stats["codes"].get(str(c), 0) + 1
                        except T.ReadErrorT as ex:
                            c, r = ex.code, None
                            stats["errors"][ex.code] = stats["errors"].get(ex.code, 0) + 1
                        pair = (g.hex(), x.hex())
                        if not applied:
                            want = model_code(H.model, g.hex(), mode, x.hex(), now)
                            if c != want:
                                stats["p4"] += 1
                                stats["violations"].append({"P": "P4", "reader": who, "g": g.hex()[:8],
                                                            "m": x.hex()[:8], "code": c, "want": want})
                        if c in OKS:
                            stats["ok_answers"][who] += 1
                            if pair not in H.signed_ok:
                                stats[f"p1_{who}"] += 1
                                stats["violations"].append({"P": "P1", "reader": who, "g": g.hex()[:8],
                                                            "m": x.hex()[:8], "code": c, "ops": applied})
                            if pair not in H.honest_ok:
                                stats[f"p1_strict_{who}"] += 1
                            if who == "history" and r["version"] < floors.get(r["track"], 0):
                                stats["p2_history"] += 1
                                stats["violations"].append({"P": "P2", "g": g.hex()[:8], "m": x.hex()[:8],
                                                            "ops": applied})
                        if c == 4 and x.hex() not in H.honest_rev:
                            stats["p3"] += 1
                            stats["violations"].append({"P": "P3", "reader": who, "g": g.hex()[:8],
                                                        "m": x.hex()[:8], "ops": applied})
        finally:
            shutil.rmtree(cdir, ignore_errors=True)

    @seed(hseed)
    @settings(max_examples=cases, deadline=None, database=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.data())
    def prop(data):
        store, applied = make_case(H, data)
        check(store, applied)

    H.adm.server.heartbeat()
    check(dict(H.adm.server.store), [])                   # P4 on the honest final state, explicitly once
    prop()
    return stats


def code_sha256():
    return {f: hashlib.sha256((HERE / f).read_bytes()).hexdigest() for f in CODE_FILES}


def run(seeds, histories, cases, workroot=None, log=print):
    t0 = time.time()
    out = {"seeds": seeds, "histories_per_seed": histories, "cases_per_history": cases, "per_seed": {},
           "code_sha256": code_sha256(), "host": socket.gethostname(),
           "load_start": os.getloadavg() if hasattr(os, "getloadavg") else None,
           "start_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0))}
    root = Path(tempfile.mkdtemp(prefix="fz6_", dir=workroot))
    try:
        for s in seeds:
            ps = {"histories": []}
            for h in range(histories):
                rng = random.Random(s * 1000 + h)
                hw = root / f"s{s}_h{h}"
                th = time.time()
                H = History(hw, rng).build()
                st_ = run_history(H, s * 100 + h, cases, hw / "cases")
                st_["violations"] = st_["violations"][:40]
                ps["histories"].append({"h": h, "steps": H.steps, "withdrawn": H.withdrawn, "rotated": H.rotated,
                                        "honest_ok": len(H.honest_ok), "signed_ok": len(H.signed_ok),
                                        "honest_rev": len(H.honest_rev),
                                        "history_follow_errors": sum(x["errors"] for x in H.hist.values()),
                                        "seconds": round(time.time() - th, 1), **st_})
                log(f"seed {s} history {h}: cases {st_['cases']} p1_fresh {st_['p1_fresh']} p1_hist "
                    f"{st_['p1_history']} p2 {st_['p2_history']} p3 {st_['p3']} p4 {st_['p4']} "
                    f"({time.time() - th:.0f} s)")
                shutil.rmtree(hw, ignore_errors=True)
            hs = ps["histories"]
            for k in ("cases", "mutated_cases", "answers", "p1_fresh", "p1_strict_fresh", "p1_history",
                      "p1_strict_history", "p2_history", "p3", "p4", "p4_cases"):
                ps[k] = sum(x[k] for x in hs)
            out["per_seed"][str(s)] = ps
    finally:
        shutil.rmtree(root, ignore_errors=True)
    tot = {k: sum(out["per_seed"][str(s)][k] for s in seeds)
           for k in ("cases", "mutated_cases", "answers", "p1_fresh", "p1_strict_fresh", "p1_history",
                     "p1_strict_history", "p2_history", "p3", "p4", "p4_cases")}
    tot["seeds_with_p1_fresh"] = sum(out["per_seed"][str(s)]["p1_fresh"] > 0 for s in seeds)
    out["totals"] = tot
    out["seconds"] = round(time.time() - t0, 1)
    out["end_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    out["load_end"] = os.getloadavg() if hasattr(os, "getloadavg") else None
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="71,72,73,74,75")
    ap.add_argument("--histories", type=int, default=4)
    ap.add_argument("--cases", type=int, default=100)
    ap.add_argument("--out", default=str(HERE / "runs" / "v6" / "fuzz_tuf_v6.json"))
    ap.add_argument("--workroot", default=None)
    a = ap.parse_args()
    out = run([int(x) for x in a.seeds.split(",")], a.histories, a.cases, a.workroot)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=1, default=str))
    print(json.dumps(out["totals"]), flush=True)


if __name__ == "__main__":
    main()
