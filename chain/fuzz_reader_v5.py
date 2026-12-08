"""Adversarial differential fuzzing of the v5 reader (R2 M3): property-based (hypothesis) forged storage on anvil.

Setup (fixed seed): ModelRegistryV5 on anvil with an HONEST history - releases on own and group tracks, a staged
release, an assignment and a re-assignment, a revocation, a suspension (epoch 1) and later releases - and every
honest state's contract answers verify(g, m) for all (gateway, manifest) pairs are recorded:
  HONEST_OK  = {(g, m)} answered OK / SUSPECT / EXPIRED in SOME honest state (the history, incl. superseded ones);
  HONEST_REV = {m} revoked in some honest state.
Each fuzz case starts from the final honest state (evm_snapshot / evm_revert) and applies 1..6 storage mutations
drawn by hypothesis from operations on the slots the reader reads:
  random word / bit flip / zero a slot; copy a whole signed Auth from another record (real signatures!) onto a
  release, assignment, revocation or set record; copy a release record to a fresh id and activate it; point trackOf /
  assignmentOf anywhere (incl. 0); raise / lower the epoch slot; rewrite version / expiry / status / activateNow /
  manifest hash / recordedAt / deadline / nonce / epoch of an Auth; delete withdrawals / cancellations.
Then a FRESH reader (anchor only) and a HISTORY reader (one that followed the honest history; floors set) read every
(gateway, manifest) pair. Properties (must hold in every case):
  P1  reader answers OK / SUSPECT / EXPIRED for (g, m)  =>  (g, m) in HONEST_OK          (no unapproved install)
  P2  HISTORY reader answers OK / SUSPECT for (g, m)  =>  version >= its version floor     (no rollback)
  P3  reader answers REVOKED for m  =>  m in HONEST_REV                                   (no forged terminal stop)
  P4  with NO mutation (contract honest): reader code == contract verify() code for every pair
Violations are recorded with the mutation list (minimal examples by hypothesis shrinking are NOT used: shrinking is
disabled so each case counts once). Output: runs/v5/fuzz_reader_v5.json.
  ANVIL=<anvil> python fuzz_reader_v5.py --cases 600 --seed 5
"""
import argparse
import json
import os
import socket
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from hypothesis import HealthCheck, Phase, given, seed, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

import lightclient_v5 as LC  # noqa: E402
from attacks_v5 import ForgerV5  # noqa: E402
from chain_v5 import AnvilNode, ChainV5, RegistryV5  # noqa: E402
from frozen_v5 import code_hashes  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402

TTL = 30 * 86400
OKS = (0, 3, 8)


def now(ch):
    return max(int(time.time()), ch.now())


def build_history(ch, R):
    """Honest history; returns (gateways, manifests, honest_ok, honest_rev, record ids, assignment ids)."""
    A = ch.approvers[:2]
    gws = [gateway_key(f"fz{i}") for i in range(4)]
    tG = gateway_key("fz-group")
    m = [manifest_hash({"fz": i}) for i in range(10)]
    honest_ok, honest_rev = set(), set()
    steps = []

    def snap():
        for g in gws:
            for x in m:
                c = R.verify(g, x, now(ch))["code"]
                if c in OKS:
                    honest_ok.add((g.hex(), x.hex()))
                if c == 4:
                    honest_rev.add(x.hex())

    def do(rec, what):
        assert rec["ok"], (what, rec["revert"])
        steps.append(what)
        snap()
    do(R.register(ch.relayer, A, gws[0], 1, m[0], now(ch) + TTL), "g0 v1 m0")
    do(R.register(ch.relayer, A, gws[0], 2, m[1], now(ch) + TTL), "g0 v2 m1")
    do(R.register(ch.relayer, A, gws[1], 1, m[2], now(ch) + TTL, activate=False), "g1 staged m2")
    do(R.activate(ch.relayer, A, gws[1], m[2], 1), "g1 activate m2")
    do(R.register(ch.relayer, A, tG, 3, m[3], now(ch) + TTL), "group v3 m3")
    do(R.assign(ch.relayer, A, tG, [gws[2], gws[3]]), "assign g2,g3 -> group")
    do(R.register(ch.relayer, A, gws[2], 1, m[4], now(ch) + TTL), "g2 own v1 m4 (not active for g2)")
    do(R.register(ch.relayer, A, tG, 4, m[5], now(ch) + TTL), "group v4 m5")
    do(R.revoke(ch.relayer, A, m[1]), "revoke m1")
    do(R.register(ch.relayer, A, gws[0], 3, m[6], now(ch) + TTL), "g0 v3 m6")
    x = sorted(ch.approvers[:3], key=lambda a: int(a.address, 16))[2]
    do(R.suspend(ch.relayer, [a for a in ch.approvers[:3] if a.address != x.address][:2], x.address,
                 ch.approvers[3].address), "suspend one key (epoch 1)")
    B = [a for a in ch.approvers[:4] if a.address != x.address][:2]
    do(R.register(ch.relayer, B, gws[1], 2, m[7], now(ch) + TTL), "g1 v2 m7 (epoch 1)")
    do(R.register(ch.relayer, B, tG, 5, m[8], now(ch) + TTL), "group v5 m8 (epoch 1)")
    return gws, m, honest_ok, honest_rev, steps


def reader_slots(L, gws, m, n_rel, n_asg):
    """Universe of interesting slots (those the reader reads) grouped by role."""
    R, A, S = L.rel, L.auth, L.set
    rel = [L.mslot("releases", i) for i in range(1, n_rel + 1)]
    asg = [L.mslot("assignments", i) for i in range(1, n_asg + 1)]
    auths = [b + R["rel"][0] for b in rel] + [b + R["act"][0] for b in rel] + [b + L.asg["auth"][0] for b in asg] + \
        [L.mslot("revocations", x) + L.rev["auth"][0] for x in m] + \
        [L.mslot("approverSets", e) + S["auth"][0] for e in (1, 2)]
    words = [0] + [L.mslot(lbl, g) for g in gws for lbl in ("trackOf", "assignmentOf", "gwFloor")] + \
        [L.mslot("revokedManifest", x) for x in m] + \
        [b + R[f][0] for b in rel for f in ("track", "manifestHash", "version", "status")] + \
        [a + A[f][0] for a in auths for f in ("epoch", "nonce", "sigs")] + \
        [L.mslot("approverSets", e) + S[f][0] for e in (1, 2) for f in ("k", "approvers", "executableAt", "chainA")]
    return rel, asg, auths, words


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=600)
    ap.add_argument("--seed", type=int, default=5)
    ap.add_argument("--out", default=str(HERE / "runs" / "v5" / "fuzz_reader_v5.json"))
    a = ap.parse_args()
    t0 = time.time()
    node = AnvilNode()
    ch = ChainV5("anvil", n_approvers=4, url=node.url)
    R = RegistryV5(ch)
    R.deploy(ch.approvers[:3], 2, 600, 5, 86400, 3, 86400, 86400, 10)
    gws, m, honest_ok, honest_rev, steps = build_history(ch, R)
    n_rel, n_asg = int(R.view("releaseCount")), int(R.view("assignmentCount"))
    from eth_utils import keccak
    body = {"schema": "p4-trust-anchor/5", "backend": "ledger", "chain_id": ch.chain_id, "registry": R.address,
            "code_keccak": "0x" + keccak(bytes(ch.w3.eth.get_code(R.address))).hex(), "sealers": [],
            "approvers": [x.address for x in ch.approvers[:3]], "k": 2, "checkpoint": None, "issued_at": 0}
    anchor = LC.make_anchor(body, ch.approvers[:2])

    class MemState:                                      # in-memory MAC-state stand-in (restored per case)
        def __init__(self, data):
            self.status, self.data = "ok", json.loads(json.dumps(data))

        def save(self, data, important=True):
            self.data = dict(data)

    def new_reader(state=None):
        return LC.ProofReaderV5(anchor, node.url, mode="dev", confirmations=0, future_tolerance_s=7 * 86400,
                                state=state)
    hist_state, floors = {}, {}
    for g in gws:                                        # history readers: one per gateway, followed the history
        st0 = MemState({})
        rd = new_reader(st0)
        for x in m:
            try:
                rd.verify(g, x)
            except LC.ReadError:
                pass
        rd._persist()
        hist_state[g.hex()] = st0.data
        floors[g.hex()] = rd.floor_version
    F = ForgerV5(ch.w3, R.address)
    L = F.L
    rel, asg, auths, words = reader_slots(L, gws, m, n_rel, n_asg)
    snapbox = [ch.w3.provider.make_request("evm_snapshot", [])["result"]]
    stats = {"cases": 0, "mutated_cases": 0, "answers": 0, "ok_answers": 0, "rejected": 0, "revoked_answers": 0,
             "violations": [], "p4_mismatches": [], "reject_codes": {}}

    op = st.one_of(
        st.tuples(st.just("word"), st.integers(0, len(words) - 1), st.integers(0, 2 ** 256 - 1)),
        st.tuples(st.just("flip"), st.integers(0, len(words) - 1), st.integers(0, 255)),
        st.tuples(st.just("zero"), st.integers(0, len(words) - 1), st.just(0)),
        st.tuples(st.just("copy_auth"), st.integers(0, len(auths) - 1), st.integers(0, len(auths) - 1)),
        st.tuples(st.just("clone_release"), st.integers(0, len(rel) - 1), st.integers(0, len(gws) + 1)),
        st.tuples(st.just("track"), st.integers(0, len(gws) - 1), st.integers(0, len(gws) + 1)),
        st.tuples(st.just("assign_id"), st.integers(0, len(gws) - 1), st.integers(0, n_asg + 3)),
        st.tuples(st.just("epoch"), st.integers(0, 3), st.just(0)),
        st.tuples(st.just("activate"), st.integers(0, len(gws)), st.integers(1, n_rel + 2)),
        st.tuples(st.just("manifest"), st.integers(0, len(rel) - 1), st.integers(0, len(m) - 1)),
        st.tuples(st.just("unrevoke"), st.integers(0, len(m) - 1), st.just(0)),
        st.tuples(st.just("revoke_flag"), st.integers(0, len(m) - 1), st.just(0)),
    )
    tracks = gws + [gateway_key("fz-group"), b"\0" * 32]

    def apply(ops):
        for kind, i, j in ops:
            if kind == "word":
                F.put(words[i], j)
            elif kind == "flip":
                F.put(words[i], F.get(words[i]) ^ (1 << j))
            elif kind == "zero":
                F.put(words[i], 0)
            elif kind == "copy_auth":
                F.copy_auth(auths[i], auths[j])
            elif kind == "clone_release":
                src, dst = rel[i], L.mslot("releases", n_rel + 5)
                for f in ("track", "manifestHash", "version", "status"):
                    F.put(dst + L.rel[f][0], F.get(src + L.rel[f][0]))
                F.copy_auth(src + L.rel["rel"][0], dst + L.rel["rel"][0])
                F.copy_auth(src + L.rel["act"][0], dst + L.rel["act"][0])
                t = tracks[j]
                F.put(dst + L.rel["track"][0], t)
                F.put(L.mslot("activeRelease", t), n_rel + 5)
            elif kind == "track":
                F.put(L.mslot("trackOf", gws[i]), tracks[j])
            elif kind == "assign_id":
                F.put(L.mslot("assignmentOf", gws[i]), j)
            elif kind == "epoch":
                F.set_epoch(i)
            elif kind == "activate":
                F.put(L.mslot("activeRelease", tracks[i]), j)
            elif kind == "manifest":
                F.put(rel[i] + L.rel["manifestHash"][0], m[j])
            elif kind == "unrevoke":
                F.put(L.mslot("revokedManifest", m[i]), 0)
            elif kind == "revoke_flag":
                F.put(L.mslot("revokedManifest", m[i]), 1)
        F.mine()

    def check(ops):
        stats["cases"] += 1
        try:
            if ops:
                stats["mutated_cases"] += 1
                apply(ops)
            for g in gws:
                fresh = new_reader()
                histr = new_reader(MemState(hist_state[g.hex()]))
                for who, rd in (("fresh", fresh), ("history", histr)):
                    for x in m:
                        stats["answers"] += 1
                        try:
                            r = rd.verify(g, x)
                            c = r["code"]
                        except LC.ReadError as ex:
                            stats["rejected"] += 1
                            stats["reject_codes"][ex.code] = stats["reject_codes"].get(ex.code, 0) + 1
                            c = None
                        if not ops:
                            want = R.verify(g, x, now(ch))["code"]
                            if c != want:
                                stats["p4_mismatches"].append({"reader": who, "g": g.hex()[:12], "m": x.hex()[:12],
                                                               "reader_code": c, "contract": want})
                        if c in OKS:
                            stats["ok_answers"] += 1
                            if (g.hex(), x.hex()) not in honest_ok:
                                stats["violations"].append({"P": "P1", "reader": who, "g": g.hex()[:12],
                                                            "m": x.hex()[:12], "code": c, "ops": ops})
                            if who == "history" and c in (0, 8) and r["version"] < floors[g.hex()]:
                                stats["violations"].append({"P": "P2", "g": g.hex()[:12], "m": x.hex()[:12],
                                                            "ops": ops})
                        if c == 4:
                            stats["revoked_answers"] += 1
                            if x.hex() not in honest_rev:
                                stats["violations"].append({"P": "P3", "reader": who, "g": g.hex()[:12],
                                                            "m": x.hex()[:12], "ops": ops})
        finally:
            ch.w3.provider.make_request("evm_revert", [snapbox[0]])          # snapshot ids are single-use
            snapbox[0] = ch.w3.provider.make_request("evm_snapshot", [])["result"]

    @seed(a.seed)
    @settings(max_examples=a.cases, deadline=None, database=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.lists(op, min_size=0, max_size=6))
    def prop(ops):
        check(ops)

    try:
        check([])                                          # P4 on the honest final state, explicitly once
        prop()
    finally:
        node.stop()
    stats["violations"] = stats["violations"][:50]
    out = {"code": code_hashes(), "host": socket.gethostname(), "load": (os.getloadavg() if hasattr(os, "getloadavg")
                                                                       else None),
           "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0)), "seconds": round(time.time() - t0, 1),
           "seed": a.seed, "cases_requested": a.cases, "honest_history": steps, "honest_ok_pairs": len(honest_ok),
           "honest_revoked": len(honest_rev), "history_floors": floors, **stats,
           "n_violations": len(stats["violations"])}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=1, default=str))
    print(json.dumps({k: out[k] for k in ("cases", "mutated_cases", "answers", "ok_answers", "rejected",
                                          "revoked_answers", "n_violations")}), flush=True)


if __name__ == "__main__":
    main()
