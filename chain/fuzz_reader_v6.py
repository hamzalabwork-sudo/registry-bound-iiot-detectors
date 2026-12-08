"""Adversarial differential fuzzing of the v6 ledger reader (R2 M3, R6 M6): GENERATED honest histories x seeds.

History h (seeded): ModelRegistryV6 on anvil; gateways g0, g1 (OWN mode) and g2, g3 (GROUP mode); a random sequence
of 14 honest actions drawn from: own-track release (g0 / g1), group-track release (groups A / B), assignment / track
move (g2 / g3 -> A / B), revocation of an active manifest, immediate approver rotation (random 3 of the 4 keys, k = 2),
withdraw (relay-stop only), plus SIGNED-BUT-NEVER-RELAYED actions (k-signed releases whose relay deadline lapses)
kept as attack material. Every honest state's contract answer verify(g, m, now, mode) is recorded:
  HONEST_OK  = {(g, m)} answered OK / EXPIRED in some honest state;  HONEST_REV = {m} revoked in some honest state.
Mutations (1..6 per case, hypothesis, fixed seed): random word / bit flip / zero of a slot the reader reads; copy a
REAL signed Auth between records; clone a release to a fresh id and activate it on any track; point trackOf /
assignmentOf anywhere; raise / lower the epoch; swap manifests; revocation flags; forge recordedAt; INSTALL a
signed-but-never-relayed release (with recordedAt <= its deadline).
Readers: FRESH (anchor only) and HISTORY (followed the honest history), each in the gateway's PROVISIONED mode.
Properties:
  P1  OK / EXPIRED for (g, m) => (g, m) in HONEST_OK, EXCEPT the registered limit class L1: a FRESH reader shown a
      k-signed action that the approvers signed but nobody relayed (install_unrelayed) - counted separately;
  P2  HISTORY reader OK => version >= its per-track floor;
  P3  REVOKED for m => m in HONEST_REV;
  P4  no mutation: reader code == contract verify() code.
  ANVIL=<anvil> python fuzz_reader_v6.py --history 1 --seed 5 --cases 150 --out <json>
"""
import argparse
import json
import os
import random
import socket
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from hypothesis import HealthCheck, Phase, given, seed, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

import lightclient_v6 as LC  # noqa: E402
from attacks_v6 import ForgerV6, sign_action  # noqa: E402
from chain_v6 import (K, AnvilNode, ChainV6, RegistryV6, group_track, own_track, payload_release)  # noqa: E402
from frozen_v6 import code_hashes  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402

TTL = 30 * 86400
OKS = (0, 3)
MODES = {0: False, 1: False, 2: True, 3: True}


def now(ch):
    return max(int(time.time()), ch.now())


def build_history(ch, R, hseed):
    rng = random.Random(hseed)
    keys = sorted(ch.approvers[:4], key=lambda a: int(a.address, 16))
    cur = [a for a in keys if a.address in {x.address for x in ch.approvers[:3]}]
    gws = [gateway_key(f"fz6-{hseed}-{i}") for i in range(4)]
    groups = [b"grpA".ljust(32, b"\0"), b"grpB".ljust(32, b"\0")]
    m = [manifest_hash({"fz6": hseed, "i": i}) for i in range(12)]
    honest_ok, honest_rev, steps, unrelayed = set(), set(), [], []
    ver = {}
    active = {}

    def snap():
        for i, g in enumerate(gws):
            for x in m:
                c = R.verify(g, x, now(ch), MODES[i])["code"]
                if c in OKS:
                    honest_ok.add((g.hex(), x.hex()))
                if c == 4:
                    honest_rev.add(x.hex())

    def do(rec, what):
        steps.append(what + ("" if rec["ok"] else f" (reverted: {str(rec.get('revert'))[:40]})"))
        snap()
        return rec["ok"]
    mi = 0
    for step in range(14):
        kind = rng.choice(["own", "own", "group", "group", "assign", "revoke", "rotate", "withdraw", "unrelayed"])
        signers = rng.sample(cur, 2)
        if kind in ("own", "group", "unrelayed") and mi < len(m):
            if kind == "own" or (kind == "unrelayed" and rng.random() < 0.5):
                g = rng.choice(gws[:2])
                track, subj, own = own_track(g), g, True
            else:
                nm = rng.choice(groups)
                track, subj, own = group_track(nm), nm, False
            v = ver.get(track, 0) + rng.randint(1, 3)
            if kind == "unrelayed":
                exp, dl = now(ch) + TTL, now(ch) + 5
                n = R.seq(K["Release"])
                ep = int(R.view("epoch"))
                ph = payload_release(track, v, m[mi], exp)
                unrelayed.append({"track": track, "version": v, "mh": m[mi], "exp": exp, "dl": dl, "nonce": n,
                                  "epoch": ep, "words": sign_action(signers, ch.chain_id, R.address, K["Release"], ph,
                                                                    ep, dl, n)})
                steps.append(f"signed, never relayed: v{v} {m[mi].hex()[:8]}")
                mi += 1
                continue
            if do(R.register(ch.relayer, signers, subj, v, m[mi], now(ch) + TTL, own=own), f"{kind} v{v} m{mi}"):
                ver[track] = v
                active[track] = m[mi]
            mi += 1
        elif kind == "assign":
            g = rng.choice(gws[2:])
            do(R.assign(ch.relayer, signers, rng.choice(groups), [g]), f"assign {gws.index(g)}")
        elif kind == "revoke" and active:
            t = rng.choice(sorted(active))
            if do(R.revoke(ch.relayer, signers, active[t]), f"revoke {active[t].hex()[:8]}"):
                active.pop(t)
        elif kind == "rotate":
            new = rng.sample(keys, 3)
            if do(R.rotate(ch.relayer, signers, sorted([a.address for a in new], key=lambda x: int(x, 16)), 2),
                  "rotate"):
                cur = new
        elif kind == "withdraw":
            d = os.urandom(32)
            do(R.withdraw(rng.choice(cur), d), "withdraw (relay stop only)")
    return gws, m, honest_ok, honest_rev, steps, unrelayed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=150)
    ap.add_argument("--seed", type=int, default=5)
    ap.add_argument("--history", type=int, default=1)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    t0 = time.time()
    node = AnvilNode()
    ch = ChainV6("anvil", n_approvers=4, url=node.url)
    R = RegistryV6(ch)
    R.deploy(ch.approvers[:3], 2)
    gws, m, honest_ok, honest_rev, steps, unrelayed = build_history(ch, R, a.history)
    n_rel, n_asg = int(R.view("releaseCount")), int(R.view("assignmentCount"))
    from eth_utils import keccak
    body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": ch.chain_id, "registry": R.address,
            "code_keccak": "0x" + keccak(bytes(ch.w3.eth.get_code(R.address))).hex(), "sealers": [],
            "approvers": [x.address for x in ch.approvers[:3]], "k": 2, "checkpoint": None, "issued_at": 0}
    anchor = LC.make_anchor(body, ch.approvers[:2])

    class MemState:
        def __init__(self, data):
            self.status, self.data = "ok", json.loads(json.dumps(data))

        def save(self, data, important=True):
            self.data = dict(data)

    def new_reader(i, state=None):
        return LC.ProofReaderV6(anchor, node.url, mode="dev", confirmations=0, future_tolerance_s=7 * 86400,
                                state=state, group_mode=MODES[i])
    hist_state, floors = {}, {}
    for i, g in enumerate(gws):
        st0 = MemState({})
        rd = new_reader(i, st0)
        for x in m:
            try:
                rd.verify(g, x)
            except LC.ReadError:
                pass
        rd._persist()
        hist_state[g.hex()] = st0.data
        floors[g.hex()] = dict(rd.floors)
    F = ForgerV6(ch.w3, R.address)
    L = F.L
    rel = [L.mslot("releases", i) for i in range(1, n_rel + 1)]
    asg = [L.mslot("assignments", i) for i in range(1, n_asg + 1)]
    E = int(R.view("epoch"))
    auths = [b + L.rel["auth"][0] for b in rel] + [b + L.asg["auth"][0] for b in asg] + \
        [L.mslot("revocations", x) + L.rev["auth"][0] for x in m] + \
        [L.mslot("approverSets", e) + L.set["auth"][0] for e in range(1, E + 2)]
    words = [L.base["epoch"][0]] + [L.mslot(lbl, g) for g in gws for lbl in ("trackOf", "assignmentOf")] + \
        [L.mslot("revokedManifest", x) for x in m] + \
        [b + L.rel[f][0] for b in rel for f in ("track", "manifestHash", "version", "status")] + \
        [x + L.auth[f][0] for x in auths for f in ("epoch", "nonce", "sigs")] + \
        [L.mslot("approverSets", e) + L.set[f][0] for e in range(1, E + 2) for f in ("k", "approvers", "hwAction",
                                                                                      "chainA")]
    groups = [b"grpA".ljust(32, b"\0"), b"grpB".ljust(32, b"\0")]
    tracks = [own_track(g) for g in gws] + [group_track(n) for n in groups] + [b"\0" * 32]
    snapbox = [ch.w3.provider.make_request("evm_snapshot", [])["result"]]
    stats = {"cases": 0, "mutated_cases": 0, "answers": 0, "ok_answers": 0, "rejected": 0, "revoked_answers": 0,
             "violations": [], "limit_L1": [], "p4_mismatches": [], "reject_codes": {}}
    op = st.one_of(
        st.tuples(st.just("word"), st.integers(0, len(words) - 1), st.integers(0, 2 ** 256 - 1)),
        st.tuples(st.just("flip"), st.integers(0, len(words) - 1), st.integers(0, 255)),
        st.tuples(st.just("zero"), st.integers(0, len(words) - 1), st.just(0)),
        st.tuples(st.just("copy_auth"), st.integers(0, len(auths) - 1), st.integers(0, len(auths) - 1)),
        st.tuples(st.just("clone_release"), st.integers(0, max(0, len(rel) - 1)), st.integers(0, len(tracks) - 1)),
        st.tuples(st.just("track"), st.integers(0, len(gws) - 1), st.integers(0, len(tracks) - 1)),
        st.tuples(st.just("assign_id"), st.integers(0, len(gws) - 1), st.integers(0, n_asg + 3)),
        st.tuples(st.just("epoch"), st.integers(0, E + 2), st.just(0)),
        st.tuples(st.just("activate"), st.integers(0, len(tracks) - 1), st.integers(1, n_rel + 2)),
        st.tuples(st.just("manifest"), st.integers(0, max(0, len(rel) - 1)), st.integers(0, len(m) - 1)),
        st.tuples(st.just("unrevoke"), st.integers(0, len(m) - 1), st.just(0)),
        st.tuples(st.just("revoke_flag"), st.integers(0, len(m) - 1), st.just(0)),
        st.tuples(st.just("recorded"), st.integers(0, max(0, len(rel) - 1)), st.integers(-7200, 600)),
        st.tuples(st.just("install_unrelayed"), st.integers(0, max(0, len(unrelayed) - 1)), st.just(0)),
    )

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
            elif kind == "clone_release" and rel:
                src, dst = rel[i], L.mslot("releases", n_rel + 5)
                for f in ("track", "manifestHash", "version", "status"):
                    F.put(dst + L.rel[f][0], F.get(src + L.rel[f][0]))
                F.copy_auth(src + L.rel["auth"][0], dst + L.rel["auth"][0])
                F.put(dst + L.rel["track"][0], tracks[j])
                F.put(L.mslot("activeRelease", tracks[j]), n_rel + 5)
            elif kind == "track":
                F.put(L.mslot("trackOf", gws[i]), tracks[j])
            elif kind == "assign_id":
                F.put(L.mslot("assignmentOf", gws[i]), j)
            elif kind == "epoch":
                F.set_epoch(i)
            elif kind == "activate":
                F.put(L.mslot("activeRelease", tracks[i]), j)
            elif kind == "manifest" and rel:
                F.put(rel[i] + L.rel["manifestHash"][0], m[j])
            elif kind == "unrevoke":
                F.put(L.mslot("revokedManifest", m[i]), 0)
            elif kind == "revoke_flag":
                F.put(L.mslot("revokedManifest", m[i]), 1)
            elif kind == "recorded" and rel:
                A = L.auth
                s0 = rel[i] + L.rel["auth"][0] + A["epoch"][0]
                w = F.get(s0)
                rec = L.field(w, A["recordedAt"][1], 8)
                nv = max(0, rec + j)
                F.put(s0, (w & ~(((1 << 64) - 1) << (8 * A["recordedAt"][1]))) | (nv << (8 * A["recordedAt"][1])))
            elif kind == "install_unrelayed" and unrelayed:
                u = unrelayed[i]
                rid = n_rel + 9
                F.release(rid, u["track"], u["mh"], u["version"], u["exp"], words=u["words"], epoch=u["epoch"],
                          deadline=u["dl"], nonce=u["nonce"], recorded=u["dl"] - 1)
                F.activate(u["track"], rid, u["mh"])
        F.mine()

    def check(ops):
        stats["cases"] += 1
        try:
            if ops:
                stats["mutated_cases"] += 1
                apply(ops)
            unrel = any(k == "install_unrelayed" for k, _, _ in ops) and bool(unrelayed)
            for i, g in enumerate(gws):
                fresh = new_reader(i)
                histr = new_reader(i, MemState(hist_state[g.hex()]))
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
                            want = R.verify(g, x, now(ch), MODES[i])["code"]
                            if c != want:
                                stats["p4_mismatches"].append({"reader": who, "g": i, "m": x.hex()[:12],
                                                               "reader_code": c, "contract": want})
                        if c in OKS:
                            stats["ok_answers"] += 1
                            if (g.hex(), x.hex()) not in honest_ok:
                                rec = {"P": "P1", "reader": who, "g": i, "m": x.hex()[:12], "code": c, "ops": ops}
                                in_l1 = unrel and any(u["mh"] == x for u in unrelayed)
                                (stats["limit_L1"] if in_l1 else stats["violations"]).append(rec)
                            if who == "history" and c == 0:
                                fl = floors[g.hex()].get(r["track"].hex(), 0)
                                if r["version"] < fl:
                                    stats["violations"].append({"P": "P2", "g": i, "m": x.hex()[:12], "ops": ops})
                        if c == 4:
                            stats["revoked_answers"] += 1
                            if x.hex() not in honest_rev:
                                stats["violations"].append({"P": "P3", "reader": who, "g": i, "m": x.hex()[:12],
                                                            "ops": ops})
        finally:
            ch.w3.provider.make_request("evm_revert", [snapbox[0]])
            snapbox[0] = ch.w3.provider.make_request("evm_snapshot", [])["result"]

    @seed(a.seed)
    @settings(max_examples=a.cases, deadline=None, database=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.lists(op, min_size=0, max_size=6))
    def prop(ops):
        check(ops)

    try:
        check([])
        prop()
    finally:
        node.stop()
    nv = len(stats["violations"])
    stats["violations"] = stats["violations"][:50]
    stats["limit_L1_count"] = len(stats["limit_L1"])
    stats["limit_L1"] = stats["limit_L1"][:20]
    out = {"code": code_hashes(), "host": socket.gethostname(),
           "load": (os.getloadavg() if hasattr(os, "getloadavg") else None),
           "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t0)), "seconds": round(time.time() - t0, 1),
           "seed": a.seed, "history": a.history, "cases_requested": a.cases, "honest_history": steps,
           "unrelayed_signed": len(unrelayed), "honest_ok_pairs": len(honest_ok), "honest_revoked": len(honest_rev),
           "history_floors": floors, **stats, "n_violations": nv}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=1, default=str))
    print(json.dumps({k: out[k] for k in ("cases", "mutated_cases", "answers", "ok_answers", "rejected",
                                          "revoked_answers", "n_violations", "limit_L1_count")}), flush=True)


if __name__ == "__main__":
    main()
