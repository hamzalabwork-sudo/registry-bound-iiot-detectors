"""Differential test (round-7 TRIAGE A6, R2 M6): the contract's own verify() (Solidity, eth_call on a local anvil) against
the gateway's Python reader (lightclient_v8.ProofReaderV8 in dev mode, confirmations 0) on generated registry states.

States. A seeded random HONEST history on a fresh ModelRegistryV6 (k = 2 of 3; pool of 4 approver keys): own-track and
group-track releases (version steps 1..3, some with a short expiry), group assignments, revocations of active
manifests, rotations to a random 3-of-4 set, withdrawals (relay stop only) and chain-time warps (so releases EXPIRE).
After the history, MUTATED states: one storage rewrite at a time on an evm_snapshot of the final state (colluding
sealers): version / expiry rewritten, revocation cleared, a superseded release re-activated, releaseOf re-pointed, an
unsigned release forged and activated, trackOf moved to another group, epoch bumped.

Queries. Every gateway (4) x every manifest of the pool (12) x both provisioned track modes (own, group):
  contract:  verify(gw, mh, nowTs, groupMode) at block T = the reader's confirmed block, nowTs = int(reader now_eff)
  reader:    ProofReader.verify(gw, mh) -> code, track, id, version, expires_at, active_id, active_manifest, epoch
MAPPING (field by field, all must be equal): code (0 OK, 1 NO_ACTIVE, 2 MISMATCH, 3 EXPIRED, 4 REVOKED, 5 NOT_ACTIVE;
the reader's code includes the expiry test max(int(now_eff), ts(T)) >= expiresAt, the contract's max(nowTs,
block.timestamp) >= expiresAt), track (bytes32), id, version, expiresAt, activeId, activeManifest, epoch.
Readers. HONEST states: one FOLLOWER reader per (gateway, mode) queried after every action (persisted state, as a
long-running gateway) and one FRESH reader per (gateway, mode) on the final honest state. On an honest state ANY
difference, including a reader refusal, is a MISMATCH. MUTATED states: a fresh reader and a copy of the follower's
persisted state; the reader may refuse (typed ReadError: reader stricter than the contract, expected - the contract
checks no signatures on read), but an ACCEPTED answer that differs from the contract's is a mismatch
("accepted_different").
Gateways 0 and 1 are never assigned (own-track gateways); 2 and 3 may be assigned to a group (then their own-track
releases are refused by the contract and not generated). Both modes are queried for every gateway.
  ANVIL=<anvil> python diff_verify_v8.py --seed 8101 --out <json> [--reader v8|v7] [--steps 20] [--manifests 12]
"""
import argparse
import json
import os
import random
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from eth_utils import keccak  # noqa: E402

import lightclient_v6 as LC6  # noqa: E402
from attacks_v6 import ForgerV6  # noqa: E402
from chain_v6 import AnvilNode, ChainV6, RegistryV6, group_track, own_track  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402

FIELDS = ("code", "track", "id", "version", "expires_at", "active_id", "active_manifest", "epoch")
MODES = {"own": False, "group": True}


class MemState:
    def __init__(self, data=None):
        self.status, self.data, self.writes = ("ok" if data else "missing"), json.loads(json.dumps(data or {})), 0

    def save(self, data, important=True):
        self.data = json.loads(json.dumps(data))
        self.status = "ok"
        self.writes += 1


def reader_class(name):
    if name in ("v8", "auto"):
        try:
            import lightclient_v8 as LC8
            return LC8.ProofReaderV8, "lightclient_v8.ProofReaderV8"
        except ImportError:
            if name == "v8":
                raise
    import lightclient_v7 as LC7
    return LC7.ProofReaderV7, "lightclient_v7.ProofReaderV7"


def norm(x):
    if isinstance(x, (bytes, bytearray)):
        return "0x" + bytes(x).hex()
    return int(x)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--reader", default="auto", choices=["auto", "v8", "v7"])
    ap.add_argument("--steps", type=int, default=20)
    ap.add_argument("--manifests", type=int, default=12)
    ap.add_argument("--mutations", type=int, default=16)
    a = ap.parse_args()
    t0 = time.time()
    out = {"what": "Solidity verify() vs Python reader (TRIAGE A6)", "seed": a.seed, "status": "error",
           "fields": FIELDS, "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    node = None
    try:
        RD, rname = reader_class(a.reader)
        out["reader"] = rname
        node = AnvilNode()
        run(a, RD, node, out)
        out["status"] = "ok"
    except Exception as ex:  # noqa: BLE001
        out["error"] = f"{type(ex).__name__}: {ex} {traceback.format_exc()[-1500:]}"
    finally:
        if node is not None:
            node.stop()
        out["seconds"] = round(time.time() - t0, 1)
        Path(a.out).write_text(json.dumps(out, indent=1, default=str))
    print(json.dumps({k: out.get(k) for k in ("status", "reader", "totals", "by_mode", "mutated", "seconds",
                                               "error")}, default=str))
    return 0 if out["status"] == "ok" else 2


def run(a, RD, node, out):
    rng = random.Random(a.seed)
    ch = ChainV6("anvil", n_approvers=4, url=node.url)
    R = RegistryV6(ch)
    R.deploy(ch.approvers[:3], 2)
    F = ForgerV6(ch.w3, R.address)
    body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": ch.chain_id, "registry": R.address,
            "code_keccak": "0x" + keccak(bytes(ch.w3.eth.get_code(R.address))).hex(), "sealers": [],
            "approvers": [x.address for x in ch.approvers[:3]], "k": 2, "checkpoint": None, "issued_at": 0}
    anchor = LC6.make_anchor(body, ch.approvers[:2])
    keys = sorted(ch.approvers[:4], key=lambda x: int(x.address, 16))
    cur = [x for x in keys if x.address in {y.address for y in ch.approvers[:3]}]
    gws = [gateway_key(f"dv8-{a.seed}-{i}") for i in range(4)]
    groups = [b"grpA".ljust(32, b"\0"), b"grpB".ljust(32, b"\0")]
    ms = [manifest_hash({"dv8": a.seed, "i": i}) for i in range(a.manifests)]

    def new_reader(mode, state=None):
        return RD(anchor, node.url, mode="dev", confirmations=0, future_tolerance_s=60 * 86400, state=state,
                  group_mode=MODES[mode])
    follow = {(i, md): (new_reader(md, st), st) for i in range(4) for md in MODES for st in [MemState()]}
    tot = {"compared": 0, "mismatch": 0, "reader_refused": 0}
    by_mode = {md: dict(tot) for md in MODES}
    codes = {}
    mism, steps = [], []
    mut = {"queries": 0, "same": 0, "reader_refused": 0, "accepted_different": 0, "ops": [], "refusal_codes": {}}

    def contract(g, m, mode, block, now_ts):
        v = R.c.functions.verify(g, m, int(now_ts), MODES[mode]).call(block_identifier=block)
        return dict(zip(FIELDS, [norm(x) for x in v]))

    def query(rd, g, m, mode):
        try:
            r = rd.verify(g, m)
        except LC6.ReadError as ex:
            return None, ex.code, ex.detail
        mine = {f: norm(r[f]) for f in FIELDS}
        return (mine, r["block"], r["now_eff"]), None, None

    def compare_honest(rd, i, mode, step, kind):
        for m in ms:
            got, code, det = query(rd, gws[i], m, mode)
            by_mode[mode]["compared"] += 1
            if got is None:
                by_mode[mode]["reader_refused"] += 1
                by_mode[mode]["mismatch"] += 1
                if len(mism) < 60:
                    mism.append({"step": step, "reader": kind, "g": i, "mode": mode, "m": ms.index(m),
                                 "reader_refused": code, "detail": str(det)[:200]})
                continue
            mine, blk, now_eff = got
            want = contract(gws[i], m, mode, blk, now_eff)
            codes[want["code"]] = codes.get(want["code"], 0) + 1
            if mine != want:
                by_mode[mode]["mismatch"] += 1
                if len(mism) < 60:
                    mism.append({"step": step, "reader": kind, "g": i, "mode": mode, "m": ms.index(m),
                                 "fields": [f for f in FIELDS if mine[f] != want[f]], "reader_answer": mine,
                                 "contract": want})

    def snap(step):
        for (i, mode), (rd, _st) in follow.items():
            compare_honest(rd, i, mode, step, "follower")

    def do(rec, what):
        steps.append(what + ("" if rec["ok"] else f" (reverted: {str(rec.get('revert'))[:60]})"))
        return rec["ok"]

    ver, active, mi, superseded, assigned = {}, {}, 0, [], set()
    for step in range(a.steps):
        kind = rng.choice(["own", "own", "own", "group", "group", "assign", "revoke", "revoke", "rotate", "withdraw",
                           "warp", "warp"])
        signers = rng.sample(cur, 2)
        if kind in ("own", "group") and mi < len(ms):
            if kind == "own":
                g = rng.choice(gws[:2] + [x for x in gws[2:] if x not in assigned])
                track, subj, own = own_track(g), g, True
            else:
                nm = rng.choice(groups)
                track, subj, own = group_track(nm), nm, False
            v = ver.get(track, 0) + rng.randint(1, 3)
            ttl = rng.choice([3600, 30 * 86400, 30 * 86400])
            if do(R.register(ch.relayer, signers, subj, v, ms[mi], R.now() + ttl, own=own),
                  f"{kind} v{v} m{mi} ttl {ttl}"):
                ver[track] = v
                if track in active:
                    superseded.append(track)
                active[track] = ms[mi]
            mi += 1
        elif kind == "assign":
            g = rng.choice(gws[2:])                     # gateways 0, 1 stay own-track gateways (never assigned)
            if do(R.assign(ch.relayer, signers, rng.choice(groups), [g]), f"assign g{gws.index(g)}"):
                assigned.add(g)
        elif kind == "revoke" and active:
            t = rng.choice(sorted(active))
            if do(R.revoke(ch.relayer, signers, active[t]), f"revoke m{ms.index(active[t])}"):
                active.pop(t)
        elif kind == "rotate":
            new = rng.sample(keys, 3)
            if do(R.rotate(ch.relayer, signers, sorted([x.address for x in new], key=lambda x: int(x, 16)), 2),
                  "rotate"):
                cur = sorted(new, key=lambda x: int(x.address, 16))
        elif kind == "withdraw":
            do(R.withdraw(rng.choice(cur), os.urandom(32)), "withdraw (relay stop only)")
        elif kind == "warp":
            dt = rng.choice([1800, 7200, 2 * 86400])
            ch.w3.provider.make_request("evm_increaseTime", [dt])
            F.mine()
            steps.append(f"warp {dt} s")
        else:
            continue
        snap(len(steps) - 1)
    # fresh readers on the final honest state
    for i in range(4):
        for mode in MODES:
            compare_honest(new_reader(mode, None), i, mode, "final", "fresh")
    # ---------------------------------------------------------------- mutated states (one rewrite at a time)
    L = F.L
    final_states = {k: json.loads(json.dumps(st.data)) for k, (rd, st) in follow.items()}
    sid = ch.w3.provider.make_request("evm_snapshot", [])["result"]
    n_rel = int(R.view("releaseCount"))
    tracks = [own_track(g) for g in gws] + [group_track(x) for x in groups]
    for j in range(a.mutations):
        op = rng.choice(["version", "expiry", "unrevoke", "reactivate", "releaseof", "forge", "trackof", "epoch"])
        t = rng.choice(tracks)
        detail = op
        try:
            if op in ("version", "expiry") and n_rel:
                rid = rng.randint(1, n_rel)
                b = L.mslot("releases", rid) + L.rel["version"][0]
                w = F.get(b)
                fld = "version" if op == "version" else "expiresAt"
                off, nb = L.rel[fld][1], 8
                val = (w >> (8 * off)) & ((1 << 64) - 1)
                nv = max(0, val + rng.choice([-2, -1, 1, 2, 86400 * 30]) if op == "expiry" else val + rng.choice(
                    [-1, 1, 5]))
                F.put(b, (w & ~(((1 << 64) - 1) << (8 * off))) | ((nv & ((1 << 64) - 1)) << (8 * off)))
                detail = f"{op} release {rid}: {val} -> {nv}"
            elif op == "unrevoke":
                rv = [m for m in ms if R.view("revokedManifest", m)]
                if not rv:
                    continue
                m = rng.choice(rv)
                F.unrevoke(m)
                detail = f"unrevoke m{ms.index(m)}"
            elif op == "reactivate" and n_rel:
                rid = rng.randint(1, n_rel)
                tr, mh, _v, _e, _s = R.view("getRelease", rid)
                b = L.mslot("releases", rid) + L.rel["status"][0]
                w = F.get(b)
                off = L.rel["status"][1]
                F.put(b, (w & ~(0xFF << (8 * off))) | (1 << (8 * off)))
                F.activate(bytes(tr), rid)
                detail = f"reactivate release {rid}"
            elif op == "releaseof" and n_rel:
                rid = rng.randint(1, n_rel)
                m = rng.choice(ms)
                F.put(L.mslot("releaseOf", t, m), rid)
                detail = f"releaseOf[{tracks.index(t)}][m{ms.index(m)}] = {rid}"
            elif op == "forge":
                rid = n_rel + 1 + j
                m = rng.choice(ms)
                F.release(rid, t, m, ver.get(t, 0) + 1, int(R.now()) + 86400, words=[b"\1" * 32, b"\2" * 32])
                F.activate(t, rid, m)
                detail = f"forge unsigned release {rid} on track {tracks.index(t)} m{ms.index(m)}"
            elif op == "trackof":
                g = rng.choice(gws)
                F.put(L.mslot("trackOf", g), int.from_bytes(group_track(rng.choice(groups)), "big"))
                detail = f"trackOf g{gws.index(g)} rewritten"
            elif op == "epoch":
                s0 = L.base["epoch"][0]
                w = F.get(s0)
                off = L.base["epoch"][1]
                e = (w >> (8 * off)) & ((1 << 64) - 1)
                F.put(s0, (w & ~(((1 << 64) - 1) << (8 * off))) | ((e + 1) << (8 * off)))
                detail = f"epoch {e} -> {e + 1}"
            else:
                continue
            F.mine()
            mut["ops"].append(detail)
            for i in range(4):
                for mode in MODES:
                    for kind, rd in (("fresh", new_reader(mode, None)),
                                     ("follower_copy", new_reader(mode, MemState(final_states[(i, mode)])))):
                        for m in ms:
                            mut["queries"] += 1
                            got, code, _det = query(rd, gws[i], m, mode)
                            if got is None:
                                mut["reader_refused"] += 1
                                mut["refusal_codes"][code] = mut["refusal_codes"].get(code, 0) + 1
                                continue
                            mine, blk, now_eff = got
                            want = contract(gws[i], m, mode, blk, now_eff)
                            if mine == want:
                                mut["same"] += 1
                            else:
                                mut["accepted_different"] += 1
                                if len(mism) < 60:
                                    mism.append({"mutation": detail, "reader": kind, "g": i, "mode": mode,
                                                 "m": ms.index(m), "fields": [f for f in FIELDS if mine[f] != want[f]],
                                                 "reader_answer": mine, "contract": want})
        finally:
            ch.w3.provider.make_request("evm_revert", [sid])
            sid = ch.w3.provider.make_request("evm_snapshot", [])["result"]
    tot = {k: sum(by_mode[md][k] for md in MODES) for k in ("compared", "mismatch", "reader_refused")}
    out.update(totals=tot, by_mode=by_mode, mutated=mut, contract_codes_honest=codes, steps=steps,
               mismatches=mism, n_releases=n_rel)


if __name__ == "__main__":
    sys.exit(main())
