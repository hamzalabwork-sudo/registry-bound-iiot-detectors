"""v9 differential (round-8 R2 M2 / M3, TRIAGE B10): the contract's verify() (Solidity, eth_call on a local anvil) and the
gateway's Python ledger reader (lightclient_v9.ProofReaderV9, mode "dev", confirmations 0, as in v8) on generated
registry states, with the adversarial half judged by a REFERENCE MODEL of the reader's intended semantics (not by the
contract, which checks no signatures on read).

HONEST STATES (oracle = the contract; any field difference or any reader refusal is a MISMATCH). A seeded random honest
history on a fresh ModelRegistryV6 (k = 2 of 3, pool of 4 approver keys, 4 gateways, 2 groups) BIASED towards serving
states:
  * every track first gets an active 30-day release (own tracks of all 4 gateways, both group tracks); then gateways 2
    and 3 are assigned to the two groups (their own-track releases stay and answer in own mode); later "assign"
    actions may move them (re-assignment history); gateways 0 and 1 are never assigned (own-track gateways);
  * releases (own / group, version step 1..3, TTL 1 h or 30 d; 1 in 5 re-uses a manifest that is active elsewhere)
    are the most frequent action; revocations, rotations, withdrawals and chain warps as in v8 (if the random steps
    revoked nothing, one active manifest is revoked at the end, so every history has a revocation);
  * EXPIRY BOUNDARY probes: a release with expiresAt E = latest block time + 40 s, then blocks mined at exactly E - 1,
    E, E + 1 (evm_setNextBlockTimestamp) and the readers queried at each of them (probes alternate own / group track;
    a group probe targets a group with an assigned gateway, else an own track; at least 2 probes per history);
  * per (gateway, mode) a follower reader is queried after every action on a HOT query set: the manifest active on
    that gateway's track, the three latest releases of the track, a manifest revoked by this action, and 2 random
    others (1 for a pair without a track, which can only answer NO_ACTIVE); fresh readers are queried at every boundary probe (hot set of the probed (gateway, mode) pairs) and on the
    final state (every manifest, every gateway, both modes).
  Reported: the full contract-code distribution (per reader kind), OK and EXPIRED counts and the histogram of
  delta = expiresAt - q (q = max(int(reader now_eff), block time) = the contract's nowTs) over OK / EXPIRED comparisons;
  "boundary hits" = |delta| <= 1.

MUTATED STATES. On an evm_snapshot of the final honest state (head block B0): single-slot and COMPOUND storage rewrites
(a sealer majority writes arbitrary storage; it holds no approver key), one mutation at a time, each followed by one
mined block T. For EVERY query (4 gateways x every manifest x both modes x {fresh, follower}):
  A0 = contract verify at B0 (PRE-mutation) with nowTs = q,  A1 = contract verify at T (mutated) with nowTs = q,
  where q = max(int(now_eff), ts(T)) of the reader's answer (the reader's own expiry test uses the same q).
  invisible  : A1 == A0 (the rewrite did not change the contract's answer)
  visible    : A1 != A0
  classes    : refused (typed ReadError) | pre (answer == A0) | forged (answer == A1 != A0) |
               mixed_pre_code / mixed_forged_code / mixed_other (accepted, equal to neither; by the answer's code)
  reader kinds: fresh = a new reader (no state); follower = a reader restarted from the persisted state of the
               long-running honest follower of that (gateway, mode) (as v8's follower copy).

REFERENCE MODEL (fixed before any registered seed; the oracle on mutated states). Notation: ans = accepted answer,
m = queried manifest, g = gateway; a "genuine" release = a record (track, manifest, version, expiresAt) that a k-signed
release of the honest history created; a "genuine" assignment of g to track t = an honest k-signed assignment record
whose group track is t and whose gateway list contains g. The follower's VERIFIED VIEW is derived from the honest
answers it gave (never from its internals): rev = manifests it answered REVOKED; floor[t] = highest version of the
active record of track t in its answers with code 0/2/3/5 and an active release; asg = highest assignment id in force
at its group-mode answers with code 0/3.
  R0  ANY reader, invisible mutation: ans must equal A0 (refusal allowed).
  R1  ANY reader, ans.code in {0, 3} (the reader claims a verified active release): the record (ans.track, m,
      ans.version, ans.expires_at) must be genuine and, in group mode, the assignment in force in the mutated state
      (assignmentOf[g]) must be a genuine assignment of g to ans.track.            violation V_NONGENUINE_VERIFIED
  R2  ANY reader, ans.code in {2, 5} with an active release: the active record (read at T) must be genuine (the reader
      verifies it: v7 A3).                                                          violation V_NONGENUINE_ACTIVE
  R3  ANY reader, ans.code == 4 while A0.code != 4 (a revocation the honest state does not have).
                                                                                     violation V_FORGED_REVOCATION
  R4  FOLLOWER, A0.code == 4 and m in rev: ans.code must be 4 (v8 monotone revocations).   violation V_FOLLOWER_UNREVOKE
  R5  FORGED SERVE = ans.code == 0 and (A0.code != 0 or (track, version, expiresAt) differ from A0's):
        fresh   : allowed only as LIMIT L_FRESH_ROLLBACK (R1 holds: a genuine, unexpired release / assignment of the
                  history shown to a gateway with no view: superseded release re-activated, revocation flag cleared,
                  assignment rolled back) - the registered fresh-gateway mix-and-match / rollback limit;
        follower: violation V_FOLLOWER_SERVES_REVOKED (m in rev), V_FOLLOWER_BELOW_FLOOR (version < floor[track]),
                  V_FOLLOWER_ASSIGNMENT_ROLLBACK (group, assignment id < asg); otherwise LIMIT L_FOLLOWER_NO_VIEW (the
                  follower never verified anything newer for that track / assignment: it is fresh for that object).
  LIMITS for every other accepted answer that differs from A0 (both reader kinds unless stated):
      L_ID                 ans.code == 0 == A0.code, same signed content (track, version, expiresAt), only the unsigned
                           storage ids (release id / active id) differ (a sealer copied a genuine record to a new slot)
      L_REVOKED_FIELDS     ans.code == 4 == A0.code; the informational fields of a REVOKED answer (track, release id,
                           version, expiry, active release) are read without signature checks (v8 freeze-2 fill)
      L_UNREVOKE_NONSERVING A0.code == 4, ans.code in {1, 2, 3, 5}: fresh reader, or a follower that never verified that
                           revocation (absence of a flag is not provable)
      L_DENY               A0.code == 0, ans.code in {1, 2, 3, 5}: a sealer majority can withhold service (fail-safe)
      L_NONSERVING_INFO    A0.code and ans.code both in {1, 2, 3, 5}: non-serving answers are not authenticated beyond
                           R1/R2 (pointers releaseOf / activeRelease / unsigned record fields of NON-active releases);
                           sub-tag "trackof_R2minor5" when, in group mode, ans.track != A0.track: a rewritten trackOf
                           answered with a non-OK code is returned WITHOUT _check_assignment (R2 minor 5)
  Everything else is a violation (V_OTHER). Oracle: violations = 0 for both kinds; follower forged serves outside
  L_FOLLOWER_NO_VIEW = 0; fresh forged serves only in L_FRESH_ROLLBACK.

MUTATIONS (scheduled round-robin over the shuffled list, so every type is attempted --mutations / 15 times):
  v8 single-slot: version, expiry (release record field), unrevoke (flag cleared), reactivate (random record status ->
  Active + activeRelease), releaseof (pointer), forge (unsigned record + activate), trackof (trackOf only), epoch (+1);
  v9 single-slot: deactivate (activeRelease -> 0);
  v9 COMPOUND: unrevoke_reactivate (flag cleared + record Active + activeRelease back), rollback_superseded (a
  superseded genuine record, unexpired if possible, Active + activeRelease), forge_full (record with COPIED genuine auth
  words + releaseOf + activeRelease + trackOf / assignmentOf of a gateway moved to that track), forge_replay (a genuine
  record incl. its auth copied to a NEW id and activated), assign_rollback (trackOf + assignmentOf back to an older /
  other genuine assignment), trackof_assign (trackOf + assignmentOf to another group's genuine assignment).

  ANVIL=<anvil> python diff_verify_v9.py --seed 9101 --out <json> [--reader v9|v8] [--steps 24] [--manifests 20]
      [--mutations 30]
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
KINDS = ("fresh", "follower")
CLASSES = ("refused", "pre", "forged", "mixed_pre_code", "mixed_forged_code", "mixed_other")
LIMITS = ("L_FRESH_ROLLBACK", "L_FOLLOWER_NO_VIEW", "L_ID", "L_REVOKED_FIELDS", "L_UNREVOKE_NONSERVING", "L_DENY",
          "L_NONSERVING_INFO")
VIOLATIONS = ("V_INVISIBLE_DIFFERENT", "V_NONGENUINE_VERIFIED", "V_NONGENUINE_ACTIVE", "V_FORGED_REVOCATION",
              "V_FOLLOWER_UNREVOKE", "V_FOLLOWER_SERVES_REVOKED", "V_FOLLOWER_BELOW_FLOOR",
              "V_FOLLOWER_ASSIGNMENT_ROLLBACK", "V_OTHER")
MUT_SINGLE = ["version", "expiry", "unrevoke", "reactivate", "releaseof", "forge", "trackof", "epoch", "deactivate"]
MUT_COMPOUND = ["unrevoke_reactivate", "rollback_superseded", "forge_full", "forge_replay", "assign_rollback",
                "trackof_assign"]
ZERO32 = "0x" + "00" * 32


class MemState:
    def __init__(self, data=None):
        self.status, self.data, self.writes = ("ok" if data else "missing"), json.loads(json.dumps(data or {})), 0

    def save(self, data, important=True):
        self.data = json.loads(json.dumps(data))
        self.status = "ok"
        self.writes += 1


def reader_class(name):
    """v9 / v8: the readers under test. mut_nosig / mut_nomono: NEGATIVE CONTROLS of the reference-model oracle,
    deliberately broken subclasses of ProofReaderV9 defined only here (lightclient_v9 is not touched):
      mut_nosig  - record authorisation is not checked (_check_auth: no signatures, counters, epoch rule, recordedAt);
                   development note: removing ONLY the quorum check is not enough to let a forged record through
                   (counter equivocation / epoch digest chain still refuse it: dev seed 9001, 0 violations);
      mut_nomono - a verified revocation is not recorded (v8 A3 monotone rule removed) and the per-track floor /
                   superseded set is not enforced (v7 A3 removed)."""
    if name.startswith("mut_"):
        import lightclient_v9 as LC9

        class MutNoSig(LC9.ProofReaderV9):
            backend = "MUTANT-nosig"

            def _check_auth(self, T, base, kind, ph, what, new_since=None):
                return self._auth_at(T, base)

        class MutNoMono(LC9.ProofReaderV9):
            backend = "MUTANT-nomono"

            def _record_revoked(self, mh, via, ep=None):
                return None

            def _observe_active(self, T, track, aid, rec, acc, other_ts):
                self._check_release(T, aid, rec, acc, other_ts)
                return None
        return {"mut_nosig": (MutNoSig, "NEGATIVE CONTROL: ProofReaderV9 without record authorisation"),
                "mut_nomono": (MutNoMono, "NEGATIVE CONTROL: ProofReaderV9 without monotone revocations / floors")}[name]
    if name == "v8":
        import lightclient_v8 as LC8
        return LC8.ProofReaderV8, "lightclient_v8.ProofReaderV8"
    import lightclient_v9 as LC9
    return LC9.ProofReaderV9, "lightclient_v9.ProofReaderV9"


def norm(x):
    if isinstance(x, (bytes, bytearray)):
        return "0x" + bytes(x).hex()
    return int(x)


def hx(b):
    return "0x" + bytes(b).hex()


def bump(d, *keys, n=1):
    for k in keys[:-1]:
        d = d.setdefault(k, {})
    d[keys[-1]] = d.get(keys[-1], 0) + n


# ====================================================================================================== reference model
def classify(ans, A0, A1):
    if ans is None:
        return "refused"
    if ans == A0:
        return "pre"
    if ans == A1:
        return "forged"
    if ans["code"] == A0["code"]:
        return "mixed_pre_code"
    if ans["code"] == A1["code"]:
        return "mixed_forged_code"
    return "mixed_other"


def reference(kind, mode, g, m, ans, A0, A1, know, ctx):
    """-> (category or None, violation or None, subtag). `ans` is an ACCEPTED answer (dict of FIELDS); `ctx` gives the
    genuine-history predicates and the mutated-state reads (callables)."""
    sub = None
    code = ans["code"]
    if A1 == A0 and ans != A0:
        return None, "V_INVISIBLE_DIFFERENT", None
    # R1 / R2 hold for every accepted answer (also an answer equal to A0: then they hold by construction)
    if ans != A0:
        if code in (0, 3):
            if not ctx["genuine_rel"](ans["track"], m, ans["version"], ans["expires_at"]):
                return None, "V_NONGENUINE_VERIFIED", "release"
            if mode == "group":
                aid = ctx["asg_at_T"](g)
                if not ctx["genuine_asg"](g, aid, ans["track"]):
                    return None, "V_NONGENUINE_VERIFIED", "assignment"
        if code in (2, 5) and ans["active_id"]:
            rec = ctx["rel_at_T"](ans["active_id"])
            if not ctx["genuine_rel"](*rec):
                return None, "V_NONGENUINE_ACTIVE", None
    if ans == A0:
        return None, None, None
    if code == 4 and A0["code"] != 4:
        return None, "V_FORGED_REVOCATION", None
    if kind == "follower" and A0["code"] == 4 and m in know["rev"] and code != 4:
        return None, "V_FOLLOWER_UNREVOKE", None
    same_content = all(ans[f] == A0[f] for f in ("track", "version", "expires_at"))
    if code == 0:
        if A0["code"] == 0 and same_content:
            return "L_ID", None, None
        # forged serve (R1 already checked: genuine record / assignment)
        tags = []
        if ctx["honest_revoked"](m):
            tags.append("unrevoke")
        if mode == "group" and ctx["asg_at_T"](g) != ctx["honest_asg"](g):
            tags.append("reassign")
        if not tags:
            tags.append("rollback")
        sub = "+".join(tags)
        if kind == "fresh":
            return "L_FRESH_ROLLBACK", None, sub
        if m in know["rev"]:
            return None, "V_FOLLOWER_SERVES_REVOKED", sub
        if ans["version"] < know["floor"].get(ans["track"], 0):
            return None, "V_FOLLOWER_BELOW_FLOOR", sub
        if mode == "group" and ctx["asg_at_T"](g) < know["asg"]:
            return None, "V_FOLLOWER_ASSIGNMENT_ROLLBACK", sub
        return "L_FOLLOWER_NO_VIEW", None, sub
    if code == 4:
        return "L_REVOKED_FIELDS", None, None
    if A0["code"] == 4:
        return "L_UNREVOKE_NONSERVING", None, None
    if A0["code"] == 0:
        return "L_DENY", None, None
    if A0["code"] in (1, 2, 3, 5) and code in (1, 2, 3, 5):
        if mode == "group" and ans["track"] != A0["track"]:
            sub = "trackof_R2minor5"
        return "L_NONSERVING_INFO", None, sub
    return None, "V_OTHER", None


# ====================================================================================================== driver
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--reader", default="v9", choices=["v9", "v8", "mut_nosig", "mut_nomono"])
    ap.add_argument("--steps", type=int, default=24)
    ap.add_argument("--manifests", type=int, default=20)
    ap.add_argument("--mutations", type=int, default=30)
    a = ap.parse_args()
    t0 = time.time()
    out = {"what": "v9 differential: Solidity verify() vs Python reader; mutated states judged by the reference model "
                   "(R2 M2/M3, TRIAGE B10)", "seed": a.seed, "status": "error", "fields": FIELDS,
           "settings": {"steps": a.steps, "manifests": a.manifests, "mutations": a.mutations, "reader": a.reader},
           "limits": LIMITS, "violation_kinds": VIOLATIONS, "classes": CLASSES,
           "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    node = None
    try:
        RD, rname = reader_class(a.reader)
        out["reader"] = rname
        node = AnvilNode()
        run(a, RD, node, out)
        out["status"] = "ok"
    except Exception as ex:  # noqa: BLE001
        out["error"] = f"{type(ex).__name__}: {ex} {traceback.format_exc()[-2500:]}"
    finally:
        if node is not None:
            node.stop()
        out["seconds"] = round(time.time() - t0, 1)
        Path(a.out).write_text(json.dumps(out, indent=1, default=str))
    print(json.dumps({k: out.get(k) for k in ("status", "reader", "honest_summary", "mutated_summary", "seconds",
                                               "error")}, default=str))
    return 0 if out["status"] == "ok" else 2


def run(a, RD, node, out):
    rng = random.Random(a.seed)
    ch = ChainV6("anvil", n_approvers=4, url=node.url)
    R = RegistryV6(ch)
    R.deploy(ch.approvers[:3], 2)
    F = ForgerV6(ch.w3, R.address)
    L = F.L
    w3 = ch.w3
    body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": ch.chain_id, "registry": R.address,
            "code_keccak": "0x" + keccak(bytes(w3.eth.get_code(R.address))).hex(), "sealers": [],
            "approvers": [x.address for x in ch.approvers[:3]], "k": 2, "checkpoint": None, "issued_at": 0}
    anchor = LC6.make_anchor(body, ch.approvers[:2])
    keys = sorted(ch.approvers[:4], key=lambda x: int(x.address, 16))
    cur = [x for x in keys if x.address in {y.address for y in ch.approvers[:3]}]
    gws = [gateway_key(f"dv9-{a.seed}-{i}") for i in range(4)]
    groups = [b"grpA".ljust(32, b"\0"), b"grpB".ljust(32, b"\0")]
    ms = [manifest_hash({"dv9": a.seed, "i": i}) for i in range(a.manifests)]
    midx = {m: i for i, m in enumerate(ms)}

    def new_reader(mode, state=None):
        return RD(anchor, node.url, mode="dev", confirmations=0, future_tolerance_s=60 * 86400, state=state,
                  group_mode=MODES[mode])

    def latest_ts():
        return int(w3.eth.get_block("latest")["timestamp"])

    ccache = {}

    def contract(g, m, mode, block, q):
        k = (bytes(g), bytes(m), mode, int(block), int(q))
        if k not in ccache:
            v = R.c.functions.verify(g, m, int(q), MODES[mode]).call(block_identifier=block)
            ccache[k] = dict(zip(FIELDS, [norm(x) for x in v]))
        return dict(ccache[k])

    def query(rd, g, m):
        try:
            r = rd.verify(g, m)
        except LC6.ReadError as ex:
            return None, ex.code
        mine = {f: norm(r[f]) for f in FIELDS}
        q = max(int(r["now_eff"]), int(r["block_ts"]))
        return (mine, r["block"], q), None

    # ---------------------------------------------------------------------------- generator bookkeeping
    rel_log = {}                # rid -> (track hex, mh hex, version, expires)
    asg_log = {}                # aid -> {"track": hex, "gws": [hex]}
    track_hist = {}             # track hex -> [rid ...] in activation order
    active = {}                 # track hex -> (rid, m)
    revoked = {}                # m hex -> step
    assigned = {}               # g index -> aid in force
    ver = {}                    # track hex -> max version
    follow = {(i, md): (new_reader(md, st), st) for i in range(4) for md in MODES for st in [MemState()]}
    know = {(i, md): {"rev": set(), "floor": {}, "asg": 0} for i in range(4) for md in MODES}
    H = {"compared": 0, "mismatch": 0, "reader_refused": 0}
    honest = {"by_mode": {md: dict(H) for md in MODES}, "by_kind": {k: dict(H) for k in KINDS},
              "codes": {}, "codes_by_kind": {k: {} for k in KINDS}, "delta_hist": {k: {} for k in KINDS},
              "boundary_hits": {k: 0 for k in KINDS}, "boundary_hits_by_code": {k: {} for k in KINDS},
              "probes": [], "mismatches": []}
    steps = []

    def track_of_pair(i, mode):
        if mode == "own":
            return hx(own_track(gws[i]))
        aid = assigned.get(i)
        return asg_log[aid]["track"] if aid else None

    def hot(i, mode, extra=()):
        t = track_of_pair(i, mode)
        q = []
        if t is not None:
            if t in active:
                q.append(active[t][1])
            for rid in track_hist.get(t, [])[-3:]:
                q.append(bytes.fromhex(rel_log[rid][1][2:]))
        q += list(extra)
        q += rng.sample(ms, 2 if t is not None else 1)      # pairs without a track only answer NO_ACTIVE
        return list(dict.fromkeys(q))

    def learn(i, mode, m, want, blk):
        """the follower's verified view, from its (honest, == contract) answers"""
        kn = know[(i, mode)]
        c = want["code"]
        if c == 4:
            kn["rev"].add(m)
        if c in (0, 2, 3, 5) and want["active_id"]:
            av = int(R.c.functions.getRelease(want["active_id"]).call(block_identifier=blk)[2])
            t = want["track"]
            kn["floor"][t] = max(kn["floor"].get(t, 0), av)
        if mode == "group" and c in (0, 3):
            aid = int(R.c.functions.assignmentOf(gws[i]).call(block_identifier=blk))
            kn["asg"] = max(kn["asg"], aid)

    def compare_honest(rd, i, mode, qs, step, kind):
        for m in qs:
            got, code = query(rd, gws[i], m)
            for b in (honest["by_mode"][mode], honest["by_kind"][kind]):
                b["compared"] += 1
            if got is None:
                for b in (honest["by_mode"][mode], honest["by_kind"][kind]):
                    b["reader_refused"] += 1
                    b["mismatch"] += 1
                if len(honest["mismatches"]) < 60:
                    honest["mismatches"].append({"step": step, "reader": kind, "g": i, "mode": mode, "m": midx[m],
                                                 "reader_refused": code})
                continue
            mine, blk, q = got
            want = contract(gws[i], m, mode, blk, q)
            c = want["code"]
            bump(honest["codes"], c)
            bump(honest["codes_by_kind"][kind], c)
            if c in (0, 3):
                d = want["expires_at"] - q
                key = str(d) if -3 <= d <= 3 else ("<-3" if d < -3 else ">3")
                bump(honest["delta_hist"][kind], key)
                if abs(d) <= 1:
                    honest["boundary_hits"][kind] += 1
                    bump(honest["boundary_hits_by_code"][kind], c)
            if mine != want:
                for b in (honest["by_mode"][mode], honest["by_kind"][kind]):
                    b["mismatch"] += 1
                if len(honest["mismatches"]) < 60:
                    honest["mismatches"].append({"step": step, "reader": kind, "g": i, "mode": mode, "m": midx[m],
                                                 "fields": [f for f in FIELDS if mine[f] != want[f]],
                                                 "reader_answer": mine, "contract": want})
            elif kind == "follower":
                learn(i, mode, m, want, blk)

    def snap(step, extra=()):
        for (i, mode), (rd, _st) in follow.items():
            compare_honest(rd, i, mode, hot(i, mode, extra), step, "follower")

    def do(rec, what):
        steps.append(what + ("" if rec["ok"] else f" (reverted: {str(rec.get('revert'))[:60]})"))
        return rec["ok"]

    mi = 0

    def next_manifest(track):
        nonlocal mi
        busy = sorted({v[1] for v in active.values()})        # sorted: set order of bytes is hash-randomised
        reuse = [m for m in busy if hx(m) not in revoked and (track not in active or active[track][1] != m)]
        if reuse and rng.random() < 0.2:
            return rng.choice(reuse), True
        while mi < len(ms) and (hx(ms[mi]) in revoked):
            mi += 1
        if mi >= len(ms):
            return None, False
        m = ms[mi]
        mi += 1
        return m, False

    def release(kind, ttl=None, target=None):
        signers = rng.sample(cur, 2)
        if kind == "own":
            free = [j for j in range(4) if j < 2 or j not in assigned]
            j = target if target is not None else rng.choice(free)
            subj, own, track = gws[j], True, own_track(gws[j])
        else:
            nm = target if target is not None else rng.choice(groups)
            subj, own, track = nm, False, group_track(nm)
        th = hx(track)
        m, reused = next_manifest(th)
        if m is None:
            return None
        v = ver.get(th, 0) + rng.randint(1, 3)
        exp = (latest_ts() + ttl) if ttl and ttl < 600 else (R.now() + (ttl or rng.choice([3600, 30 * 86400,
                                                                                           30 * 86400])))
        rec = R.register(ch.relayer, signers, subj, v, m, exp, own=own)
        if do(rec, f"{kind} v{v} m{midx[m]}{' (re-used)' if reused else ''} exp {exp}"):
            rid = int(R.view("releaseCount"))
            ver[th] = v
            rel_log[rid] = (th, hx(m), v, exp)
            track_hist.setdefault(th, []).append(rid)
            active[th] = (rid, m)
            return th, m, exp
        return None

    def assign(j, nm):
        signers = rng.sample(cur, 2)
        if do(R.assign(ch.relayer, signers, nm, [gws[j]]), f"assign g{j} -> {nm[:4].decode()}"):
            aid = int(R.view("assignmentCount"))
            asg_log[aid] = {"track": hx(group_track(nm)), "gws": [hx(gws[j])], "group": nm[:4].decode()}
            assigned[j] = aid
            return True
        return False

    probe_n = [rng.randrange(2)]

    def probe(kind=None):
        """expiry boundary: a release expiring at E, blocks at E-1, E, E+1; followers + fresh readers at each"""
        F.mine()                                 # refresh the latest block time (E is set from it); state unchanged
        if kind is None:                         # probes alternate own / group (random start)
            kind = ("own", "group")[probe_n[0] % 2]
            probe_n[0] += 1
        if kind == "own":
            j = rng.choice([x for x in range(4) if x < 2 or x not in assigned])
            r = release("own", ttl=40, target=j)
            pairs = [(j, "own")]
        else:
            occ = [nm for nm in groups if any(asg_log[aid]["track"] == hx(group_track(nm))
                                              for aid in assigned.values())]
            if not occ:                          # no gateway on any group: probe an own track instead
                return probe("own")
            nm = rng.choice(occ)
            r = release("group", ttl=40, target=nm)
            pairs = [(j, "group") for j in range(4) if assigned.get(j) and
                     asg_log[assigned[j]]["track"] == hx(group_track(nm))]
        if r is None:
            return
        th, m, E = r
        snap(len(steps) - 1, (m,))
        for d in (-1, 0, 1):
            w3.provider.make_request("evm_setNextBlockTimestamp", [E + d])
            F.mine()
            steps.append(f"boundary block at E{d:+d} (E = {E}, {kind})")
            snap(len(steps) - 1, (m,))
            for (j, md) in pairs:
                compare_honest(new_reader(md, None), j, md, hot(j, md, (m,)), len(steps) - 1, "fresh")
        honest["probes"].append({"kind": kind, "E": E, "m": midx[m], "pairs": [f"g{j}/{md}" for j, md in pairs]})

    # ---------------------------------------------------------------------------- honest history
    # serving bias: every track gets an active release first (own tracks of all 4 gateways, both groups), then
    # gateways 2 and 3 are assigned (their own-track releases stay active and answer in own mode)
    for j in range(4):
        release("own", target=j, ttl=30 * 86400)
        snap(len(steps) - 1)
    for nm in groups:
        release("group", target=nm, ttl=30 * 86400)
        snap(len(steps) - 1)
    assign(2, groups[0])
    snap(len(steps) - 1)
    assign(3, groups[1])
    snap(len(steps) - 1)
    for step in range(a.steps):
        kind = rng.choice(["own", "own", "own", "group", "group", "group", "probe", "probe", "assign", "revoke",
                           "rotate", "withdraw", "warp"])
        extra = ()
        if kind in ("own", "group"):
            if release(kind) is None:
                continue
        elif kind == "probe":
            probe()
            continue
        elif kind == "assign":
            j = rng.choice([2, 3])
            if not assign(j, rng.choice(groups)):
                continue
        elif kind == "revoke" and active:
            t = rng.choice(sorted(active))
            m = active[t][1]
            if do(R.revoke(ch.relayer, rng.sample(cur, 2), m), f"revoke m{midx[m]}"):
                revoked[hx(m)] = len(steps) - 1
                for t2 in [t2 for t2, v in active.items() if v[1] == m]:
                    active.pop(t2)
                extra = (m,)
        elif kind == "rotate":
            new = rng.sample(keys, 3)
            if do(R.rotate(ch.relayer, rng.sample(cur, 2), sorted([x.address for x in new], key=lambda x: int(x, 16)),
                           2), "rotate"):
                cur = sorted(new, key=lambda x: int(x.address, 16))
        elif kind == "withdraw":
            do(R.withdraw(rng.choice(cur), os.urandom(32)), "withdraw (relay stop only)")
        elif kind == "warp":
            dt = rng.choice([1800, 7200, 2 * 86400])
            w3.provider.make_request("evm_increaseTime", [dt])
            F.mine()
            steps.append(f"warp {dt} s")
        else:
            continue
        snap(len(steps) - 1, extra)
    while len(honest["probes"]) < 2 and mi < len(ms):    # coverage: at least two expiry-boundary probes
        n0 = len(honest["probes"])
        probe()
        if len(honest["probes"]) == n0:
            break
    if not revoked and active:                   # coverage: at least one revocation in every history
        t = sorted(active)[rng.randrange(len(active))]
        m = active[t][1]
        if do(R.revoke(ch.relayer, rng.sample(cur, 2), m), f"revoke m{midx[m]} (forced: none in the random steps)"):
            revoked[hx(m)] = len(steps) - 1
            for t2 in [t2 for t2, v in active.items() if v[1] == m]:
                active.pop(t2)
            snap(len(steps) - 1, (m,))
    for i in range(4):
        for mode in MODES:
            compare_honest(new_reader(mode, None), i, mode, ms, "final", "fresh")
    hs = {k: sum(honest["by_mode"][md][k] for md in MODES) for k in H}
    honest["totals"] = hs
    out["honest"] = honest
    out["honest_summary"] = {**hs, "codes": honest["codes"], "ok": honest["codes"].get(0, 0),
                             "expired": honest["codes"].get(3, 0), "boundary_hits": honest["boundary_hits"]}
    out["steps"] = steps
    # ---------------------------------------------------------------------------- mutated states
    B0 = w3.eth.block_number
    n_rel = int(R.view("releaseCount"))
    for rid in range(1, n_rel + 1):                          # cross-check the log against the honest records
        tr, mh, v, e, _s = R.c.functions.getRelease(rid).call(block_identifier=B0)
        assert rel_log.get(rid) == (hx(tr), hx(mh), int(v), int(e)), f"release log differs at {rid}"
    genuine_set = set(rel_log.values())
    status0 = {rid: int(R.c.functions.getRelease(rid).call(block_identifier=B0)[4]) for rid in range(1, n_rel + 1)}
    honest_asg = {hx(g): int(R.c.functions.assignmentOf(g).call(block_identifier=B0)) for g in gws}
    final_states = {k: json.loads(json.dumps(st.data)) for k, (rd, st) in follow.items()}
    tracks = [own_track(g) for g in gws] + [group_track(x) for x in groups]
    mut = {"queries": 0, "visible": 0, "invisible": 0, "applied": {}, "skipped": {}, "ops": [],
           "by": {}, "categories": {}, "subtags": {}, "violations": {}, "violation_examples": [],
           "refusal_codes": {}, "accepted_different_v8_metric": 0, "invisible_refused": 0,
           "forged_serve": {k: {} for k in KINDS}, "follower_unrevoke": {"visible": 0, "answered_revoked": 0,
                                                                         "refused": 0, "other": 0},
           "minor5_trackof_nonok": {k: 0 for k in KINDS}, "by_op": {}}
    sched = []
    allops = MUT_SINGLE + MUT_COMPOUND
    while len(sched) < a.mutations:
        blk = list(allops)
        rng.shuffle(blk)
        sched += blk
    sched = sched[:a.mutations]
    # anvil_setStorageAt rewrites the state of the HEAD block in place (development finding, scratchpad probe): the
    # pre-mutation block B0 must not be the head when a mutation is written -> one empty pad block on top of B0; every
    # mutation is written onto the pad's state, mined into T, and reverted (checked by the registry storage root).
    F.mine()
    root0 = w3.eth.get_proof(R.address, [], "latest")["storageHash"]
    sid = w3.provider.make_request("evm_snapshot", [])["result"]
    now0 = latest_ts()

    def rel_word(rid, version=None, expires=None, status=None):
        b = L.mslot("releases", rid) + L.rel["version"][0]
        w = F.get(b)
        for val, fld, nb in ((version, "version", 8), (expires, "expiresAt", 8), (status, "status", 1)):
            if val is None:
                continue
            off = L.rel[fld][1]
            w = (w & ~(((1 << (8 * nb)) - 1) << (8 * off))) | ((val & ((1 << (8 * nb)) - 1)) << (8 * off))
        F.put(b, w)

    def copy_release(src, dst):
        R_ = L.rel
        sb, db = L.mslot("releases", src), L.mslot("releases", dst)
        for f in ("track", "manifestHash", "version"):
            F.put(db + R_[f][0], F.get(sb + R_[f][0]))
        A = L.auth
        sa, da = sb + R_["auth"][0], db + R_["auth"][0]
        F.put(da + A["epoch"][0], F.get(sa + A["epoch"][0]))
        F.copy_auth(sa, da)

    def apply(op, j):
        """-> detail string, or None if not applicable in this state"""
        t = rng.choice(tracks)
        if op in ("version", "expiry"):
            if not n_rel:
                return None
            rid = rng.randint(1, n_rel)
            _t, _m, v, e = rel_log[rid]
            if op == "version":
                nv = max(0, v + rng.choice([-1, 1, 5]))
                rel_word(rid, version=nv)
                return f"version release {rid}: {v} -> {nv}"
            ne = max(0, e + rng.choice([-2, -1, 1, 2, 86400 * 30]))
            rel_word(rid, expires=ne)
            return f"expiry release {rid}: {e} -> {ne}"
        if op == "unrevoke":
            if not revoked:
                return None
            m = rng.choice(sorted(revoked))
            F.unrevoke(bytes.fromhex(m[2:]))
            return f"unrevoke m{midx[bytes.fromhex(m[2:])]}"
        if op == "reactivate":
            if not n_rel:
                return None
            rid = rng.randint(1, n_rel)
            rel_word(rid, status=1)
            F.activate(bytes.fromhex(rel_log[rid][0][2:]), rid)
            return f"reactivate release {rid} (status {status0[rid]} -> Active)"
        if op == "releaseof":
            if not n_rel:
                return None
            rid = rng.randint(1, n_rel)
            m = rng.choice(ms)
            F.put(L.mslot("releaseOf", t, m), rid)
            return f"releaseOf[track {tracks.index(t)}][m{midx[m]}] = {rid}"
        if op == "forge":
            rid = n_rel + 1 + j
            m = rng.choice(ms)
            F.release(rid, t, m, ver.get(hx(t), 0) + 1, now0 + 86400, words=[b"\1" * 32, b"\2" * 32])
            F.activate(t, rid, m)
            return f"forge unsigned release {rid} on track {tracks.index(t)} m{midx[m]}"
        if op == "trackof":
            g = rng.choice(gws)
            F.put(L.mslot("trackOf", g), int.from_bytes(group_track(rng.choice(groups)), "big"))
            return f"trackOf g{gws.index(g)} rewritten (assignmentOf unchanged)"
        if op == "epoch":
            s0, off = L.base["epoch"][0], L.base["epoch"][1]
            w = F.get(s0)
            e = (w >> (8 * off)) & ((1 << 64) - 1)
            F.put(s0, (w & ~(((1 << 64) - 1) << (8 * off))) | ((e + 1) << (8 * off)))
            return f"epoch {e} -> {e + 1}"
        if op == "deactivate":
            act = [x for x in tracks if hx(x) in active]
            if not act:
                return None
            t = rng.choice(act)
            F.put(L.mslot("activeRelease", t), 0)
            return f"deactivate track {tracks.index(t)}"
        if op == "unrevoke_reactivate":
            cand = [rid for rid in range(1, n_rel + 1) if status0[rid] == 3]
            if not cand:
                return None
            unexp = [rid for rid in cand if rel_log[rid][3] > now0 + 60]
            rid = rng.choice(unexp or cand)
            th, mh, _v, _e = rel_log[rid]
            F.unrevoke(bytes.fromhex(mh[2:]))
            rel_word(rid, status=1)
            F.activate(bytes.fromhex(th[2:]), rid, bytes.fromhex(mh[2:]))
            return f"unrevoke m{midx[bytes.fromhex(mh[2:])]} + reactivate its release {rid}"
        if op == "rollback_superseded":
            cand = [rid for rid in range(1, n_rel + 1) if status0[rid] == 2]
            if not cand:
                return None
            unexp = [rid for rid in cand if rel_log[rid][3] > now0 + 60 and rel_log[rid][1] not in revoked]
            rid = rng.choice(unexp or cand)
            rel_word(rid, status=1)
            F.activate(bytes.fromhex(rel_log[rid][0][2:]), rid)
            return f"rollback: superseded release {rid} re-activated{'' if unexp else ' (expired / revoked)'}"
        if op == "forge_full":
            if not n_rel:
                return None
            rid = n_rel + 1 + j
            m = rng.choice(ms)
            g = rng.choice(gws)
            if rng.random() < 0.5:
                nm = rng.choice(groups)
                t = group_track(nm)
                aids = [x for x, v in asg_log.items() if v["track"] == hx(t)]
                F.put(L.mslot("trackOf", g), int.from_bytes(t, "big"))
                if aids:
                    F.put(L.mslot("assignmentOf", g), rng.choice(aids))
                where = f"group {nm[:4].decode()} + trackOf/assignmentOf g{gws.index(g)}"
            else:
                t = own_track(g)
                where = f"own track of g{gws.index(g)}"
            src = rng.randint(1, n_rel)
            F.release(rid, t, m, ver.get(hx(t), 0) + 1, now0 + 86400)
            F.copy_auth(L.mslot("releases", src) + L.rel["auth"][0], L.mslot("releases", rid) + L.rel["auth"][0])
            F.activate(t, rid, m)
            return f"forge_full release {rid} m{midx[m]} with auth copied from {src} on {where}"
        if op == "forge_replay":
            if not n_rel:
                return None
            src = rng.randint(1, n_rel)
            rid = n_rel + 1 + j
            copy_release(src, rid)
            rel_word(rid, status=1)
            th, mh, _v, _e = rel_log[src]
            F.activate(bytes.fromhex(th[2:]), rid, bytes.fromhex(mh[2:]))
            return f"forge_replay: genuine release {src} (status {status0[src]}) copied to new id {rid} + activated"
        if op in ("assign_rollback", "trackof_assign"):
            pairs = []
            for gi, g in enumerate(gws):
                now_aid = honest_asg[hx(g)]
                for aid, v in asg_log.items():
                    if aid == now_aid:
                        continue
                    lists = hx(g) in v["gws"]
                    if (op == "assign_rollback") == lists:
                        pairs.append((gi, aid))
            if not pairs:
                return None
            gi, aid = rng.choice(pairs)
            F.put(L.mslot("trackOf", gws[gi]), int(asg_log[aid]["track"], 16))
            F.put(L.mslot("assignmentOf", gws[gi]), aid)
            return (f"{op}: g{gi} -> assignment {aid} ({asg_log[aid]['group']}, "
                    f"{'lists g' if op == 'assign_rollback' else 'another gateway'}; in force {honest_asg[hx(gws[gi])]})")
        raise ValueError(op)

    for j, op in enumerate(sched):
        T_blk = None
        try:
            detail = apply(op, j)
            if detail is None:
                bump(mut["skipped"], op)
                mut["ops"].append({"op": op, "skipped": True})
                continue
            F.mine()
            T_blk = w3.eth.block_number
            bump(mut["applied"], op)
            mut["ops"].append({"op": op, "detail": detail, "block": T_blk})
            cache = {}

            def asg_at_T(g):
                k = ("asg", hx(g))
                if k not in cache:
                    cache[k] = int(R.c.functions.assignmentOf(bytes(g)).call(block_identifier=T_blk))
                return cache[k]

            def rel_at_T(rid):
                k = ("rel", rid)
                if k not in cache:
                    tr, mh, v, e, _s = R.c.functions.getRelease(rid).call(block_identifier=T_blk)
                    cache[k] = (hx(tr), hx(mh), int(v), int(e))
                return cache[k]

            ctx = {"genuine_rel": lambda tr, mh, v, e: (tr, hx(mh) if isinstance(mh, bytes) else mh, v, e)
                   in genuine_set,
                   "genuine_asg": lambda g, aid, tr: aid in asg_log and hx(g) in asg_log[aid]["gws"]
                   and asg_log[aid]["track"] == tr,
                   "asg_at_T": asg_at_T, "rel_at_T": rel_at_T,
                   "honest_asg": lambda g: honest_asg[hx(g)], "honest_revoked": lambda m: hx(m) in revoked}
            for i in range(4):
                for mode in MODES:
                    for kind in KINDS:
                        rd = new_reader(mode, None) if kind == "fresh" else \
                            new_reader(mode, MemState(final_states[(i, mode)]))
                        kn = know[(i, mode)] if kind == "follower" else {"rev": set(), "floor": {}, "asg": 0}
                        for m in ms:
                            mut["queries"] += 1
                            got, rcode = query(rd, gws[i], m)
                            if got is None:
                                ans, q, blk = None, None, None
                                bump(mut["refusal_codes"], rcode)
                                # the time of a refused read: the mutated block's time (both answers use it)
                                q = int(w3.eth.get_block(T_blk)["timestamp"])
                            else:
                                ans, blk, q = got
                            A1 = contract(gws[i], m, mode, T_blk, q)
                            A0 = contract(gws[i], m, mode, B0, q)
                            vis = "visible" if A1 != A0 else "invisible"
                            mut[vis] += 1
                            cls = classify(ans, A0, A1)
                            bump(mut["by"], kind, mode, vis, cls)
                            bump(mut["by_op"], op, kind, vis, cls)
                            if ans is not None and ans != A1:
                                mut["accepted_different_v8_metric"] += 1
                            if ans is None:
                                if vis == "invisible":
                                    mut["invisible_refused"] += 1
                            if kind == "follower" and A0["code"] == 4 and A1["code"] != 4 and hx(m) in \
                                    {hx(x) for x in kn["rev"]}:
                                fu = mut["follower_unrevoke"]
                                fu["visible"] += 1
                                fu["answered_revoked" if ans is not None and ans["code"] == 4 else
                                   ("refused" if ans is None else "other")] += 1
                            if ans is None:
                                continue
                            cat, viol, sub = reference(kind, mode, gws[i], m, ans, A0, A1,
                                                       {"rev": kn["rev"], "floor": kn["floor"], "asg": kn["asg"]},
                                                       ctx)
                            if cat:
                                bump(mut["categories"], kind, cat)
                                if sub:
                                    bump(mut["subtags"], kind, f"{cat}:{sub}")
                                if cat == "L_NONSERVING_INFO" and sub == "trackof_R2minor5":
                                    mut["minor5_trackof_nonok"][kind] += 1
                                if cat in ("L_FRESH_ROLLBACK", "L_FOLLOWER_NO_VIEW"):
                                    bump(mut["forged_serve"][kind], f"{cat}:{sub}")
                            if viol:
                                bump(mut["violations"], kind, viol)
                                if viol in ("V_FOLLOWER_SERVES_REVOKED", "V_FOLLOWER_BELOW_FLOOR",
                                            "V_FOLLOWER_ASSIGNMENT_ROLLBACK", "V_NONGENUINE_VERIFIED") and \
                                        ans["code"] == 0:
                                    bump(mut["forged_serve"][kind], f"{viol}:{sub}")
                                if len(mut["violation_examples"]) < 60:
                                    mut["violation_examples"].append(
                                        {"op": op, "detail": detail, "kind": kind, "g": i, "mode": mode, "m": midx[m],
                                         "violation": viol, "sub": sub, "class": cls, "reader": ans, "pre": A0,
                                         "mutated": A1, "q": q})
        finally:
            w3.provider.make_request("evm_revert", [sid])
            sid = w3.provider.make_request("evm_snapshot", [])["result"]
            if w3.eth.get_proof(R.address, [], "latest")["storageHash"] != root0:
                raise RuntimeError(f"registry storage not restored after mutation {j} ({op})")
    out["mutated"] = mut
    out["pre_mutation_block"] = B0
    vis_cls = {k: {} for k in KINDS}
    for kind in KINDS:
        for mode in MODES:
            for c, n in mut["by"].get(kind, {}).get(mode, {}).get("visible", {}).items():
                bump(vis_cls[kind], c, n=n)
    out["mutated_summary"] = {
        "queries": mut["queries"], "visible": mut["visible"], "invisible": mut["invisible"],
        "visible_by_class": vis_cls, "violations": mut["violations"], "categories": mut["categories"],
        "forged_serve": mut["forged_serve"], "follower_unrevoke": mut["follower_unrevoke"],
        "minor5_trackof_nonok": mut["minor5_trackof_nonok"], "applied": mut["applied"], "skipped": mut["skipped"],
        "accepted_different_v8_metric": mut["accepted_different_v8_metric"]}
    out["n_releases"], out["n_assignments"], out["revoked"] = n_rel, len(asg_log), len(revoked)
    out["follower_view"] = {f"g{i}/{md}": {"rev": len(know[(i, md)]["rev"]), "floors": len(know[(i, md)]["floor"]),
                                           "asg": know[(i, md)]["asg"]} for (i, md) in know}


if __name__ == "__main__":
    sys.exit(main())
