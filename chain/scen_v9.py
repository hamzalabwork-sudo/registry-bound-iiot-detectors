"""Scenario helpers of the v9 campaign (harness helper; used by tests/test_regression_v9.py and harness_v9k.py).

Synthetic clique chains (attacks_v4.seal_block / clique_chain, test keys) served by attacks_v4.FakeRpc, readers v8 / v9:
  forge_sweep   A1: can q colluding sealers (any coalition of size q, any valid sealing order, any fork length from
                c_r + 1 to c_r + floor(N/2) + 1, forged state root in the first forked block) make the reader confirm a
                forged state root? (c_r = the reader's effective confirmations; tip mode, honest chain of 120 blocks)
  deep_fork     A2: R6's scenario (confirm 47 on A; B forks at 44; B served at head 51, then 79)
  offline_fork  A2: the reader confirms 47 on A, is offline, then B (fork at 44) is served directly at head 79
  drip_ledger   A3: wall clock far behind, genuine headers drip-fed slower than the chain makes them
TUF:
  drip_tuf      A3: genuine timestamp versions drip-fed slower than issued, wall clock behind
No network, no keys outside the process.
"""
import itertools
import json
import time
from pathlib import Path

from eth_account import Account
from eth_utils import keccak

HERE = Path(__file__).resolve().parent
FORGED = keccak(b"FORGED-v9")


def synth(n, tag="v9"):
    S = sorted([Account.from_key(keccak(f"{tag}-sealer-{i}".encode())) for i in range(n)],
               key=lambda a: int(a.address, 16))
    appr = [Account.from_key(keccak(f"{tag}-appr-{i}".encode())) for i in range(3)]
    return S, appr


def anchor(S, appr, ck, confirmations=None, chain_id=77):
    import lightclient_v6 as L6
    art = json.loads((HERE / "ModelRegistryV6.json").read_text())
    body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": chain_id, "registry": "0x" + "11" * 20,
            "code_keccak": art["runtime_code_keccak"], "sealers": [a.address for a in S],
            "approvers": [a.address for a in appr], "k": 2,
            "checkpoint": {"number": int(ck["number"], 16), "hash": ck["hash"], "timestamp": int(ck["timestamp"], 16)},
            "issued_at": 0}
    if confirmations is not None:
        body["confirmations"] = confirmations
    return L6.make_anchor(body, appr[:2])


def reader(impl, anc, chain, **kw):
    from attacks_v4 import FakeRpc
    import lightclient_v8 as L8
    import lightclient_v9 as L9
    cls = L9.ProofReaderV9 if impl == "v9" else L8.ProofReaderV8
    r = cls(anc, "http://127.0.0.1:1", mode="clique", confirmations=kw.pop("confirmations", 2), **kw)
    r.rpc = FakeRpc(chain)
    return r


def sync(r):
    import lightclient_v6 as L6
    try:
        T = r.sync()
        return {"outcome": "accepted", "T": T.number, "root": T.state_root.hex()}
    except L6.ReadError as ex:
        return {"outcome": "refused", "code": ex.code, "detail": ex.detail[:160]}


def _orders(S, coalition, honest_tail, L, lim):
    """Valid sealing orders (recency) of L fork blocks by the coalition after the honest tail; yields lists."""
    def rec(prefix):
        if len(prefix) == L:
            yield list(prefix)
            return
        recent = (honest_tail + [a.address for a in prefix])[-lim:] if lim else []
        for a in coalition:
            if a.address not in recent:
                prefix.append(a)
                yield from rec(prefix)
                prefix.pop()
    yield from rec([])


def forge_sweep(impl, N, q, tag="v9", blocks=120, max_orders=2):
    """-> {"forged_accepted": bool, "attempts": n, "coalitions": n, "valid_forks": n, "codes": {...}}."""
    from attacks_v4 import clique_chain, seal_block
    S, appr = synth(N, tag)
    t0 = int(time.time()) - 3000
    ch = clique_chain(S, blocks, t0, epoch_len=30000)
    anc = anchor(S, appr, ch[10])
    probe = reader(impl, anc, ch)
    c_r = probe.c
    lim = N // 2
    out = {"N": N, "q": q, "impl": impl, "c_reader": c_r, "forged_accepted": False, "attempts": 0, "coalitions": 0,
           "valid_forks": 0, "codes": {}}
    for coal in itertools.combinations(S, q):
        out["coalitions"] += 1
        for L in range(c_r + 1, c_r + lim + 2):
            start = blocks - L
            tail = [S[i % N].address for i in range(max(0, start - lim), start)]
            for k, order in enumerate(_orders(S, list(coal), tail, L, lim)):
                if k >= max_orders:
                    break
                out["valid_forks"] += 1
                fk = list(ch[:start])
                for i, n in enumerate(range(start, blocks)):
                    sr = FORGED if i == 0 else keccak(f"{tag}-f{n}".encode())
                    fk.append(seal_block(S, bytes.fromhex(fk[-1]["hash"][2:]), n, order[i], sr, t0 + n))
                r = reader(impl, anc, fk)
                o = sync(r)
                out["attempts"] += 1
                key = o.get("code") or ("forged" if o.get("root") == FORGED.hex() else "honest_T")
                out["codes"][key] = out["codes"].get(key, 0) + 1
                if o["outcome"] == "accepted" and o["root"] == FORGED.hex():
                    out["forged_accepted"] = True
                    out["example"] = {"L": L, "coalition": [a.address for a in coal], "T": o["T"]}
                    return out
    return out


def _branch_b(S, base, start, end, t0, tag="B"):
    from attacks_v4 import seal_block
    B = list(base[:start])
    for n in range(start, end):
        B.append(seal_block(S, bytes.fromhex(B[-1]["hash"][2:]), n, S[n % len(S)], keccak(f"{tag}{n}".encode()),
                            t0 + n))
    return B


def deep_fork(impl, tag="v9df"):
    """R6 M2 scenario. -> dict of outcomes (gap 4, gap 32) + evidence summary."""
    from attacks_v4 import FakeRpc, clique_chain
    S, appr = synth(4, tag)
    t0 = int(time.time()) - 2000
    ch = clique_chain(S, 60, t0, epoch_len=30000)
    anc = anchor(S, appr, ch[10])
    r = reader(impl, anc, ch[:40])
    r.tip_threshold = 16
    a0 = sync(r)
    r.rpc = FakeRpc(ch[:50])
    a1 = sync(r)
    B = _branch_b(S, ch, 44, 52, t0)
    r.rpc = FakeRpc(B)
    g4 = sync(r)
    B = _branch_b(S, ch, 44, 80, t0)
    r.rpc = FakeRpc(B)
    g32 = sync(r)
    ev = getattr(r, "evidence_out", lambda: None)()
    return {"initial": a0, "linked": a1, "gap4": g4, "gap32": g32, "latched": getattr(r, "fork_latch", None) is not None,
            "evidence": ev, "reader": r, "S": S, "appr": appr, "anchor": anc, "B": B, "A": ch}


def offline_fork(impl, tag="v9of", descent_link_max=None, splice=False):
    """Reader confirms 47 on A, then (offline) B forked at 44 is served directly at head 79 (tip mode).
    splice: the node serves A's genuine headers up to 47 and B above (a lying node)."""
    from attacks_v4 import FakeRpc, clique_chain
    S, appr = synth(4, tag)
    t0 = int(time.time()) - 2000
    ch = clique_chain(S, 60, t0, epoch_len=30000)
    anc = anchor(S, appr, ch[10])
    kw = {} if descent_link_max is None or impl != "v9" else {"descent_link_max": descent_link_max}
    r = reader(impl, anc, ch[:40], **kw)
    sync(r)
    r.rpc = FakeRpc(ch[:50])
    first = sync(r)
    B = _branch_b(S, ch, 44, 80, t0)
    if splice:
        B = list(ch[:48]) + B[48:]                    # genuine A up to 47 (incl. the checkpoint), B above
    r.rpc = FakeRpc(B)
    o = sync(r)
    return {"confirmed": first, "outcome": o, "latched": getattr(r, "fork_latch", None) is not None, "reader": r}


def honest_gap(impl, tag="v9hg", gap_to=79, descent_link_max=None):
    from attacks_v4 import FakeRpc, clique_chain
    S, appr = synth(4, tag)
    t0 = int(time.time()) - 2000
    ch = clique_chain(S, 90, t0, epoch_len=30000)
    anc = anchor(S, appr, ch[10])
    kw = {} if descent_link_max is None or impl != "v9" else {"descent_link_max": descent_link_max}
    r = reader(impl, anc, ch[:40], **kw)
    sync(r)
    r.rpc = FakeRpc(ch[:gap_to + 1])
    o = sync(r)
    return {"outcome": o, "linked": getattr(r, "descent_linked", None), "unproven": getattr(r, "descent_unproven", None)}


def drip_ledger(impl, steps=6, step_s=2.0, tag="v9drip"):
    """Chain 1 block/s up to now; wall clock ~570 s behind (fixed); the node drips ONE new genuine header per step.
    -> list of gateway-visible ages (now_eff - T.ts) and the real lag of the view."""
    from attacks_v4 import FakeRpc, clique_chain
    S, appr = synth(4, tag)
    real = int(time.time())
    t0 = real - 600
    ch = clique_chain(S, 600, t0, epoch_len=30000)
    anc = anchor(S, appr, ch[10])
    WALL = [t0 + 30]
    r = reader(impl, anc, ch[:31], wall=lambda: WALL[0])
    n, ages, lags = 30, [], []
    for _ in range(steps):
        r.rpc = FakeRpc(ch[:n + 1])
        T = r.sync()
        ages.append(round(r.now() - T.ts, 3))
        lags.append(round(time.time() - T.ts, 1))
        time.sleep(step_s)
        n += 1
    return {"ages": ages, "real_lag": lags}


def drip_tuf(impl, root, steps=6, step_s=2.0, ts_expiry_s=30):
    """TUF: genuine timestamp versions (issued = T0 + i, 1 per signed second) served ONE per step (step_s real
    seconds); wall clock fixed at T0 (behind). -> ages (now - issued) and the outcome of each read."""
    import tuf_v6 as T6
    import tuf_v8 as T8
    import tuf_v9 as T9
    T0 = int(time.time()) - 600
    CLK = [float(T0)]
    adm = T6.AdminV6(Path(root) / "repo", mode="inproc", clock=lambda: CLK[0], ts_expiry_s=ts_expiry_s).setup()
    gw = keccak(b"drip-tuf")
    adm.release(T6.own_track_id(gw), 1, "aa" * 32, T0 + 86400)
    anchor = adm.anchor("http://x/metadata/")
    snaps = []
    for i in range(1, steps + 2):
        CLK[0] = float(T0 + i)
        adm.server.heartbeat(force=True)
        snaps.append(dict(adm.server.store))
    cur = [0]
    fetch = T6.MemFetcher(lambda name: snaps[cur[0]].get(name))
    cls = T9.TufReaderV9 if impl == "v9" else T8.TufReaderV8
    rd = cls(anchor, "http://x/metadata/", Path(root) / f"md_{impl}", fetcher=fetch, wall=lambda: float(T0),
             persist_min_s=0.0)
    ages, outs = [], []
    for i in range(steps):
        cur[0] = i
        try:
            o = rd.verify(gw, bytes.fromhex("aa" * 32))
            outs.append(o["code"])
            ages.append(round(o["now_eff"] - o["block_ts"], 3))
        except T6.ReadErrorT as ex:
            outs.append(ex.code)
            ages.append(round(rd.now() - (T0 + i + 1), 3))
        time.sleep(step_s)
    return {"ages": ages, "outcomes": outs}
