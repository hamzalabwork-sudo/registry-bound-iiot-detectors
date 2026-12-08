"""v9 harness, desktop (registered cells of the round-8 targeted fix round; oracles in runs/v9/EXPECTED_V9.json).
  ANVIL=<anvil> python harness_v9k.py --part K|T|A|R
Parts:
  K  ledger reader (synthetic clique chains, scen_v9): A1 forging-bound sweep N in {4,5,6,7} with every coalition of
     the largest sub-majority size and of majority size, every valid sealing order (up to 2 per length) and every fork
     length c_r+1 .. c_r+floor(N/2)+1 (v9; v8 contrasts); anchor rule; A2 deep fork / offline fork / evidence / invalid
     evidence / re-anchor / honest long gap / above-descent-bound cases; A3 drip of genuine headers (wall clock behind);
     A4 expired / withdrawn pushed revocations (anvil: on-chain withdrawal) and stale carried rotations.
  T  TUF reader: A3 drip of genuine timestamp versions (age, expiry); A4 expired / withdrawn (superseded) pushed
     revocations metadata.
  A  gateway level: A2 fork evidence -> signed alert + gossip -> a peer verifies and latches (in-process supervisor);
     revocation-to-refusal latency of launched v9 gateways on both backends (R2 M3), push-path latency (descriptive).
  R  R4 M1: the v6 / v7 / v8 reader test suites (suites_v9.py: the suite's own reader generation rebound to v9) and
     the reader fuzzers (fuzz_reader_v7, fuzz_lyingnode_v7, fuzz_tuf_v6) on NEW seeds against the v9 readers.
"""
import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tests"))
import numpy as np  # noqa: E402
from eth_account import Account  # noqa: E402
from eth_utils import keccak  # noqa: E402

import harness_v9_common as H  # noqa: E402
import scen_v9 as S  # noqa: E402

REPS = [1, 2, 3, 4, 5]
SMOKE = bool(os.environ.get("P4_SMOKE"))
if SMOKE:
    REPS = [1]
TAGS = "r9reg"                       # registered key-tag prefix (development used other tags)


def kn(rows, cell, results, want):
    k = sum(1 for r in results if r == want)
    other = next((r for r in results if r != want), want)
    rows.add(cell, want if k == len(results) else other, k_of_n=[k, len(results)])


def rep_cell(rows, cell, fn, want):
    """Run fn(i) for every repetition (-> (category, extra dict)); aggregate as k-of-n."""
    cats = []
    for i in REPS:
        try:
            cat, extra = fn(i)
        except Exception as ex:  # noqa: BLE001
            import traceback
            cat, extra = "error", {"error": f"{type(ex).__name__}: {ex} {traceback.format_exc()[-700:]}"}
        cats.append(cat)
        rows.rep(cell, i, cat, **{k: v for k, v in extra.items() if k != "reader"})
    kn(rows, cell, cats, want)
    return cats


# ============================================================================ part K
def part_k(rows):
    import lightclient_v6 as L6
    # ---- A1 sweep
    for N in (4, 5, 6, 7):
        sub, maj = N // 2, N // 2 + 1
        for impl, q, cell, want in (("v9", sub, f"K9_A1_N{N}_submajority_v9", "forged_never_accepted"),
                                    ("v9", maj, f"K9_A1_N{N}_majority_v9_limit", "forged_accepted"),
                                    ("v8", sub, f"K9_A1_N{N}_submajority_v8", "forged_accepted" if N >= 6
                                     else "forged_never_accepted")):
            def fn(i, impl=impl, q=q, N=N):
                o = S.forge_sweep(impl, N, q, tag=f"{TAGS}-{N}-{q}-{i}")
                return ("forged_accepted" if o["forged_accepted"] else "forged_never_accepted"), \
                    {k: o[k] for k in ("c_reader", "attempts", "coalitions", "valid_forks", "codes")}
            rep_cell(rows, cell, fn, want)
    # ---- A1 anchor rule
    from attacks_v4 import clique_chain
    for impl, cell, want in (("v9", "K9_A1_anchor_signed_c_below_floor_v9", "refused"),
                             ("v8", "K9_A1_anchor_signed_c_below_floor_v8", "accepted")):
        def fn(i, impl=impl):
            Sx, appr = S.synth(6, f"{TAGS}-anc-{i}")
            ch = clique_chain(Sx, 20, int(time.time()) - 500, epoch_len=30000)
            try:
                S.reader(impl, S.anchor(Sx, appr, ch[10], confirmations=2), ch)
                return "accepted", {}
            except L6.ReadError as ex:
                return "refused", {"code": ex.code}
        rep_cell(rows, cell, fn, want)
    effs = []
    for n in (4, 5, 6, 7):
        Sx, appr = S.synth(n, f"{TAGS}-ceff-{n}")
        ch = clique_chain(Sx, 20, int(time.time()) - 500, epoch_len=30000)
        effs.append(S.reader("v9", S.anchor(Sx, appr, ch[10]), ch).c)
    rows.add("K9_A1_c_eff_N4_5_6_7", ",".join(map(str, effs)))

    # ---- A2
    def deep(i, impl):
        d = S.deep_fork(impl, tag=f"{TAGS}-df-{i}")
        g = d["gap32"]
        return (g.get("code") or g["outcome"]), {"gap4": d["gap4"].get("code") or d["gap4"]["outcome"],
                                                 "latched": d["latched"]}
    rep_cell(rows, "K9_A2_deep_fork_gap32_v9", lambda i: deep(i, "v9"), "FORK_LATCHED")
    rep_cell(rows, "K9_A2_deep_fork_gap32_v8", lambda i: deep(i, "v8"), "accepted")

    def evid(i):
        d = S.deep_fork("v9", tag=f"{TAGS}-ev-{i}")
        ev = d["evidence"]
        peer = S.reader("v9", d["anchor"], d["A"][:50])
        S.sync(peer)
        peer.accept_external(json.loads(json.dumps(ev)))
        ok = peer.fork_latch is not None and S.sync(peer).get("code") == "FORK_LATCHED"
        return ("verified_by_peer_and_latched" if ok else "not_latched"), {
            "ours": len(ev["ours"]), "theirs": len(ev["theirs"]), "bytes": len(json.dumps(ev))}
    rep_cell(rows, "K9_A2_evidence_verified_by_peer", evid, "verified_by_peer_and_latched")

    def offl(i, impl):
        o = S.offline_fork(impl, tag=f"{TAGS}-of-{i}")
        oc = o["outcome"]
        return ("refused_latched" if oc["outcome"] == "refused" and o["latched"] else
                (oc["outcome"] if oc["outcome"] == "accepted" else f"refused_{oc.get('code')}_unlatched")), \
            {"code": oc.get("code")}
    rep_cell(rows, "K9_A2_offline_fork_tip_descent_v9", lambda i: offl(i, "v9"), "refused_latched")
    rep_cell(rows, "K9_A2_offline_fork_tip_descent_v8", lambda i: offl(i, "v8"), "accepted")

    def badev(i):
        import lightclient_v9 as L9
        import rlp
        from lightclient_v4 import header_fields
        d = S.deep_fork("v9", tag=f"{TAGS}-bad-{i}")
        ev = d["evidence"]
        peer = S.reader("v9", d["anchor"], d["A"][:50])
        blk = L9.hdr_from_rlp(ev["theirs"][1])
        blk["extraData"] = blk["extraData"][:-130] + "00" * 65
        bad = [dict(ev, theirs=list(ev["ours"])), dict(ev, theirs=ev["theirs"][:1]),
               dict(ev, theirs=[ev["theirs"][0], ev["theirs"][2], ev["theirs"][1]]), dict(ev, chain_id=78),
               dict(ev, theirs=[ev["theirs"][0], rlp.encode(header_fields(blk)).hex(), ev["theirs"][2]])]
        refused = 0
        for b in bad:
            try:
                peer.accept_external(b)
            except L6.ReadError:
                refused += 1
        ok = refused == len(bad) and peer.fork_latch is None and S.sync(peer)["outcome"] == "accepted"
        return ("all_refused_not_latched" if ok else f"refused {refused}/{len(bad)} latched "
                f"{peer.fork_latch is not None}"), {}
    rep_cell(rows, "K9_A2_invalid_evidence_never_latches", badev, "all_refused_not_latched")

    def rean(i):
        import lightclient_v7 as L7
        d = S.deep_fork("v9", tag=f"{TAGS}-re-{i}")
        r, B = d["reader"], d["B"]
        cp = B[70]
        body = {"schema": L7.REANCHOR_SCHEMA_V7, "registry": "0x" + "11" * 20, "chain_id": 77, "epoch": 0, "seq": 1,
                "sealers": [a.address for a in d["S"]],
                "checkpoint": {"number": 70, "hash": cp["hash"], "timestamp": int(cp["timestamp"], 16)},
                "issued_at": int(time.time())}
        r.reanchor(L7.make_reanchor_v7(body, d["appr"][:2]))
        o = S.sync(r)
        return (o["outcome"] if r.fork_latch is None else "still_latched"), {}
    rep_cell(rows, "K9_A2_reanchor_clears_latch_control", rean, "accepted")

    def hg(i):
        o = S.honest_gap("v9", tag=f"{TAGS}-hg-{i}")
        return ("accepted_linked" if o["outcome"]["outcome"] == "accepted" and o["unproven"] == 0
                else str(o["outcome"].get("code"))), {}
    rep_cell(rows, "K9_A2_honest_long_gap_control", hg, "accepted_linked")

    def above(i, splice):
        o = S.offline_fork("v9", tag=f"{TAGS}-ab{int(splice)}-{i}", descent_link_max=8, splice=splice)
        oc = o["outcome"]
        return (oc["outcome"] if oc["outcome"] == "accepted" else "refused"), {"code": oc.get("code"),
                                                                                "latched": o["latched"]}
    rep_cell(rows, "K9_A2_above_descent_bound_consistent_branch_refused", lambda i: above(i, False), "refused")
    rep_cell(rows, "K9_A2_above_descent_bound_splicing_node_limit", lambda i: above(i, True), "accepted")

    # ---- A3 drip (8 steps of 3 s; chain 1 block/s; one new genuine header per step; A_max 10 s)
    for impl, cell, want in (("v9", "K9_A3_drip_ledger_v9", "age_exceeds_A_max"),
                             ("v8", "K9_A3_drip_ledger_v8", "age_stays_below_3s")):
        finals = []

        def fn(i, impl=impl, finals=finals):
            o = S.drip_ledger(impl, steps=8, step_s=3.0, tag=f"{TAGS}-drip-{i}")
            finals.append(o["ages"][-1])
            if impl == "v9":
                return ("age_exceeds_A_max" if o["ages"][-1] > 10.0 else "age_not_exceeding"), o
            return ("age_stays_below_3s" if max(o["ages"]) < 3.0 else "age_grew"), o
        rep_cell(rows, cell, fn, want)
        if impl == "v9":
            rows.add("K9_A3_drip_ledger_v9_final_age_median_s", "measured", value=H.stats(finals).get("median"),
                     stats=H.stats(finals))

    # ---- A4 ledger push deadlines (synthetic reader; signatures over the anchored registry)
    import test_regression_v9 as TR
    for impl, cell, want in (("v9", "K9_A4_expired_push_v9", "refused"), ("v8", "K9_A4_expired_push_v8", "accepted")):
        def fn(i, impl=impl):
            r, appr = TR._push_reader(impl, f"{TAGS}-exp-{i}")
            try:
                r.accept_external(TR._rev(appr[:2], bytes([i]) * 32, int(time.time()) - 60))
                return "accepted", {}
            except L6.ReadError as ex:
                return "refused", {"code": ex.code}
        rep_cell(rows, cell, fn, want)

    def unexp(i):
        r, appr = TR._push_reader("v9", f"{TAGS}-unexp-{i}")
        return r.accept_external(TR._rev(appr[:2], bytes([i]) * 32, int(time.time()) + 600))[0] + "_accepted", {}
    rep_cell(rows, "K9_A4_unexpired_push_control", unexp, "revocation_accepted")
    for impl, cell, want in (("v9", "K9_A4_stale_carried_rotation_v9", "refused"),
                             ("v8", "K9_A4_stale_carried_rotation_v8", "accepted")):
        def fn(i, impl=impl):
            r, appr = TR._push_reader(impl, f"{TAGS}-rot-{i}")
            new = [Account.from_key(keccak(f"{TAGS}-rot-{i}-new-{j}".encode())) for j in range(3)]
            msg = dict(TR._rev(new[:2], b"\7" * 32, int(time.time()) + 600, epoch=1),
                       rotations=[TR._rot(appr, new, int(r.ckpt_ts) - 100)])
            try:
                r.accept_external(msg)
                return "accepted", {}
            except L6.ReadError as ex:
                return "refused", {"code": ex.code}
        rep_cell(rows, cell, fn, want)
    # ---- A4 on anvil: k-signed revocation WITHDRAWN on chain by its signers, then pushed (before / after deadline)
    for impl, expired, cell, want in (("v9", True, "K9_A4_withdrawn_expired_push_v9", "refused"),
                                      ("v8", True, "K9_A4_withdrawn_expired_push_v8", "accepted"),
                                      ("v9", False, "K9_A4_withdrawn_unexpired_push_v9_limit", "accepted")):
        def fn(i, impl=impl, expired=expired):
            from manifest import gateway_key, manifest_hash
            e = TR8._Env()
            try:
                ch, R, A = e.ch, e.R, e.A
                gw = gateway_key(f"{TAGS}-wd-{impl}-{i}")
                m = manifest_hash({"wd": impl, "i": i})
                assert R.register_own(ch.relayer, A[:2], gw, 1, m, e.now() + 86400)["ok"]
                rd = e.reader(impl.replace("v9", "v9"))
                assert rd.verify(gw, m)["code"] == 0
                dl = e.now() + (3 if expired else 3600)
                b = R.revoke_bundle(A[:2], m, deadline=dl)
                d = R.digest(TR8_K()["Revoke"], payload_rev(b), 0, dl, b["nonce"])
                for a in A[:2]:
                    assert R.withdraw(a, d)["ok"]
                if expired:
                    time.sleep(max(0.0, dl - time.time()) + 2.0)
                try:
                    rd.accept_external(TR8._rev_msg(b))
                    return "accepted", {"withdrawn_by": 2, "deadline_passed": expired}
                except Exception as ex:  # noqa: BLE001
                    return "refused", {"code": getattr(ex, "code", type(ex).__name__)}
            finally:
                e.node.stop()
        rep_cell(rows, cell, fn, want)


def TR8_K():
    from chain_v6 import K
    return K


def payload_rev(b):
    from chain_v6 import payload_revoke
    return payload_revoke(b["mh"], b["reason"])


import test_regression_v8 as TR8  # noqa: E402

_orig_reader = TR8._Env.reader


def _env_reader(self, impl, **kw):
    if impl == "v9":
        import lightclient_v9 as L9
        kw.setdefault("future_tolerance_s", 7 * 86400)
        return L9.ProofReaderV9(self.anchor, self.node.url, mode="dev", confirmations=0, **kw)
    return _orig_reader(self, impl, **kw)


TR8._Env.reader = _env_reader


# ============================================================================ part T
def part_t(rows, work):
    import tuf_v6 as T6
    import test_regression_v9 as TR
    for impl, cell, want in (("v9", "T9_A3_drip_tuf_v9", "refused_stale_and_age_exceeds_A_max"),
                             ("v8", "T9_A3_drip_tuf_v8", "served_age_below_1s")):
        finals = []

        def fn(i, impl=impl, finals=finals):
            o = S.drip_tuf(impl, work / f"tdrip_{impl}_{i}", steps=8, step_s=3.0, ts_expiry_s=10)
            finals.append(o["ages"][-1])
            if impl == "v9":
                ok = "STALE_METADATA" in o["outcomes"] and max(o["ages"]) > 10.0
                return ("refused_stale_and_age_exceeds_A_max" if ok else "not_refused"), o
            ok = all(x == 0 for x in o["outcomes"]) and max(o["ages"]) < 1.0
            return ("served_age_below_1s" if ok else "other"), o
        rep_cell(rows, cell, fn, want)
        if impl == "v9":
            rows.add("T9_A3_drip_tuf_v9_final_age_median_s", "measured", value=H.stats(finals).get("median"),
                     stats=H.stats(finals))
    for impl, cell, want in (("v9", "T9_A4_expired_push_v9", "refused"), ("v8", "T9_A4_expired_push_v8", "accepted")):
        def fn(i, impl=impl):
            adm, rd = TR._tuf(impl, work / f"texp_{impl}_{i}")
            old = adm.meta_expiry_s
            adm.meta_expiry_s = 1
            raw = adm.revocation_message(f"{i:02x}" * 32)
            adm.meta_expiry_s = old
            time.sleep(2.2)
            try:
                rd.accept_external({"type": "tuf-revocations", "metadata_b64": base64.b64encode(raw).decode()})
                return "accepted", {}
            except T6.ReadErrorT as ex:
                return "refused", {"code": ex.code}
        rep_cell(rows, cell, fn, want)
    for impl, cell, want in (("v9", "T9_A4_withdrawn_superseded_push_v9", "refused"),
                             ("v8", "T9_A4_withdrawn_superseded_push_v8", "accepted")):
        def fn(i, impl=impl):
            adm, rd = TR._tuf(impl, work / f"tsup_{impl}_{i}")
            raw = adm.revocation_message(f"{i:02x}" * 32)
            adm.revoke(f"{i + 16:02x}" * 32)
            rd.verify(keccak(b"a4tuf"), bytes.fromhex(f"{i + 16:02x}" * 32))
            try:
                rd.accept_external({"type": "tuf-revocations", "metadata_b64": base64.b64encode(raw).decode()})
                return "accepted", {}
            except T6.ReadErrorT as ex:
                return "refused", {"code": ex.code}
        rep_cell(rows, cell, fn, want)

    def ctrl(i):
        adm, rd = TR._tuf("v9", work / f"tctl_{i}")
        raw = adm.revocation_message(f"{i + 32:02x}" * 32)
        return rd.accept_external({"type": "tuf-revocations",
                                   "metadata_b64": base64.b64encode(raw).decode()})[0] + "_accepted", {}
    rep_cell(rows, "T9_A4_unexpired_push_control", ctrl, "revocation_accepted")


# ============================================================================ part A
def part_a(rows, work):
    import socket
    import test_regression_v9 as TR
    from attacks_v4 import FakeRpc
    for impl, cell, want in (("v9", "A9_A2_gateway_fork_evidence_alert_gossip_v9", "alert_and_peer_latched"),
                             ("v8", "A9_A2_gateway_fork_evidence_alert_gossip_v8", "no_alert")):
        def fn(i, impl=impl):
            d = S.deep_fork(impl, tag=f"{TAGS}-gw-{i}")
            rd = S.reader(impl, d["anchor"], d["A"][:50])
            S.sync(rd)
            rd.rpc = FakeRpc(d["B"][:52])
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.bind(("127.0.0.1", 0))
            u.settimeout(3.0)
            td = Path(tempfile.mkdtemp(dir=work))
            s, v = TR.supervisor_with_reader(impl, td, rd, [["127.0.0.1", u.getsockname()[1]]])
            s.registry(v.mh)
            alert = any(e["code"] == "FORK_EVIDENCE" for e in s.alerts.events)
            if not alert:
                return "no_alert", {"events": [e["code"] for e in s.alerts.events]}
            msg = json.loads(u.recvfrom(65535)[0])
            peer = S.reader("v9", d["anchor"], d["A"][:50])
            S.sync(peer)
            peer.accept_external(msg)
            return ("alert_and_peer_latched" if peer.fork_latch is not None else "alert_peer_not_latched"), \
                {"datagram_bytes": len(json.dumps(msg))}
        rep_cell(rows, cell, fn, want)
    # ---- revocation-to-refusal latency, launched v9 gateways (n = 10 per backend)
    port = 48300
    for kind in ("ledger", "tuf"):
        lat, cats, push_lat = [], [], []
        for i in range(1, (3 if SMOKE else 11)):
            port += 1
            try:
                r = latency_run(kind, work / f"lat_{kind}_{i}", port, push=False)
            except Exception as ex:  # noqa: BLE001
                import traceback
                r = {"error": f"{type(ex).__name__}: {ex} {traceback.format_exc()[-600:]}"}
            if "error" in r:
                rows.rep(f"A9_revocation_latency_{kind}", i, "error", error=r["error"])
                cats.append("error")
                continue
            lat.append(r["latency_s"])
            cats.append("refused_within_3_5s" if r["latency_s"] is not None and r["latency_s"] <= 3.5 else
                        f"latency {r['latency_s']}")
            rows.rep(f"A9_revocation_latency_{kind}", i, cats[-1], value=r["latency_s"], **{k: v for k, v in r.items()
                                                                                         if k != "latency_s"})
        kn(rows, f"A9_revocation_latency_{kind}", cats, "refused_within_3_5s")
        rows.add(f"A9_revocation_latency_{kind}_median_s", "measured", value=H.stats(lat).get("median"),
                 stats=H.stats(lat))
        for i in range(1, (2 if SMOKE else 4)):
            port += 1
            try:
                r = latency_run(kind, work / f"plat_{kind}_{i}", port, push=True)
                push_lat.append(r.get("latency_s"))
                rows.rep(f"A9D_push_latency_{kind}", i, "measured", value=r.get("latency_s"))
            except Exception as ex:  # noqa: BLE001
                rows.rep(f"A9D_push_latency_{kind}", i, "error", error=str(ex)[:300])
        rows.add(f"A9D_push_latency_{kind}_median_s", "measured", value=H.stats(push_lat).get("median"),
                 stats=H.stats(push_lat))


def latency_run(kind, root, port, push=False):
    """Launched v9 gateway (registry interval 1 s; 10 one-row requests / s). The genuine k-signed revocation of the
    served manifest is relayed (ledger: revokeSigned mined on anvil, dev reader c = 0; TUF: the approvers publish the
    revocations role) or, with push=True, pushed over the plant channel. Latency = first refused request - the
    moment the relay call returned."""
    import channel_v6 as C
    import channel_v9 as C9
    import formats_v6 as F
    from harness_v8k import Backend
    from manifest import gateway_key
    root = Path(root)
    be = Backend(kind, root)
    kit = None
    if kind == "ledger":                                   # heartbeats from another account (v8 deviation 11)
        be.stop_hb.set()
        stop2 = threading.Event()

        def hb():
            while not stop2.wait(1.0):
                try:
                    be.ch.plain_tx(be.ch.approvers[-1])
                except Exception:  # noqa: BLE001
                    pass
        threading.Thread(target=hb, daemon=True).start()
    try:
        gid = f"a9lat-{kind}-{port}"
        kit = H.GatewayKit(root / "g", gid)
        pol = {"on_failure": "bounded", "registry_interval_s": 1.0, "local_interval_s": 0.5,
               "max_block_age_s": 10.0, "max_offline_s": 10.0, "confirmations": 0}
        b, mh = kit.bundle(root / "g" / "bundle", policy=pol)
        be.register(gateway_key(gid), mh)
        sink = C.SinkReceiver(0, {gid: kit.pub}, host="127.0.0.1")
        names = [r["name"] for r in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
        ex = kit.PV.extractor_xiiotid(names)
        kit.configure({"bundle": str(b), "extractor": ex, "sinks": [["127.0.0.1", sink.port]],
                       "plant_address": ["127.0.0.1", port], "persist_min_s": 2.0,
                       "reader": be.spec(root / "anchor.json")})
        kit.launch()
        if not H.wait_for(lambda: sink.since(0, gid, "load"), 180):
            return {"error": "no load event " + kit.stderr_tail()[-300:]}
        pc = C9.PlantClient(("127.0.0.1", port), kit.plant_key, timeout=60)
        es = F.extractor_sha256(ex)
        X = np.zeros((1, len(names)))

        def ask():
            try:
                h, _ = pc.infer(X, es)
                return h.get("st"), h.get("reason")
            except Exception as ex_:  # noqa: BLE001
                return "error:" + type(ex_).__name__, None
        if not H.wait_for(lambda: ask()[0] == "ok", 60, step=0.5):
            return {"error": f"never served: {ask()}"}
        time.sleep(2.0 + (hash(port) % 1000) / 1000.0)     # desynchronise from the 1-s registry loop
        if kind == "ledger":
            bb = be.R.revoke_bundle(be.ch.approvers[:2], mh)
            msg = {"type": "revocation", "mh": mh.hex(), "reason": bb["reason"].hex(), "epoch": 0,
                   "deadline": bb["deadline"], "nonce": bb["nonce"], "sigs": [s.hex() for s in bb["sigs"]]}
            if push:
                t_r = time.time()
                pc.call("push", msg=msg)
            else:
                assert be.R.relay_revoke(be.ch.relayer, bb)["ok"]
                t_r = time.time()
        else:
            if push:
                raw = be.adm.revocation_message(mh.hex())
                t_r = time.time()
                pc.call("push", msg={"type": "tuf-revocations", "metadata_b64": base64.b64encode(raw).decode()})
            else:
                be.adm.revoke(mh.hex())
                t_r = time.time()
        t_ref, reason = None, None
        while time.time() - t_r < 15.0:
            st, rs = ask()
            if st == "unavailable":
                t_ref, reason = time.time(), rs
                break
            time.sleep(0.1)
        return {"latency_s": None if t_ref is None else round(t_ref - t_r, 3), "reason": reason,
                "events": [e["code"] for e in sink.since(t_r - 1, gid) if e.get("kind") != "hb"][:10]}
    finally:
        if kit is not None:
            kit.stop()
        if kind == "ledger":
            stop2.set()
        be.close()


# ============================================================================ part R
SUITES = [("v6", "tests/test_lightclient_v6.py"), ("v6", "tests/test_reader_guards_v6.py"),
          ("v6", "tests/test_r2_regression_v6.py"), ("v6", "tests/test_tuf_v6.py"),
          ("v7", "tests/test_reader_guards_v7.py"), ("v7", "tests/test_lyingnode_v7.py"),
          ("v7", "tests/test_regression_v7.py"), ("v8", "tests/test_regression_v8.py")]
# failing tests classified in development (runs/v9/dev/suites/, RESULTS_V9.md): the expected failure set per suite
EXPECTED_FAIL = {
 "test_lightclient_v6": [
  "tests/test_lightclient_v6.py::test_external_revocation_format_checks"
 ],
 "test_lyingnode_v7": [
  "tests/test_lyingnode_v7.py::test_header_extradata_tamper",
  "tests/test_lyingnode_v7.py::test_header_field_tamper_with_rehash",
  "tests/test_lyingnode_v7.py::test_header_malleated_seal_never_confirmed",
  "tests/test_lyingnode_v7.py::test_header_resealed_consensus_rules",
  "tests/test_lyingnode_v7.py::test_proof_malformed_encodings_typed",
  "tests/test_lyingnode_v7.py::test_proof_node_byte_flip",
  "tests/test_lyingnode_v7.py::test_proof_node_drop_and_truncation"
 ],
 "test_r2_regression_v6": [],
 "test_reader_guards_v6": [
  "tests/test_reader_guards_v6.py::test_a3_external_revocation_old_epoch",
  "tests/test_reader_guards_v6.py::test_a6_track_floor_and_record_consistency",
  "tests/test_reader_guards_v6.py::test_a7_external_revocations_equivocate",
  "tests/test_reader_guards_v6.py::test_reanchor",
  "tests/test_reader_guards_v6.py::test_reanchor_after_rotation_needs_current_set",
  "tests/test_reader_guards_v6.py::test_reanchor_old_epoch_refused_after_rotation"
 ],
 "test_reader_guards_v7": [
  "tests/test_reader_guards_v7.py::test_a3_external_revocation_old_epoch",
  "tests/test_reader_guards_v7.py::test_a7_external_revocations_equivocate",
  "tests/test_reader_guards_v7.py::test_a8_external_revocation",
  "tests/test_reader_guards_v7.py::test_v7_a9_push_epoch_field"
 ],
 "test_regression_v7": [],
 "test_regression_v8": [],
 "test_tuf_v6": []
}
FUZZ = [("R9_fuzz_reader_v7_h1_s9101", ["v7", "fuzz_reader_v7.py", "--impl", "v7", "--history", "1", "--seed", "9101",
                                        "--cases", "150"]),
        ("R9_fuzz_reader_v7_h2_s9102", ["v7", "fuzz_reader_v7.py", "--impl", "v7", "--history", "2", "--seed", "9102",
                                        "--cases", "150"]),
        ("R9_fuzz_lyingnode_v7_s9103", ["v7", "fuzz_lyingnode_v7.py", "--impl", "v7", "--seed", "9103", "--cases",
                                        "60"]),
        ("R9_fuzz_tuf_v6_s9104", ["v6", "fuzz_tuf_v6.py", "--seeds", "9104,9105", "--histories", "2", "--cases", "100"])]


def part_r(rows, work):
    py = sys.executable
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    env.pop("P4_TARGET", None)
    for gen, path in SUITES:
        name = Path(path).stem
        cell = f"R9_suite_{name}"
        t0 = time.time()
        p = subprocess.run([py, "suites_v9.py", "suite", gen, path, "--tb=line"], cwd=str(HERE), env=env,
                           capture_output=True, text=True, timeout=3600)
        line = next((ln for ln in p.stdout.splitlines() if ln.startswith("SUITE_SUMMARY ")), None)
        if line is None:
            rows.add(cell, "error", error=(p.stdout + p.stderr)[-800:])
            continue
        d = json.loads(line.split(" ", 1)[1])
        failed = sorted(d["failed"] + d["error"] + d["xpassed"])
        want = sorted(EXPECTED_FAIL.get(name, []))
        cat = "failures_as_classified" if failed == want else "unexpected_failure_set"
        rows.add(cell, cat, passed=len(d["passed"]), failed=failed, xfailed=len(d["xfailed"]),
                 skipped=len(d["skipped"]), expected_failures=want, s=round(time.time() - t0, 1),
                 new_failures=sorted(set(failed) - set(want)), fixed=sorted(set(want) - set(failed)))
    for cell, args in FUZZ:
        out = work / f"{cell}.json"
        t0 = time.time()
        a = list(args)
        if SMOKE:
            a = [x if not prev.startswith("--cases") else "5" for prev, x in zip([""] + a[:-1], a)]
        if "fuzz_tuf_v6.py" in a:
            (work / f"{cell}_wr").mkdir(parents=True, exist_ok=True)
            a += ["--workroot", str(work / f"{cell}_wr")]
        p = subprocess.run([py, "suites_v9.py", "fuzz", *a, "--out", str(out)], cwd=str(HERE), env=env,
                           capture_output=True, text=True, timeout=14400)
        if not out.exists():
            rows.add(cell, "error", error=(p.stdout + p.stderr)[-800:])
            continue
        res = json.loads(out.read_text())
        nviol, cases, extra = fuzz_violations(res)
        rows.add(cell, "no_violation" if nviol == 0 else f"violations_{nviol}", value=nviol, cases=cases,
                 s=round(time.time() - t0, 1), **extra)


def fuzz_violations(res):
    """-> (violations, cases, extra) for the three fuzzer output formats."""
    if "totals" in res and isinstance(res.get("totals"), dict) and "p3" in res["totals"]:          # fuzz_tuf_v6
        t = res["totals"]
        n = sum(int(t.get(k, 0)) for k in ("p1_history", "p1_strict_history", "p2_history", "p3", "p4"))
        return n, t.get("cases"), {"totals": t, "fresh_limit_p1": t.get("p1_fresh")}
    if "proof" in res or "header" in res:                                                         # fuzz_lyingnode_v7
        n, c, ex, designed = 0, 0, {}, 0
        for p in ("proof", "header"):
            if p in res:
                for v in res[p].get("violations", []):
                    # v8 design (freeze 2): a REVOKED answer whose informational-field proofs are corrupted stays
                    # REVOKED (terminal) with zero fields - counted separately, never as a violation
                    if v.get("query") == "revoked" and str(v.get("detail", "")).startswith("got (4,"):
                        designed += 1
                    else:
                        n += 1
                c += res[p].get("cases", 0)
                ex[p] = {"totals": res[p].get("totals"), "violations": res[p].get("violations", [])[:5]}
        ex["revoked_zero_fields_design"] = designed
        return n, c, ex
    v = res.get("violations", [])
    return (len(v) if isinstance(v, list) else int(v)), res.get("cases"), {
        "limit_L2_fresh_rollback": res.get("limit_L2_fresh_rollback"), "violations": v[:5] if isinstance(v, list) else v}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["K", "T", "A", "R"])
    a = ap.parse_args()
    rows = H.Rows()
    t0, host0 = time.time(), H.host_info()
    work = Path(tempfile.mkdtemp(prefix=f"p4v9_{a.part}_"))
    try:
        {"K": lambda: part_k(rows), "T": lambda: part_t(rows, work), "A": lambda: part_a(rows, work),
         "R": lambda: part_r(rows, work)}[a.part]()
    finally:
        H.write(f"harness_v9_{a.part}", rows, meta={"reps": REPS, "smoke": SMOKE, "work": str(work)}, t0=t0,
                host0=host0)
        import shutil
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
