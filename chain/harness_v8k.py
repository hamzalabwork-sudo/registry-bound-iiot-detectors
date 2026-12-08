"""v8 harness, desktop (registered cells of the round-7 targeted fix round; oracles in runs/v8/EXPECTED_V8.json).
  ANVIL=<anvil> python harness_v8k.py --part K|T|A
Parts:
  K   ledger reader (synthetic clique chains, local fault servers, anvil = colluding sealers / honest registry):
      A1 inflated heads (R6's recipe: 1e9, 1e10, 2^62; v7 contrasts in a killed subprocess), oversized answers,
      drip-feeding node, pushed revocation during a stalled read; A3 R2's pushed-unrelayed-revocation scenario,
      cut-off gateway after an approver rotation with the carried rotation chain (+ negative controls), a revocation
      that survives an approver-set-following failure.
  T   TUF reader (in-process repository, local fault servers): A3 cut-off gateway with the carried root chain
      (+ negative controls), R2's scenario as a control; A1 drip-feeding / oversized repository, push during a stalled
      read.
  A   availability under a STALLING registry (A2): launched desktop gateways (v8; v7 contrast) behind a stall proxy in
      BLACKHOLE (answers dropped, connection open) and DRIP (one byte per second) modes, both backends (ledger = anvil
      dev reader with a 1-s heartbeat transaction; TUF = in-process repository over HTTP on loopback with a 1-s
      timestamp service), policies fail_closed and bounded (A_max 10 s, B_off 10 s, registry interval 1 s); 10 one-row
      requests per second; time-to-flag and time-to-blind measured from the moment the proxy changes mode.
"""
import argparse
import base64
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tests"))
import numpy as np  # noqa: E402
from eth_account import Account  # noqa: E402
from eth_utils import keccak  # noqa: E402

import harness_v8_common as H  # noqa: E402
import lightclient_v6 as L6  # noqa: E402
import test_regression_v8 as TR  # noqa: E402
from netfault_v8 import FaultHttpServer, StallProxy  # noqa: E402

REPS = [1, 2, 3, 4, 5]
SMOKE = bool(os.environ.get("P4_SMOKE"))
if SMOKE:
    REPS = [1]
A_MAX, B_OFF, INTERVAL = 10.0, 10.0, 1.0
STALL_S, OBSERVE_S = 25.0, 45.0


def kn(rows, cell, results, want):
    """Aggregate a repeated cell: observed = want if every repetition gave want, else the first other outcome."""
    k = sum(1 for r in results if r == want)
    other = next((r for r in results if r != want), want)
    rows.add(cell, want if k == len(results) else other, k_of_n=[k, len(results)])


# ============================================================================ part K
def part_k(rows):
    # ---- A1 inflated heads (R6 recipe)
    for lie, tag in ((10 ** 9, "1e9"), (10 ** 10, "1e10"), (2 ** 62, "2p62")):
        res = []
        for i in REPS:
            r = TR.headlie("v8", lie, timeout=20)
            ok = r["outcome"] == "HEAD_IMPLAUSIBLE" and r["s"] < 2.0 and r["headers_fetched"] == 0
            res.append("refused_fast" if ok else f"{r['outcome']}")
            rows.rep(f"K8_A1_head_{tag}_refused", i, res[-1], code=r["outcome"], value=r.get("s"))
        kn(rows, f"K8_A1_head_{tag}_refused", res, "refused_fast")
    for lie, tag in ((10 ** 9, "1e9"), (2 ** 62, "2p62")):
        res = []
        for i in REPS:
            r = TR.headlie("v7", lie, timeout=20)
            res.append("not_refused_within_20s" if r["outcome"] in ("timeout", "UNREACHABLE") and
                       (r["outcome"] == "timeout" or r["s"] >= 20) else f"{r['outcome']}")
            rows.rep(f"K8_A1_head_{tag}_v7_contrast", i, res[-1], code=r["outcome"], value=r.get("s"))
        kn(rows, f"K8_A1_head_{tag}_v7_contrast", res, "not_refused_within_20s")
    res = []
    for i in REPS:
        S, appr, chain, anc = TR._synth()
        from attacks_v4 import FakeRpc
        rd = TR._reader("v8", anc, "http://127.0.0.1:1")
        rd.rpc = FakeRpc(chain)
        try:
            T = rd.sync()
            res.append("accepted" if T.number == len(chain) - 3 else f"number {T.number}")
        except L6.ReadError as ex:
            res.append(ex.code)
        rows.rep("K8_A1_control_honest_head_accepted", i, res[-1])
    kn(rows, "K8_A1_control_honest_head_accepted", res, "accepted")
    # ---- A1 oversized answers / drip / push during a stalled read
    for impl in ("v8", "v7"):
        for mode in ("big", "big_cl"):
            res = []
            for i in REPS:
                S, appr, chain, anc = TR._synth()
                srv = FaultHttpServer(mode, big_bytes=64 << 20)
                try:
                    rd = TR._reader(impl, anc, srv.url)
                    try:
                        rd.sync()
                        code = "accepted"
                    except Exception as ex:  # noqa: BLE001
                        code = getattr(ex, "code", type(ex).__name__)
                    sent = srv.bytes_sent
                finally:
                    srv.stop()
                if impl == "v8":
                    res.append("refused_capped" if code == "RESPONSE_TOO_LARGE" and sent < (24 << 20) else code)
                else:
                    res.append("read_unbounded" if sent >= (60 << 20) and code != "RESPONSE_TOO_LARGE" else code)
                rows.rep(f"K8_A1_oversized_{mode}_{impl}", i, res[-1], code=code, value=sent)
            kn(rows, f"K8_A1_oversized_{mode}_{impl}", res, "refused_capped" if impl == "v8" else "read_unbounded")
        res = []
        for i in REPS:
            S, appr, chain, anc = TR._synth()
            srv = FaultHttpServer("drip", answer=b'{"jsonrpc":"2.0","id":1,"result":"0x4d"}', drip_s=0.5)
            try:
                rd = TR._reader(impl, anc, srv.url, read_deadline_s=3.0)
                o = TR._run_bounded(rd.sync, 8.0)
            finally:
                srv.stop()
            code = getattr(o.get("error"), "code", None)
            if impl == "v8":
                res.append("deadline" if o["finished"] and code == "READ_DEADLINE" and o["s"] < 5.0 else
                           f"{code}/{o['finished']}")
            else:
                res.append("still_in_flight_at_8s" if not o["finished"] else f"finished {code}")
            rows.rep(f"K8_A1_drip_node_{impl}", i, res[-1], code=code, value=o.get("s"))
        kn(rows, f"K8_A1_drip_node_{impl}", res, "deadline" if impl == "v8" else "still_in_flight_at_8s")
        res = []
        for i in REPS:
            S, appr, chain, anc = TR._synth()
            srv = FaultHttpServer("blackhole")
            try:
                rd = TR._reader(impl, anc, srv.url, read_deadline_s=8.0)
                threading.Thread(target=lambda: TR._run_bounded(lambda: rd.verify(b"\1" * 32, b"\2" * 32), 30),
                                 daemon=True).start()
                time.sleep(0.5)
                o = TR._run_bounded(lambda: rd.accept_external(TR._push_msg(appr[:2], bytes([i]) * 32)), 2.0)
            finally:
                srv.stop()
            ok = o["finished"] and o.get("result", (None,))[0] == "revocation"
            res.append("accepted_while_read_stalled" if ok else "blocked")
            rows.rep(f"K8_A1_push_during_stalled_read_{impl}", i, res[-1], value=o.get("s"))
        kn(rows, f"K8_A1_push_during_stalled_read_{impl}", res,
           "accepted_while_read_stalled" if impl == "v8" else "blocked")
    # ---- A3 on anvil
    e = TR._Env()
    try:
        _k_a3(rows, e)
    finally:
        e.node.stop()


def _k_a3(rows, e):
    from chain_v6 import K, payload_revoke
    from manifest import gateway_key, manifest_hash
    ch, R, A = e.ch, e.R, e.A
    TTL = TR.TTL
    for impl in ("v8", "v7"):
        res = []
        for i in REPS:
            gw = gateway_key(f"k8eq-{impl}-{i}")
            H_, X = manifest_hash({"k8eq": impl, "i": i, "m": "H"}), manifest_hash({"k8eq": impl, "i": i, "m": "X"})
            assert R.register_own(ch.relayer, A[:2], gw, 1, H_, e.now() + TTL)["ok"]
            rd = e.reader(impl)
            assert rd.verify(gw, H_)["code"] == 0
            n = int(R.view("revSeq")) + 1
            rd.accept_external(TR._rev_msg(R.revoke_bundle(A[:2], X, nonce=n)))
            assert R.relay_revoke(ch.relayer, R.revoke_bundle(A[:2], H_, nonce=n))["ok"]
            o = TR._outcome(rd, gw, H_)
            res.append("revoked" if o[0] == 4 else ("refused" if o[0] == "refused" else f"code {o[0]}"))
            rows.rep(f"K8_A3_pushed_unrelayed_revocation_then_onchain_{impl}", i, res[-1], code=o[1])
        kn(rows, f"K8_A3_pushed_unrelayed_revocation_then_onchain_{impl}", res, "revoked" if impl == "v8" else "refused")
    # cut-off gateway after a rotation (each repetition: a fresh registry, since the rotation is one-way)
    for impl in ("v8", "v7"):
        res = []
        for i in REPS:
            e2 = TR._Env()
            try:
                gw = gateway_key(f"k8cut-{impl}-{i}")
                m1 = manifest_hash({"k8cut": impl, "i": i})
                assert e2.R.register_own(e2.ch.relayer, e2.A[:2], gw, 1, m1, e2.now() + TTL)["ok"]
                rd = e2.reader(impl)
                assert rd.verify(gw, m1)["code"] == 0
                new = sorted(e2.ch.approvers[1:4], key=lambda a: int(a.address, 16))
                rec = TR._rotation(e2, new)
                msg = {**TR._rev_msg(e2.R.revoke_bundle(new[:2], m1), epoch=1), "rotations": [rec]}
                try:
                    rd.accept_external(msg)
                    res.append("accepted" if rd.is_revoked_ext(m1) else "not_recorded")
                except L6.ReadError as ex:
                    res.append("refused")
                    rows.rep(f"K8_A3_cutoff_rotation_chain_{impl}_code", i, ex.code, detail=ex.detail[:120])
                if impl == "v8":
                    rows.rep("K8_A3_carried_set_not_adopted", i, "not_adopted" if max(rd.sets) == 0 else "adopted")
                    # negative controls on the same rotated registry
                    old_b = e2.R.revoke_bundle(e2.A[:2], manifest_hash({"k8neg": i}))
                    b = e2.R.revoke_bundle(new[:2], manifest_hash({"k8neg2": i}))
                    bad1 = json.loads(json.dumps(rec))
                    bad1["auth"]["sigs"] = bad1["auth"]["sigs"][:1]
                    bad2 = json.loads(json.dumps(rec))
                    bad2["auth"]["nonce"] += 1
                    outsider = sorted([Account.create(), Account.create()], key=lambda a: int(a.address, 16))
                    d = e2.R.digest(K["Revoke"], payload_revoke(b["mh"], b["reason"]), 1, b["deadline"], b["nonce"])
                    bo = {**b, "sigs": [bytes(a.unsafe_sign_hash(d).signature) for a in outsider]}
                    for name, m in (("k_minus_1_chain", {**TR._rev_msg(b, 1), "rotations": [bad1]}),
                                    ("wrong_counter_chain", {**TR._rev_msg(b, 1), "rotations": [bad2]}),
                                    ("outsider_signers", {**TR._rev_msg(bo, 1), "rotations": [rec]}),
                                    ("old_set_after_chain", {**TR._rev_msg(old_b, 0), "rotations": [rec]})):
                        try:
                            rd.accept_external(m)
                            out = "accepted"
                        except L6.ReadError:
                            out = "refused"
                        rows.rep(f"K8_A3_chain_negative_{name}", i, out)
            finally:
                e2.node.stop()
            rows.rep(f"K8_A3_cutoff_rotation_chain_{impl}", i, res[-1])
        kn(rows, f"K8_A3_cutoff_rotation_chain_{impl}", res, "accepted" if impl == "v8" else "refused")
    for name in ("k_minus_1_chain", "wrong_counter_chain", "outsider_signers", "old_set_after_chain"):
        reps = [r["observed"] for r in rows if r["cell"].startswith(f"K8_A3_chain_negative_{name}#")]
        kn(rows, f"K8_A3_chain_negative_{name}", reps, "refused")
    reps = [r["observed"] for r in rows if r["cell"].startswith("K8_A3_carried_set_not_adopted#")]
    kn(rows, "K8_A3_carried_set_not_adopted", reps, "not_adopted")
    # a revocation survives an approver-set-following failure (sealers point `epoch` at an unverifiable set)
    for impl in ("v8", "v7"):
        res = []
        for i in REPS:
            e2 = TR._Env()
            try:
                gw = gateway_key(f"k8sf-{impl}-{i}")
                m1 = manifest_hash({"k8sf": impl, "i": i})
                assert e2.R.register_own(e2.ch.relayer, e2.A[:2], gw, 1, m1, e2.now() + TTL)["ok"]
                rd = e2.reader(impl)
                assert rd.verify(gw, m1)["code"] == 0
                assert e2.R.revoke(e2.ch.relayer, e2.A[:2], m1)["ok"]
                F = e2.F
                slot, off, typ = F.L.base["epoch"]
                nb = int(F.L.types[typ]["numberOfBytes"])
                w = F.get(slot)
                F.put(slot, (w & ~(((1 << (8 * nb)) - 1) << (8 * off))) | (1 << (8 * off)))   # epoch -> 1, no set
                F.mine()
                o = TR._outcome(rd, gw, m1)
                res.append("revoked" if o[0] == 4 else ("refused" if o[0] == "refused" else f"code {o[0]}"))
            finally:
                e2.node.stop()
            rows.rep(f"K8_A3_revocation_survives_set_follow_failure_{impl}", i, res[-1], code=o[1])
        kn(rows, f"K8_A3_revocation_survives_set_follow_failure_{impl}", res, "revoked" if impl == "v8" else "refused")


# ============================================================================ part T
def part_t(rows, work):
    import tuf_v6 as T6
    import tuf_v7 as T7
    import tuf_v8 as T8
    from tuf.api.metadata import Metadata
    cls = {"v8": T8.TufReaderV8, "v7": T7.TufReaderV7}
    for impl in ("v8", "v7"):
        res = []
        for i in REPS:
            d = work / f"t_cut_{impl}_{i}"
            adm = T6.AdminV6(d / "repo", mode="inproc").setup()
            gw = keccak(f"t8cut{impl}{i}".encode())
            adm.release(T6.own_track_id(gw), 1, "aa" * 32, int(time.time()) + 86400)
            anchor = adm.anchor("http://x/metadata/")
            rd = cls[impl](anchor, "http://x/metadata/", d / "md", fetcher=T6.MemFetcher(adm.server.get))
            assert rd.verify(gw, bytes.fromhex("aa" * 32))["code"] == 0
            adm.rotate_approvers()
            msg = {"type": "tuf-revocations", "metadata_b64": base64.b64encode(adm.revocation_message("aa" * 32)).decode(),
                   "root_chain_b64": [base64.b64encode(adm.root_bytes(2)).decode()]}
            try:
                rd.accept_external(msg)
                res.append("accepted" if rd.is_revoked_ext(bytes.fromhex("aa" * 32)) else "not_recorded")
            except T6.ReadErrorT as ex:
                res.append("refused")
                rows.rep(f"T8_A3_cutoff_root_chain_{impl}_code", i, ex.code, detail=ex.detail[:120])
            rows.rep(f"T8_A3_cutoff_root_chain_{impl}", i, res[-1])
            if impl == "v8":
                old_msg = None
                md = Metadata.from_bytes(adm.root_bytes(2))
                md.signatures.pop(next(iter(md.signatures)))
                weak = base64.b64encode(md.to_bytes()).decode()
                adm2 = T6.AdminV6(d / "repo2", mode="inproc").setup()
                rd2 = T8.TufReaderV8(adm2.anchor("http://x/metadata/"), "http://x/metadata/", d / "md2",
                                     fetcher=T6.MemFetcher(lambda n: None))
                old_msg = adm2.revocation_message("bb" * 32)
                adm2.rotate_approvers()
                good2 = base64.b64encode(adm2.root_bytes(2)).decode()
                md2 = Metadata.from_bytes(adm2.root_bytes(2))
                md2.signatures.pop(next(iter(md2.signatures)))
                weak = base64.b64encode(md2.to_bytes()).decode()
                new2 = base64.b64encode(adm2.revocation_message("bb" * 32)).decode()
                for name, m in (("below_threshold_root", {"type": "tuf-revocations", "metadata_b64": new2,
                                                          "root_chain_b64": [weak]}),
                                ("old_set_after_chain", {"type": "tuf-revocations",
                                                         "metadata_b64": base64.b64encode(old_msg).decode(),
                                                         "root_chain_b64": [good2]}),
                                ("new_set_without_chain", {"type": "tuf-revocations", "metadata_b64": new2})):
                    try:
                        rd2.accept_external(m)
                        out = "accepted"
                    except T6.ReadErrorT:
                        out = "refused"
                    rows.rep(f"T8_A3_root_chain_negative_{name}", i, out)
        kn(rows, f"T8_A3_cutoff_root_chain_{impl}", res, "accepted" if impl == "v8" else "refused")
    for name in ("below_threshold_root", "old_set_after_chain", "new_set_without_chain"):
        reps = [r["observed"] for r in rows if r["cell"].startswith(f"T8_A3_root_chain_negative_{name}#")]
        kn(rows, f"T8_A3_root_chain_negative_{name}", reps, "refused")
    for impl in ("v8", "v7"):
        res = []
        for i in REPS:
            d = work / f"t_r2_{impl}_{i}"
            adm = T6.AdminV6(d / "repo", mode="inproc").setup()
            gw = keccak(f"t8r2{impl}{i}".encode())
            adm.release(T6.own_track_id(gw), 1, "aa" * 32, int(time.time()) + 86400)
            rd = cls[impl](adm.anchor("http://x/metadata/"), "http://x/metadata/", d / "md",
                           fetcher=T6.MemFetcher(adm.server.get))
            assert rd.verify(gw, bytes.fromhex("aa" * 32))["code"] == 0
            rd.accept_external({"type": "tuf-revocations",
                                "metadata_b64": base64.b64encode(adm.revocation_message("ee" * 32)).decode()})
            adm.revoke("aa" * 32)
            c = rd.verify(gw, bytes.fromhex("aa" * 32))["code"]
            res.append("revoked" if c == 4 else f"code {c}")
            rows.rep(f"T8_A3_r2_scenario_control_{impl}", i, res[-1])
        kn(rows, f"T8_A3_r2_scenario_control_{impl}", res, "revoked")
    for impl in ("v8", "v7"):
        res, res_big, res_push = [], [], []
        for i in REPS:
            d = work / f"t_a1_{impl}_{i}"
            adm = T6.AdminV6(d / "repo", mode="inproc").setup()
            for mode in ("drip", "big", "blackhole"):
                srv = FaultHttpServer(mode, answer=b"{" + b" " * 200 + b"}", drip_s=0.5, big_bytes=64 << 20)
                try:
                    url = srv.url + "/metadata/"
                    kw = {"read_deadline_s": 3.0 if mode == "drip" else 8.0} if impl == "v8" else {}
                    rd = cls[impl](adm.anchor(url), url, d / f"md_{mode}", **kw)
                    if mode == "drip":
                        o = TR._run_bounded(lambda: rd.verify(b"\1" * 32, b"\2" * 32), 8.0)
                        code = getattr(o.get("error"), "code", None)
                        if impl == "v8":
                            res.append("deadline" if o["finished"] and code == "READ_DEADLINE" and o["s"] < 5.0
                                       else f"{code}/{o['finished']}")
                        else:
                            res.append("still_in_flight_at_8s" if not o["finished"] else f"finished {code}")
                        rows.rep(f"T8_A1_drip_repository_{impl}", i, res[-1], code=code, value=o.get("s"))
                    elif mode == "big":
                        o = TR._run_bounded(lambda: rd.verify(b"\1" * 32, b"\2" * 32), 60.0)
                        code = getattr(o.get("error"), "code", None)
                        sent = srv.bytes_sent
                        if impl == "v8":
                            res_big.append("refused_capped" if code == "RESPONSE_TOO_LARGE" and sent < (24 << 20)
                                           else f"{code} {sent}")
                        else:
                            res_big.append("read_unbounded" if sent >= (60 << 20) else f"{code} {sent}")
                        rows.rep(f"T8_A1_oversized_repository_{impl}", i, res_big[-1], code=code, value=sent)
                    else:
                        threading.Thread(target=lambda: TR._run_bounded(lambda: rd.verify(b"\1" * 32, b"\2" * 32),
                                                                        30), daemon=True).start()
                        time.sleep(0.5)
                        msg = {"type": "tuf-revocations",
                               "metadata_b64": base64.b64encode(adm.revocation_message("dd" * 32)).decode()}
                        o = TR._run_bounded(lambda: rd.accept_external(msg), 2.0)
                        ok = o["finished"] and o.get("result", (None,))[0] == "revocation"
                        res_push.append("accepted_while_read_stalled" if ok else "blocked")
                        rows.rep(f"T8_A1_push_during_stalled_read_{impl}", i, res_push[-1], value=o.get("s"))
                finally:
                    srv.stop()
        kn(rows, f"T8_A1_drip_repository_{impl}", res, "deadline" if impl == "v8" else "still_in_flight_at_8s")
        kn(rows, f"T8_A1_oversized_repository_{impl}", res_big, "refused_capped" if impl == "v8" else "read_unbounded")
        kn(rows, f"T8_A1_push_during_stalled_read_{impl}", res_push,
           "accepted_while_read_stalled" if impl == "v8" else "blocked")


# ============================================================================ part A (launched gateways)
class Backend:
    """Registry + stall proxy for one run; .spec(anchor_path) -> reader spec; .register(gw, mh)."""

    def __init__(self, kind, root):
        self.kind, self.root = kind, Path(root)
        self.stop_hb = threading.Event()
        if kind == "ledger":
            from chain_v6 import AnvilNode, ChainV6, RegistryV6
            self.node = AnvilNode()
            self.ch = ChainV6("anvil", n_approvers=3, url=self.node.url)
            self.R = RegistryV6(self.ch)
            self.R.deploy(self.ch.approvers, 2)
            self.proxy = StallProxy("127.0.0.1", self.node.port)
            self.anchor = H.anchor_for_anvil(self.ch, self.R, self.ch.approvers)
            self.url = f"http://127.0.0.1:{self.proxy.port}"

            def hb():
                while not self.stop_hb.wait(1.0):
                    try:
                        self.ch.plain_tx(self.ch.relayer)
                    except Exception:  # noqa: BLE001
                        pass
            threading.Thread(target=hb, daemon=True).start()
        else:
            import tuf_v6 as T6
            import tuf_v7 as T7
            self.T6 = T6
            self.adm = T6.AdminV6(self.root / "repo", mode="inproc", ts_expiry_s=30).setup()
            self.httpd, url0 = self.adm.server.start_http("127.0.0.1", 0)
            port = self.httpd.server_address[1]
            self.proxy = StallProxy("127.0.0.1", port)
            self.url = f"http://127.0.0.1:{self.proxy.port}/metadata/"
            self.anchor = T7.make_anchor_v7(self.adm.root_bytes(), self.url)
            self.adm.server.start_ts_service(1.0)

    def register(self, gw32, mh):
        exp = int(time.time()) + 86400
        if self.kind == "ledger":
            assert self.R.register_own(self.ch.relayer, self.ch.approvers[:2], gw32, 1, mh, exp)["ok"]
        else:
            self.adm.release(self.T6.own_track_id(gw32), 1, mh.hex(), exp)

    def spec(self, anchor_path):
        Path(anchor_path).write_text(json.dumps(self.anchor))
        if self.kind == "ledger":
            return {"kind": "proof", "anchor": str(anchor_path), "url": self.url, "mode": "dev", "confirmations": 0,
                    "future_tolerance_s": 3600}
        return {"kind": "tuf", "anchor": str(anchor_path), "url": self.url}

    def close(self):
        self.stop_hb.set()
        self.proxy.stop()
        if self.kind == "ledger":
            self.node.stop()
        else:
            try:
                self.httpd.shutdown()
            except Exception:  # noqa: BLE001
                pass


def availability_run(impl, kind, mode, policy, root, port):
    """One launched gateway; returns a dict with time_to_flag / time_to_blind / recovered (s from the mode switch)."""
    import channel_v6 as C
    import formats_v6 as F
    from manifest import gateway_key
    HC = H
    if impl == "v7":
        import harness_v7_common as HC
    root = Path(root)
    be = Backend(kind, root)
    kit = None
    try:
        gid = f"a8-{impl}-{kind}-{mode}-{policy}-{port}"
        kit = HC.GatewayKit(root / "g", gid)
        pol = {"on_failure": policy, "registry_interval_s": INTERVAL, "local_interval_s": 0.5,
               "max_block_age_s": A_MAX, "max_offline_s": B_OFF, "confirmations": 0}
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
        pc = C.PlantClient(("127.0.0.1", port), kit.plant_key, timeout=120)
        es = F.extractor_sha256(ex)
        X = np.zeros((1, len(names)))

        def ask():
            try:
                h, _ = pc.infer(X, es)
                return h.get("st"), bool(h.get("degraded"))
            except Exception as ex_:  # noqa: BLE001
                return "error:" + type(ex_).__name__, None
        fresh = H.wait_for(lambda: ask() == ("ok", False), 60, step=0.5)
        if not fresh:
            return {"error": f"never fresh before the stall: {ask()}"}
        time.sleep(3.0)
        t_s = be.proxy.set_mode(mode)
        trace, flag, blind, recovered, unstalled = [], None, None, None, False
        while time.time() - t_s < OBSERVE_S:
            t = time.time() - t_s
            if not unstalled and t >= STALL_S:
                be.proxy.set_mode("pass")
                unstalled = True
            st, deg = ask()
            t1 = time.time() - t_s
            trace.append([round(t, 2), round(t1, 2), st, deg])
            if t < STALL_S:
                if flag is None and (st != "ok" or deg):
                    flag = t1
                if blind is None and st == "unavailable":
                    blind = t1
            elif recovered is None and st == "ok" and not deg:
                recovered = t1
            time.sleep(max(0.0, 0.1 - (time.time() - t_s - t1)))
        evs = [(round(e["t_recv"] - t_s, 2), e["code"]) for e in sink.since(t_s - 1, gid) if e.get("kind") != "hb"]
        return {"time_to_flag": flag, "time_to_blind": blind, "recovered": recovered, "events": evs[:40],
                "trace_head": trace[:5], "n_requests": len(trace),
                "statuses": sorted({f"{x[2]}/{x[3]}" for x in trace})}
    finally:
        if kit is not None:
            kit.stop()
        be.close()


def part_a(rows, work):
    port = 48100
    combos = [(impl, kind, mode, pol) for impl in ("v8",) for kind in ("ledger", "tuf") for mode in ("blackhole", "drip")
              for pol in ("fail_closed", "bounded")]
    combos += [("v7", kind, mode, "bounded") for kind in ("ledger", "tuf") for mode in ("blackhole", "drip")]
    for impl, kind, mode, pol in combos:
        base = f"A8_{kind}_{mode}_{pol}_{impl}"
        flags, cats, blinds = [], [], []
        for i in REPS:
            port += 1
            try:
                r = availability_run(impl, kind, mode, pol, work / f"{base}_{i}", port)
            except Exception as ex:  # noqa: BLE001
                import traceback
                r = {"error": f"{type(ex).__name__}: {ex} {traceback.format_exc()[-600:]}"}
            if "error" in r:
                rows.rep(base, i, "error", error=r["error"])
                cats.append("error")
                continue
            f, b = r["time_to_flag"], r["time_to_blind"]
            flags.append(f)
            blinds.append(b)
            if impl == "v8":
                ok_f = f is not None and 6.0 <= f <= 11.0
                ok_b = (b is not None and 6.0 <= b <= 11.0) if pol == "fail_closed" else \
                    (b is not None and 16.0 <= b <= 21.5)
                cats.append("flag_and_blind_in_range" if ok_f and ok_b else f"flag {f} blind {b}")
            else:
                cats.append("late_or_never" if f is None or f > A_MAX + 5.0 else f"flag {f}")
            rows.rep(base, i, cats[-1], value=f, time_to_blind=b, recovered=r["recovered"], events=r["events"],
                     statuses=r["statuses"], n_requests=r["n_requests"])
        kn(rows, base, cats, "flag_and_blind_in_range" if impl == "v8" else "late_or_never")
        fl = [x for x in flags if x is not None]
        rows.add(f"{base}_time_to_flag_median_s", "measured", value=H.stats(fl).get("median"),
                 stats=H.stats(fl), never=sum(1 for x in flags if x is None))
        if impl == "v8":
            bl = [x for x in blinds if x is not None]
            rows.add(f"{base}_time_to_blind_median_s", "measured", value=H.stats(bl).get("median"), stats=H.stats(bl),
                     never=sum(1 for x in blinds if x is None))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["K", "T", "A"])
    a = ap.parse_args()
    t0, host0 = time.time(), H.host_info()
    rows = H.Rows()
    import tempfile
    with tempfile.TemporaryDirectory(prefix=f"p4v8_{a.part}_") as td:
        work = Path(td)
        if a.part == "K":
            H.cell(rows, "K8", lambda: part_k(rows))
        elif a.part == "T":
            H.cell(rows, "T8", lambda: part_t(rows, work))
        else:
            H.cell(rows, "A8", lambda: part_a(rows, work))
    H.write(f"harness_v8_{a.part}", rows, {"part": a.part, "reps": len(REPS), "A_max": A_MAX, "B_off": B_OFF,
                                          "interval": INTERVAL, "stall_s": STALL_S, "observe_s": OBSERVE_S}, t0, host0)


if __name__ == "__main__":
    main()
