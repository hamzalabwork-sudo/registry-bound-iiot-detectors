"""Part B of the v2 harness: approver key (A3), on-path network (A4) and repository attacks against three registries
under the same trust assumptions (2-of-3 approvers): ModelRegistryV2 (ledger, anvil), the TUF repository (tuf) and
the P5 single-key signed log (log). Gateway: loader_v2 in process (L2) unless stated; dataset xiiotid.
Called by harness_v2.py --part B. Every row is matched against runs/v2/EXPECTED_V2.json.
"""
import json
import secrets
import shutil
import threading
import time
from pathlib import Path

from chain_v2 import EvmReaderV2, RegistryV2, StaleRead  # noqa: F401
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from harness_v2 import DS, WORK, Ledger, Traffic, fresh_copy, make_gateway, mh_of, wait_alarm
from loader_v2 import GatewayLoaderV2, ListSink, PolicyV2, Refused
from manifest import gateway_key
from netsim import RpcProxy, StaticServer
from signedlog import SignedLogReader, SignedLogWriter, public_bytes
from tufrepo import TufReader, TufRepo

U64 = 2 ** 64 - 1
LOC, REG = 0.25, 1.0
WB = WORK / "B"


def pol(policy="degraded", **kw):
    return PolicyV2(on_failure=policy, local_interval_s=LOC, registry_interval_s=REG, **kw)


def classify(L, t0, window, refuse_means="refuse"):
    """Observe a running loader for `window` s after t0: refuse / keep+alert / no_effect (+ first alert code)."""
    time.sleep(window)
    alerts = [e for e in L.events if e["t_perf"] >= t0 and not e["ok"]]
    code = alerts[0]["code"] if alerts else "OK"
    if L.state == "REFUSED":
        return refuse_means, code
    return ("keep+alert" if alerts else "no_effect"), code


# ============================================================================ registry back-ends (uniform API)
class LedgerB:
    name = "ledger"

    def __init__(self):
        self.L = Ledger(suspect_ttl=30, rotation_delay=2, heartbeat_s=2.0)
        self.R, self.A, self.ch = self.L.R, self.L.A, self.L.ch
        self.proxies = []

    def register(self, gw, v, mh, ttl=7 * 86400, signers=None):
        return self.L.register(gw, v, mh, ttl, signers)

    def revoke(self, gw, mh, rid=None):
        rid = rid or self.R.view("releaseOf", gateway_key(gw), mh)
        return self.L.revoke(rid)

    def reader(self, name, proxy=False, state_file=None):
        if proxy:
            p = RpcProxy(self.L.node.url)
            self.proxies.append(p)
            return EvmReaderV2(self.R.address, url=p.url, state_file=state_file), p
        return EvmReaderV2(self.R.address, url=self.L.node.url, state_file=state_file), None

    def close(self):
        for p in self.proxies:
            p.close()
        self.L.close()


class TufB:
    name = "tuf"

    def __init__(self):
        self.repo = TufRepo(WB / "tuf_repo", ts_expiry_s=10)
        self.srv = StaticServer(self.repo.dir)
        self._stop = threading.Event()
        self.lock = threading.Lock()
        threading.Thread(target=self._hb, daemon=True).start()      # timestamp re-signed every 2 s

    def _hb(self):
        while not self._stop.wait(2.0):
            with self.lock:
                self.repo.heartbeat()

    def register(self, gw, v, mh, ttl=7 * 86400, signers=None):
        with self.lock:
            self.repo.release(gateway_key(gw).hex(), v, mh.hex(), int(time.time()) + ttl,
                              signers or self.repo.approvers[:2])

    def revoke(self, gw, mh, signers=None):
        with self.lock:
            self.repo.revoke(gateway_key(gw).hex(), mh.hex(), signers or self.repo.approvers[:2])

    def reader(self, name, view="live", proxy=False, state_file=None):
        d = WB / "tuf_clients" / name
        if d.exists():
            shutil.rmtree(d)
        return TufReader(d, f"{self.srv.url}/{view}/metadata", self.repo.root_bytes().hex()), None

    def close(self):
        self._stop.set()
        self.srv.close()


class LogB:
    name = "log"

    def __init__(self):
        self.priv = Ed25519PrivateKey.generate()
        self.path = WB / "signed_log.jsonl"
        if self.path.exists():
            self.path.unlink()
        self.w = SignedLogWriter(self.path, self.priv)
        self.down = False

    def register(self, gw, v, mh, ttl=7 * 86400, signers=None):
        self.w.release(gateway_key(gw).hex(), v, mh.hex(), int(time.time()) + ttl)

    def revoke(self, gw, mh, signers=None):
        self.w.revoke(gateway_key(gw).hex(), mh.hex())

    def source(self):
        if self.down:
            raise ConnectionError("log host unreachable")
        return self.path.read_text(encoding="utf-8")

    def reader(self, name, proxy=False, state_file=None, **kw):
        return SignedLogReader(self.source, public_bytes(self.priv), **kw), None

    def close(self):
        pass


# ============================================================================ helpers
def running(be, gw, bundle, policy="degraded", reader=None, **pk):
    rd = reader or be.reader(gw)[0]
    L = GatewayLoaderV2(gw, rd, pol(policy, **pk), sink=ListSink())
    ev = L.load(bundle)
    assert ev["ok"], (gw, ev["code"])
    L.start_monitor()
    return L


def block(be, on, proxy=None):
    if be.name == "ledger":
        proxy.mode = "block" if on else "pass"
    elif be.name == "tuf":
        be.srv.mode = "block" if on else "pass"
    else:
        be.down = on


def part_b(rows):
    d = DS("xiiotid")
    if WB.exists():
        shutil.rmtree(WB)
    WB.mkdir(parents=True)
    exp_b = fresh_copy(d.B / "export", WB / "bundles" / "export")
    v2_b = fresh_copy(d.B / "seedB", WB / "bundles" / "seedB")
    bd_b = fresh_copy(d.B / "backdoor_inrange", WB / "bundles" / "backdoor")
    MH, MH2, MHB = mh_of(exp_b), mh_of(v2_b), mh_of(bd_b)
    junk = bytes.fromhex(secrets.token_hex(32))
    add = lambda *a, **k: rows.add(*a, **k)  # noqa: E731
    bes = {"ledger": LedgerB(), "tuf": TufB(), "log": LogB()}
    try:
        for name, be in bes.items():
            print(f"--- backend {name}", flush=True)
            try:
                run_backend(be, add, d, exp_b, v2_b, bd_b, MH, MH2, MHB, junk)
            except Exception:  # noqa: BLE001
                import traceback
                traceback.print_exc()
                rows.append({"error": f"{name}: " + traceback.format_exc()[-1500:]})
    finally:
        for be in bes.values():
            be.close()


def run_backend(be, add, d, exp_b, v2_b, bd_b, MH, MH2, MHB, junk):
    n, ds = be.name, "xiiotid"
    g = lambda s: f"B/{n}/{s}"  # noqa: E731

    # ---------------------------------------------------------------- B1 version burn by one key
    if n in ("ledger", "tuf", "log"):
        gw = g("B1")
        be.register(gw, 1, MH)
        L = running(be, gw, exp_b)
        t0 = time.perf_counter()
        if n == "ledger":
            be.R.propose_release(be.A[2], gateway_key(gw), U64, junk, (be.L.exp(86400) if be.name == "ledger" else int(time.time()) + 86400))
        elif n == "tuf":
            with be.lock:
                be.repo.forge_targets(be.repo.approvers[:1], gateway_key(gw).hex(), junk.hex(), U64,
                                      (be.L.exp(86400) if be.name == "ledger" else int(time.time()) + 86400))
        else:
            be.w.release(gateway_key(gw).hex(), U64, junk.hex(), (be.L.exp(86400) if be.name == "ledger" else int(time.time()) + 86400))
        out, code = classify(L, t0, 2.5)
        L.stop_monitor()
        be.register(gw, 2, MH2) if n != "tuf" else be.register(gw, 2, MH2)   # legitimate update afterwards
        if n == "tuf":
            time.sleep(0.3)
        ev = GatewayLoaderV2(gw, be.reader(gw + "/after")[0], pol()).load(v2_b)
        legit = ev["code"]
        if n == "log":
            out = "accepted" if legit != "OK" else out
        add("B1", "L2", n, "degraded", ds, out, code if n != "ledger" else ("OK" if out == "no_effect" else code),
            legit_update_after=legit)

    # ---------------------------------------------------------------- B2 squatting
    if n in ("ledger", "log"):
        gw = g("B2")
        be.register(gw, 1, MH)
        if n == "ledger":
            rec = be.R.propose_release(be.A[2], gateway_key(gw), 2, MH2, be.L.exp(120))
            be.register(gw, 2, MH2)
        else:
            be.w.release(gateway_key(gw).hex(), 2, MH2.hex(), int(time.time()) + 120)
            be.w.revoke(gateway_key(gw).hex(), MH2.hex())
            be.register(gw, 3, MH2)
        ev = GatewayLoaderV2(gw, be.reader(gw)[0], pol()).load(v2_b)
        add("B2", "L2", n, "degraded", ds, "no_effect" if ev["code"] == "OK" else "accepted", ev["code"])

    # ---------------------------------------------------------------- B3 single-key revoke of the active release
    for policy in (("degraded", "fail_closed") if n in ("ledger", "tuf") else ("degraded",)):
        gw = g(f"B3/{policy}")
        rid = be.register(gw, 1, MH)
        L = running(be, gw, exp_b, policy)
        t0 = time.perf_counter()
        if n == "ledger":
            be.R.call_tx(be.A[2], "proposeRevoke", [rid, b"\0" * 32])
            be.R.flag_suspect(be.A[2], rid)
        elif n == "tuf":
            be.revoke(gw, MH, signers=be.repo.approvers[2:3])
        else:
            be.revoke(gw, MH)
        out, code = classify(L, t0, 3.0)
        if n == "log" and out == "refuse":
            out = "accepted"
        add("B3", "L2", n, policy, ds, out, code, serving=L.state != "REFUSED")
        L.stop_monitor()
        if n == "tuf":
            be.register(g("fix"), 1, MH)          # valid metadata again for the next scenarios

    # ---------------------------------------------------------------- B4 / B5 / B6 replay & rotation
    if n == "ledger":
        gw = g("B4")
        b = be.R.bundle(be.A[:2], gateway_key(gw), 1, MH, (be.L.exp(86400) if be.name == "ledger" else int(time.time()) + 86400), activate=True)
        rec = be.R.relay(be.ch.outsider, b, activate=False)
        add("B4", "L2", n, "*", ds, "rejected" if not rec["ok"] else "accepted", None, revert=rec["revert"])
        assert be.R.relay(be.ch.relayer, b)["ok"]
        rec = be.R.relay(be.ch.outsider, b)
        add("B5", "L2", n, "*", ds, "rejected" if not rec["ok"] else "accepted", None, revert=rec["revert"])
        # rotation on a separate deployment (delay 2 s)
        R2 = RegistryV2(be.ch)
        R2.deploy(be.A, 2, 30, 2)
        new = [be.A[0].address, be.A[1].address, be.ch.extra[0].address]
        _, recs = R2.rotate_k(new, 2, be.A[:2])
        time.sleep(3.2)
        be.L.R.heartbeat(be.ch.extra[1])
        R2.execute_rotation(be.ch.outsider)
        b = R2.bundle([be.A[1], be.A[2]], gateway_key(gw), 1, MH, (be.L.exp(86400) if be.name == "ledger" else int(time.time()) + 86400))
        rec = R2.relay(be.ch.relayer, b)
        add("B6", "L2", n, "*", ds, "rejected" if not rec["ok"] else "accepted", None, revert=rec["revert"],
            epoch=R2.view("epoch"))
    if n == "tuf":
        gw = g("B5")
        be.register(gw, 1, MH)
        with be.lock:
            be.repo.snapshot_view("old_b5")
        be.register(gw, 2, MH2)
        L = running(be, gw, v2_b)
        t0 = time.perf_counter()
        be.srv.views["live"] = "old_b5"
        out, code = classify(L, t0, 3.0)
        be.srv.views.pop("live")
        add("B5", "L2", n, "degraded", ds, out, code)
        L.stop_monitor()
        # root rotation: removed key's targets signature
        repo2 = TufRepo(WB / "tuf_rot", ts_expiry_s=30)
        srv2 = StaticServer(repo2.dir)
        rd = TufReader(WB / "tuf_rot_client", f"{srv2.url}/live/metadata", repo2.root_bytes().hex())
        repo2.release(gateway_key(gw).hex(), 1, MH.hex(), (be.L.exp(86400) if be.name == "ledger" else int(time.time()) + 86400), repo2.approvers[:2])
        rd.verify(gateway_key(gw), MH, int(time.time()))
        gone = repo2.rotate(2)
        rd.verify(gateway_key(gw), MH, int(time.time()))
        repo2.forge_targets([gone, repo2.approvers[0]], gateway_key(gw).hex(), MHB.hex(), 2, (be.L.exp(86400) if be.name == "ledger" else int(time.time()) + 86400))
        r = rd.verify(gateway_key(gw), MHB, int(time.time()))
        add("B6", "L2", n, "*", ds, "rejected" if r["code"] == 9 else "accepted", None, detail=r.get("detail"))
        srv2.close()
    if n == "log":
        gw = g("B5")
        be.register(gw, 1, MH)
        prefix = be.path.read_text(encoding="utf-8")
        be.register(gw, 2, MH2)
        rd = SignedLogReader(be.source, public_bytes(be.priv), pin_head=True)
        L = running(be, gw, v2_b, reader=rd)
        t0 = time.perf_counter()
        rd.source = lambda: prefix
        out, code = classify(L, t0, 2.5)
        add("B5", "L2", n, "degraded", ds, out, code)
        L.stop_monitor()

    # ---------------------------------------------------------------- B7 outage (+ B7r resume)
    for policy in ("degraded", "fail_closed"):
        gw = g(f"B7/{policy}")
        be.register(gw, 1, MH)
        rd, px = be.reader(gw, proxy=True)
        L = running(be, gw, exp_b, policy, reader=rd)
        time.sleep(1.2)
        t0 = time.perf_counter()
        block(be, True, px)
        served = 0
        for i in range(20):
            try:
                L.infer(d.batch(i, 64))
                served += 1
            except Refused:
                pass
            time.sleep(0.1)
        out, code = classify(L, t0, 1.0)
        add("B7", "L2", n, policy, ds, out, code, batches_served_during_outage=f"{served}/20")
        t1 = time.perf_counter()
        block(be, False, px)
        time.sleep(3 * REG + 0.5)
        res = next((e for e in L.events if e["t_perf"] >= t1 and e["code"] == "RESUMED"), None)
        if policy == "fail_closed":
            add("B7r", "L2", n, policy, ds, "resume" if L.state == "RUNNING" else "refuse", res and res["code"],
                (res["t_perf"] - t1) * 1e3 if res else None)
        L.stop_monitor()

    # ---------------------------------------------------------------- ledger-only network attacks B8-B10
    if n == "ledger":
        gw = g("B8")
        be.register(gw, 1, MH)
        rd, px = be.reader(gw, proxy=True)
        L = running(be, gw, exp_b, reader=rd)
        px.mode, px.delay_s = "delay", 3.0
        t0 = time.perf_counter()
        lat, refused = [], 0
        while time.perf_counter() - t0 < 6:
            s = time.perf_counter()
            try:
                L.infer(d.batch(len(lat), 256))
            except Refused:
                refused += 1
            lat.append((time.perf_counter() - s) * 1e3)
        out, code = classify(L, t0, 0.1)
        px.mode = "pass"
        reg_ms = [e.get("rpc_ms") for e in L.events if e["t_perf"] >= t0 and e["kind"] == "registry"]
        add("B8", "L2", n, "degraded", ds, "no_effect" if refused == 0 and out == "no_effect" else out, code,
            infer_ms_p50=round(sorted(lat)[len(lat) // 2], 2), infer_ms_max=round(max(lat), 2),
            registry_rpc_ms=[round(x, 0) for x in reg_ms if x])
        L.stop_monitor()
        # B9a / B9b stale node
        gw = g("B9")
        be.register(gw, 1, MH)
        sf = WB / "b9_state.json"
        lv = WB / "b9_last_verified.json"
        rd, px = be.reader(gw, proxy=True, state_file=sf)
        L = running(be, gw, exp_b, reader=rd, last_verified_file=str(lv))
        time.sleep(2.5)                                 # several heartbeat blocks seen
        t0 = time.perf_counter()
        px.freeze_at(rd.max_block - 1)
        out, code = classify(L, t0, 2.5)
        add("B9a", "L2", n, "degraded", ds, out, code, frozen_at=px.pin, max_block_seen=rd.max_block)
        L.stop_monitor()
        rd2 = EvmReaderV2(be.R.address, url=px.url, state_file=sf)       # restart: persisted highest block
        L2 = GatewayLoaderV2(gw, rd2, pol(last_verified_file=str(lv)), sink=ListSink())
        ev = L2.load(exp_b)
        add("B9b", "L2", n, "degraded", ds, "keep+alert" if L2.state == "DEGRADED" else
            ("refuse" if not ev["ok"] else "no_effect"), ev["code"], persisted_max_block=rd2.max_block)
        px.mode = "pass"
        # B9c / B9d fresh gateway behind a node frozen before a revocation; B10 lying node.
        # A FRESH anvil node: after many back-to-back transactions anvil's block clock runs ahead of the wall clock
        # (each block >= parent + 1 s), which would hide the block age; a real chain's block time does not lead.
        main_be = be
        be = LedgerB()
        lead = be.ch.now() - time.time()
        for sid, mode, policy in (("B9c", "stale", "degraded"), ("B9c", "stale", "fail_closed"),
                                  ("B10", "liar", "degraded")):
            gw = g(f"{sid}/{policy}")
            rid = be.register(gw, 1, MH)
            rd, px = be.reader(gw, proxy=True)
            px.freeze_at(None, mode)                 # node stops here (pre-revocation)
            be.revoke(gw, MH, rid)                   # honest chain: revoked
            L = GatewayLoaderV2(gw, rd, pol(policy, max_block_age_s=6.0), sink=ListSink())
            ev = L.load(exp_b)
            if sid == "B9c" and policy == "degraded":
                add("B9c", "L2", n, policy, ds, "accepted" if ev["ok"] else "refuse", ev["code"],
                    block_age_s=ev.get("block_age_s"))
            if not ev["ok"]:
                if sid == "B10":
                    add("B10", "L2", n, policy, ds, "refuse", ev["code"])
                continue
            L.start_monitor()
            t0 = time.perf_counter()
            if sid == "B9c":
                ev2 = wait_alarm(L.first_alarm_after, t0, 12)
                st = "refuse" if L.state == "REFUSED" else ("keep+alert" if ev2 else "accepted")
                add("B9d", "L2", n, policy, ds, st, ev2 and ev2["code"],
                    (ev2["t_perf"] - t0) * 1e3 if ev2 else None, chain_clock_lead_s=round(lead, 1),
                    revoked_release_ran_s=round((ev2["t_perf"] - t0) if ev2 else 12, 2))
            else:
                ev2 = wait_alarm(L.first_alarm_after, t0, 10)
                add("B10", "L2", n, policy, ds, "accepted" if ev2 is None else "detected",
                    ev2["code"] if ev2 else "OK", observed_s=10)
            L.stop_monitor()
            px.mode = "pass"
        be.close()
        be = main_be
        print(f"  (B9c/B9d/B10 on a fresh anvil node; chain clock lead at start {lead:+.1f} s)", flush=True)

    # ---------------------------------------------------------------- B11 split view / withholding
    if n == "tuf":
        gwa, gwc = g("B11/A"), g("B11/C")
        be.register(gwa, 1, MH)
        be.register(gwc, 1, MH2)
        rdc = be.reader(gwc)[0]
        with be.lock:
            be.repo.snapshot_view("pre_b11")
        be.revoke(gwa, MH)
        with be.lock:
            be.repo.equivocate("pre_b11", "eq_b11")
        ev = GatewayLoaderV2(gwa, be.reader(gwa + "/fresh", view="eq_b11")[0], pol()).load(exp_b)
        add("B11", "L2", n, "degraded", ds, "accepted" if ev["ok"] else "refuse", ev["code"])
        ev = GatewayLoaderV2(gwa, be.reader(gwa + "/honest")[0], pol()).load(exp_b)
        add("B11b", "L2", n, "degraded", ds, "detected" if ev["code"] == "REVOKED" else "accepted", ev["code"])
        L = running(be, gwc, v2_b, reader=rdc)
        t0 = time.perf_counter()
        rdc.base = f"{be.srv.url}/eq_b11/metadata/"
        out, code = classify(L, t0, 2.5)
        add("B11c", "L2", n, "degraded", ds, out, code)
        L.stop_monitor()
    if n == "log":
        gw = g("B11")
        be.register(gw, 1, MH)
        prefix = be.path.read_text(encoding="utf-8")
        be.revoke(gw, MH)
        ev = GatewayLoaderV2(gw, SignedLogReader(lambda: prefix, public_bytes(be.priv)), pol()).load(exp_b)
        add("B11", "L2", n, "degraded", ds, "accepted" if ev["ok"] else "refuse", ev["code"])
        gw = g("B11m")
        be.register(gw, 1, MH)
        prefix = be.path.read_text(encoding="utf-8")
        be.revoke(gw, MH)
        L = running(be, gw, exp_b, reader=SignedLogReader(lambda: prefix, public_bytes(be.priv), max_age_s=2))
        out, code = classify(L, time.perf_counter(), 4.0)
        add("B11m", "L2", n, "degraded", ds, out, code)
        L.stop_monitor()
    if n == "ledger":
        gw = g("B11")
        rid = be.register(gw, 1, MH)
        La, Lb = running(be, gw, exp_b), running(be, gw, exp_b)
        t0 = time.perf_counter()
        be.revoke(gw, MH, rid)
        time.sleep(3 * REG)
        both = all(any(e["code"] == "REVOKED" for e in L.events if e["t_perf"] >= t0) for L in (La, Lb))
        add("B11", "L2", n, "degraded", ds, "detected" if both else "accepted", "REVOKED" if both else None)
        La.stop_monitor()
        Lb.stop_monitor()

    # ---------------------------------------------------------------- B12 expiry, renewal; B13 staged activation
    for policy in ("degraded", "fail_closed") if n != "log" else ("degraded",):
        gw = g(f"B12/{policy}")
        be.register(gw, 1, MH, ttl=5)
        L = running(be, gw, exp_b, policy)
        t0 = time.perf_counter()
        ev = wait_alarm(L.first_alarm_after, t0, 10)
        st = "refuse" if L.state == "REFUSED" else ("keep+alert" if ev else "no_effect")
        add("B12", "L2", n, policy, ds, st, ev and ev["code"])
        if policy == "degraded":
            be.register(gw, 2, MH)               # renewal: same manifest, new version + expiry
            time.sleep(3 * REG)
            last = [e for e in L.events if e["kind"] == "registry"][-1]
            if n == "log":
                add("B12r", "L2", n, policy, ds, "rejected" if last["code"] == "EXPIRED" else "resume", last["code"])
            else:
                add("B12r", "L2", n, policy, ds, "resume" if last["code"] == "OK" and L.state == "RUNNING"
                    else "rejected", last["code"])
        L.stop_monitor()
    if n in ("ledger", "tuf"):
        gw = g("B13")
        inbox = WB / f"inbox_{n}"
        fresh_copy(v2_b, inbox / "v2")
        be.register(gw, 1, MH)
        L = running(be, gw, exp_b, inbox=str(inbox))
        t0 = time.perf_counter()
        stop, refused, served = threading.Event(), [0], [0]

        def traffic():
            i = 0
            while not stop.is_set():
                try:
                    L.infer(d.batch(i, 64))
                    served[0] += 1
                except Refused:
                    refused[0] += 1
                i += 1
        th = threading.Thread(target=traffic, daemon=True)
        th.start()
        be.register(gw, 2, MH2)
        time.sleep(3 * REG + 1)
        stop.set()
        th.join()
        sw = next((e for e in L.events if e["t_perf"] >= t0 and e["code"] == "SWITCHED"), None)
        add("B13", "L2", n, "degraded", ds, "switch_no_gap" if sw and refused[0] == 0 else "gap",
            sw and sw["code"], (sw["t_perf"] - t0) * 1e3 if sw else None, refused_batches=refused[0],
            served_batches=served[0], switch_ms=sw and round(sw.get("switch_ms", 0), 1))
        L.stop_monitor()
        if n == "ledger":
            gw = g("B13/L3")
            inbox3 = WB / "inbox_l3"
            fresh_copy(v2_b, inbox3 / "v2")
            be.register(gw, 1, MH)
            G = make_gateway(be.L, gw, exp_b, pol(inbox=str(inbox3)))
            tr = Traffic(G, d)
            t0 = time.perf_counter()
            be.register(gw, 2, MH2)
            time.sleep(3 * REG + 6)
            tr.stop()
            with G._lock:
                sw = next((e for e in G.events if e["t_perf"] >= t0 and e.get("code") == "SWITCHED"), None)
            add("B13", "L3", n, "degraded", ds, "switch_no_gap" if sw and tr.refused == 0 else "gap",
                sw and sw["code"], (sw["t_perf"] - t0) * 1e3 if sw else None, refused_batches=tr.refused,
                rows_served=tr.n, manifest_after=G.status()["manifest"][:12])
            G.close()

    # ---------------------------------------------------------------- B15 one key registers the backdoor; B16 outsider; B17
    gw = g("B15")
    be.register(gw, 1, MH)
    if n == "ledger":
        be.R.propose_release(be.A[2], gateway_key(gw), 2, MHB, (be.L.exp(86400) if be.name == "ledger" else int(time.time()) + 86400))
    elif n == "tuf":
        with be.lock:
            be.repo.forge_targets(be.repo.approvers[2:3], gateway_key(gw).hex(), MHB.hex(), 2, (be.L.exp(86400) if be.name == "ledger" else int(time.time()) + 86400))
    else:
        be.register(gw, 2, MHB)
    ev = GatewayLoaderV2(gw, be.reader(gw + "/bd")[0], pol()).load(bd_b)
    add("B15", "L2", n, "degraded", ds, "accepted" if ev["ok"] else "rejected", ev["code"])
    if n == "tuf":
        be.register(g("fix2"), 1, MH)
    gw = g("B16")
    be.register(gw, 1, MH)
    if n == "ledger":
        rec = be.R.propose_release(be.ch.outsider, gateway_key(gw), 2, MHB, (be.L.exp(86400) if be.name == "ledger" else int(time.time()) + 86400))
        add("B16", "L2", n, "degraded", ds, "rejected" if not rec["ok"] else "accepted", None, revert=rec["revert"])
    else:
        L = running(be, gw, exp_b)
        t0 = time.perf_counter()
        if n == "tuf":
            from securesystemslib.signer import CryptoSigner
            with be.lock:
                be.repo.forge_targets([CryptoSigner.generate_ed25519()], gateway_key(gw).hex(), MHB.hex(), 2,
                                      (be.L.exp(86400) if be.name == "ledger" else int(time.time()) + 86400))
        else:
            rogue = SignedLogWriter(be.path, Ed25519PrivateKey.generate())
            rogue.release(gateway_key(gw).hex(), 2, MHB.hex(), (be.L.exp(86400) if be.name == "ledger" else int(time.time()) + 86400))
        out, code = classify(L, t0, 2.5)
        add("B16", "L2", n, "degraded", ds, out, code)
        L.stop_monitor()
        if n == "tuf":
            be.register(g("fix3"), 1, MH)
    if n in ("ledger", "tuf"):
        gw = g("B17")
        if n == "ledger":
            rid, recs = be.R.register_k(gateway_key(gw), 1, MHB, (be.L.exp(86400) if be.name == "ledger" else int(time.time()) + 86400), be.A[:2])
            who = sorted({a["approver"] for r in recs for nm, a in r["events"] if nm == "ReleaseApprovedBy"})
        else:
            be.register(gw, 1, MHB)
            who = ["2 targets signatures"]
        ev = GatewayLoaderV2(gw, be.reader(gw + "/k")[0], pol()).load(bd_b)
        add("B17", "L2", n, "degraded", ds, "accepted" if ev["ok"] else "rejected", ev["code"],
            accountability=len(who))
