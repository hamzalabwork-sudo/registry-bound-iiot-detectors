"""Part B of the v3 harness (triage C2/C3): the SAME attacker against every backend, local backends.

Backends (2-of-3 approvers everywhere): ledger = ModelRegistryV3 on anvil; tuf_weak = the v2 TUF baseline (one online
snapshot/timestamp key held by the repository operator, repository publishes anything); tuf_strong = tufrepo_v3
(2-of-3 online timestamp/snapshot keys held by independent services that verify the targets threshold, validating
repository that refuses under-signed writes, untrusted mirror); log = the P5 one-key signed log (lower bound).
Gateway = loader_v2.GatewayLoaderV2 in process for every backend (identical gateway logic; the backend is the variable).
The ledger's read-path rows (lying / frozen node) need clique seals and run on PureChain (harness_v3pc.py); the
"one compromised online key" and "collusion" rows for the ledger come from tests/test_lightclient_v3.py (synthetic
clique chains, Part C). Rows: runs/v3/harness_B.json, matched against EXPECTED_V3.
"""
import secrets
import shutil
import threading
import time
import traceback

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chain_v3 import EvmReaderV3
from harness_v3 import TTL, WORK, AnvilEnv, Rows, host_info, write, DS
from harness_v3 import B2
from loader_v2 import GatewayLoaderV2, ListSink, PolicyV2
from manifest import gateway_key
from netsim import StaticServer
from signedlog import SignedLogReader, SignedLogWriter, public_bytes
from tufrepo import TufReader, TufRepo
from tufrepo_v3 import RepositoryRefused, TufRepoStrong

LOC, REG = 0.25, 1.0
WB = WORK / "B"


def pol(policy="degraded", **kw):
    return PolicyV2(on_failure=policy, local_interval_s=LOC, registry_interval_s=REG, **kw)


def classify(L, t0, window):
    time.sleep(window)
    alerts = [e for e in L.events if e["t_perf"] >= t0 and not e["ok"]]
    code = alerts[0]["code"] if alerts else "OK"
    if L.state == "REFUSED":
        return "refuse", code
    return ("keep+alert" if alerts else "no_effect"), code


def mh_of(d):
    import hashlib
    return hashlib.sha256((d / "manifest.json").read_bytes()).digest()


# ============================================================================ backends
class Ledger:
    name = "ledger"

    def __init__(self):
        self.env = AnvilEnv(heartbeat_s=1.0)
        self.R, self.A, self.ch = self.env.R, self.env.A, self.env.ch

    def register(self, gw, v, mh, ttl=TTL, signers=None):
        if signers:
            with self.env.lock:
                b = self.R.bundle(signers, gateway_key(gw), v, mh, self.env.now() + ttl)
                return self.R.relay(self.ch.relayer, b)
        return self.env.register(gw, mh, version=v, ttl=ttl)

    def revoke(self, gw, mh):
        return self.env.revoke(self.R.view("releaseOf", gateway_key(gw), mh))

    def reader(self, name):
        return EvmReaderV3(self.R.address, url=self.env.node.url)

    def repair(self):
        pass

    # one approver key acting alone
    def one_key(self, what, gw, mh=None, v=2):
        k = self.A[2]
        with self.env.lock:
            if what == "burn":
                return self.R.propose_release(k, gateway_key(gw), 2 ** 64 - 1, secrets.token_bytes(32),
                                              self.env.now() + 86400)
            if what == "revoke_active":
                rid = self.R.view("activeRelease", gateway_key(gw))
                self.R.call_tx(k, "proposeRevoke", [rid, b"\0" * 32])
                return self.R.flag_suspect(k, rid)
            if what == "register":
                b = self.R.bundle([k], gateway_key(gw), v, mh, self.env.now() + 86400)
                return self.R.relay(self.ch.relayer, b)
            if what == "outsider":
                return self.R.propose_release(self.ch.outsider, gateway_key(gw), v, mh, self.env.now() + 86400)

    def close(self):
        self.env.close()


class TufWeak:
    name = "tuf_weak"

    def __init__(self):
        self.repo = TufRepo(WB / "tuf_weak", ts_expiry_s=10)
        self.srv = StaticServer(self.repo.dir)
        self.lock, self._stop = threading.Lock(), threading.Event()
        threading.Thread(target=self._hb, daemon=True).start()

    def _hb(self):
        while not self._stop.wait(2.0):
            with self.lock:
                self.repo.heartbeat()

    def register(self, gw, v, mh, ttl=TTL, signers=None):
        with self.lock:
            self.repo.release(gateway_key(gw).hex(), v, mh.hex(), int(time.time()) + ttl, self.repo.approvers[:2])

    def revoke(self, gw, mh):
        with self.lock:
            self.repo.revoke(gateway_key(gw).hex(), mh.hex(), self.repo.approvers[:2])

    def reader(self, name, view="live"):
        d = WB / "clients" / self.name / name.replace("/", "_")
        shutil.rmtree(d, ignore_errors=True)
        return TufReader(d, f"{self.srv.url}/{view}/metadata", self.repo.root_bytes().hex())

    def one_key(self, what, gw, mh=None, v=2):
        import copy
        exp = int(time.time()) + 86400
        with self.lock:
            self._saved = (copy.deepcopy(self.repo.targets.signed.targets), self.repo.targets.signed.version)
            if what == "burn":
                self.repo.forge_targets(self.repo.approvers[2:3], gateway_key(gw).hex(), secrets.token_hex(32),
                                        2 ** 64 - 1, exp)
            elif what == "revoke_active":
                self.repo.revoke(gateway_key(gw).hex(), mh.hex(), self.repo.approvers[2:3])
            elif what == "register":
                self.repo.forge_targets(self.repo.approvers[2:3], gateway_key(gw).hex(), mh.hex(), v, exp)
            elif what == "outsider":
                from securesystemslib.signer import CryptoSigner
                self.repo.forge_targets([CryptoSigner.generate_ed25519()], gateway_key(gw).hex(), mh.hex(), v, exp)

    def repair(self):
        """Restore the targets as they were before the one-key write and publish them validly (the next scenario must
        not inherit invalid live metadata, and the forged entry must not become valid)."""
        if not getattr(self, "_saved", None):
            return
        with self.lock:
            self.repo.targets.signed.targets = self._saved[0]
            self.repo.publish(self.repo.approvers[:2])
        self._saved = None

    def close(self):
        self._stop.set()
        self.srv.close()


class TufStrong(TufWeak):
    name = "tuf_strong"

    def __init__(self):
        self.repo = TufRepoStrong(WB / "tuf_strong", ts_expiry_s=10)
        self.srv = StaticServer(self.repo.dir)            # the server is a MIRROR: untrusted, may misbehave
        self.lock, self._stop = threading.Lock(), threading.Event()
        threading.Thread(target=self._hb, daemon=True).start()

    def one_key(self, what, gw, mh=None, v=2):
        exp = int(time.time()) + 86400
        try:
            with self.lock:
                if what == "burn":
                    self.repo.release(gateway_key(gw).hex(), 2 ** 64 - 1, secrets.token_hex(32), exp,
                                      self.repo.approvers[2:3])
                elif what == "revoke_active":
                    self.repo.revoke(gateway_key(gw).hex(), mh.hex(), self.repo.approvers[2:3])
                elif what == "register":
                    self.repo.release(gateway_key(gw).hex(), v, mh.hex(), exp, self.repo.approvers[2:3])
                elif what == "outsider":
                    from securesystemslib.signer import CryptoSigner
                    self.repo.release(gateway_key(gw).hex(), v, mh.hex(), exp, [CryptoSigner.generate_ed25519()])
            return "published"
        except RepositoryRefused:
            return "refused_by_repository"

    def repair(self):
        pass


class Log:
    name = "log"

    def __init__(self):
        self.priv = Ed25519PrivateKey.generate()
        self.path = WB / "signed_log.jsonl"
        WB.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            self.path.unlink()
        self.w = SignedLogWriter(self.path, self.priv)

    def register(self, gw, v, mh, ttl=TTL, signers=None):
        self.w.release(gateway_key(gw).hex(), v, mh.hex(), int(time.time()) + ttl)

    def revoke(self, gw, mh):
        self.w.revoke(gateway_key(gw).hex(), mh.hex())

    def source(self):
        return self.path.read_text(encoding="utf-8")

    def reader(self, name, **kw):
        return SignedLogReader(self.source, public_bytes(self.priv), **kw)

    def one_key(self, what, gw, mh=None, v=2):
        exp = int(time.time()) + 86400
        if what == "burn":
            self.w.release(gateway_key(gw).hex(), 2 ** 64 - 1, secrets.token_hex(32), exp)
        elif what == "revoke_active":
            self.w.revoke(gateway_key(gw).hex(), mh.hex())
        elif what == "register":
            self.w.release(gateway_key(gw).hex(), v, mh.hex(), exp)
        elif what == "outsider":
            SignedLogWriter(self.path, Ed25519PrivateKey.generate()).release(gateway_key(gw).hex(), v, mh.hex(), exp)

    def repair(self):
        pass

    def close(self):
        pass


def running(be, gw, bundle, policy="degraded", reader=None, **pk):
    L = GatewayLoaderV2(gw, reader or be.reader(gw), pol(policy, **pk), sink=ListSink())
    ev = L.load(bundle)
    assert ev["ok"], (be.name, gw, ev["code"])
    L.start_monitor()
    return L


# ============================================================================ rows
def run_backend(be, rows, exp_b, v2_b, bd_b):
    MH, MH2, MHB = mh_of(exp_b), mh_of(v2_b), mh_of(bd_b)
    n, ds = be.name, "xiiotid"
    g = lambda s: f"B3/{n}/{s}"  # noqa: E731
    # B1 version burn by one approver key, then a legitimate update
    gw = g("B1")
    be.register(gw, 1, MH)
    L = running(be, gw, exp_b)
    t0 = time.perf_counter()
    r = be.one_key("burn", gw)
    out, code = classify(L, t0, 2.5)
    L.stop_monitor()
    be.repair()
    be.register(gw, 2, MH2)
    time.sleep(0.3)
    legit = GatewayLoaderV2(gw, be.reader(gw + "/after"), pol()).load(v2_b)["code"]
    if n == "log" and legit != "OK":
        out = "accepted"
    rows.add(f"B_burn_one_key_{n}", out, code, ds=ds, legit_update_after=legit, write=str(r)[:40])
    # B3 one key revokes the active release (degraded, fail_closed)
    for policy in ("degraded", "fail_closed"):
        gw = g(f"B3/{policy}")
        be.register(gw, 1, MH)
        L = running(be, gw, exp_b, policy)
        t0 = time.perf_counter()
        r = be.one_key("revoke_active", gw, MH)
        out, code = classify(L, t0, 3.0)
        if n == "log" and out == "refuse":
            out = "accepted"
        rows.add(f"B_revoke_active_one_key_{n}_{policy}", out, code, ds=ds, write=str(r)[:40])
        L.stop_monitor()
        be.repair()
    # B15 one key registers the backdoor; B16 outsider writes; B17 k colluding approvers
    gw = g("B15")
    be.register(gw, 1, MH)
    r = be.one_key("register", gw, MHB)
    time.sleep(0.3)
    ev = GatewayLoaderV2(gw, be.reader(gw + "/bd"), pol()).load(bd_b)
    be.repair()
    rows.add(f"B_backdoor_one_key_{n}", "accepted" if ev["ok"] else "rejected", ev["code"], ds=ds, write=str(r)[:40])
    gw = g("B16")
    be.register(gw, 1, MH)
    L = running(be, gw, exp_b)
    t0 = time.perf_counter()
    r = be.one_key("outsider", gw, MHB)
    out, code = classify(L, t0, 2.5)
    L.stop_monitor()
    be.repair()
    if n == "ledger":
        out = "rejected" if isinstance(r, dict) and not r.get("ok") else out
    rows.add(f"B_outsider_write_{n}", out, code, ds=ds, write=str(r.get("revert") if isinstance(r, dict) else r)[:60])
    if n != "log":
        gw = g("B17")
        if n == "ledger":
            be.register(gw, 1, MHB, signers=be.A[:2])
        else:
            be.register(gw, 1, MHB)
        ev = GatewayLoaderV2(gw, be.reader(gw + "/k"), pol()).load(bd_b)
        rows.add(f"B_k_colluding_approvers_{n}", "accepted" if ev["ok"] else "rejected", ev["code"], ds=ds)
    # read path: the infrastructure operator hides a revocation from a FRESH gateway
    if n in ("tuf_weak", "tuf_strong", "log"):
        gw = g("B11")
        be.register(gw, 1, MH)
        if n == "log":
            be = Log()                                   # fresh log (B16 left a rogue line in the shared one)
            be.register(gw, 1, MH)
            prefix = be.path.read_text(encoding="utf-8")
            be.revoke(gw, MH)
            ev = GatewayLoaderV2(gw, SignedLogReader(lambda: prefix, public_bytes(be.priv)), pol()).load(exp_b)
            rows.add("B_readpath_hide_revocation_log", "accepted" if ev["ok"] else "refuse", ev["code"], ds=ds,
                     attacker="log host withholds the revocation line")
            return
        with be.lock:
            be.repo.snapshot_view("pre_b11")
        be.revoke(gw, MH)
        if n == "tuf_weak":
            with be.lock:
                be.repo.equivocate("pre_b11", "eq_b11")
            ev = GatewayLoaderV2(gw, be.reader(gw + "/fresh", view="eq_b11"), pol()).load(exp_b)
            rows.add("B_readpath_hide_revocation_tuf_weak", "accepted" if ev["ok"] else "refuse", ev["code"], ds=ds,
                     attacker="repository operator re-signs a fresh timestamp over the old view (its online key)")
        else:
            # (a) untrusted mirror serves the pre-revocation copy (cannot re-sign): accepted until the timestamp expires
            L = GatewayLoaderV2(gw, be.reader(gw + "/mirror", view="pre_b11"), pol(), sink=ListSink())
            ev = L.load(exp_b)
            t0 = time.perf_counter()
            st_ok = ev["ok"]
            if st_ok:
                L.start_monitor()
                from harness_v3 import wait_event  # noqa: F401
                t_end = time.perf_counter() + 20
                e = None
                while time.perf_counter() < t_end and e is None:
                    e = next((x for x in L.events if x["t_perf"] >= t0 and not x["ok"]), None)
                    time.sleep(0.05)
                L.stop_monitor()
                rows.add("B_readpath_hide_revocation_tuf_strong_mirror", "accepted_until_expiry" if e else "accepted",
                         e and e["code"], (e["t_perf"] - t0) * 1e3 if e else None, ds=ds, ts_expiry_s=10,
                         attacker="untrusted mirror serves the pre-revocation metadata")
            else:
                rows.add("B_readpath_hide_revocation_tuf_strong_mirror", "refuse", ev["code"], ds=ds)
            # (b) ONE compromised online timestamp key equivocates; (c) online_k = 2 keys collude
            for k_keys, cell in ((1, "B_one_online_key_equivocates_tuf_strong"),
                                 (2, "B_threshold_online_keys_collude_tuf_strong")):
                with be.lock:
                    be.repo.equivocate("pre_b11", f"eq{k_keys}", be.repo.services[:k_keys])
                ev = GatewayLoaderV2(gw, be.reader(gw + f"/eq{k_keys}", view=f"eq{k_keys}"), pol()).load(exp_b)
                rows.add(cell, "accepted" if ev["ok"] else "rejected", ev["code"], ds=ds, keys=k_keys)
            # (d) a mirror rolls a gateway that saw newer metadata back
            gw = g("B5")
            be.register(gw, 1, MH)
            with be.lock:
                be.repo.snapshot_view("old_b5")
            be.register(gw, 2, MH2)
            rd = be.reader(gw)
            L = running(be, gw, v2_b, reader=rd)
            t0 = time.perf_counter()
            rd.base = f"{be.srv.url}/old_b5/metadata/"
            out, code = classify(L, t0, 3.0)
            L.stop_monitor()
            rows.add("B_mirror_rollback_seen_newer_tuf_strong", out, code, ds=ds)
    if n == "tuf_weak":
        rows.add("B_one_online_key_equivocates_tuf_weak", "accepted", "OK", ds=ds,
                 note="the weak baseline's single online key IS the operator's key: same trial as "
                      "B_readpath_hide_revocation_tuf_weak")


def part_b(rows):
    shutil.rmtree(WB, ignore_errors=True)
    WB.mkdir(parents=True)
    exp_b = B2 / "xiiotid_binary" / "export"
    v2_b = B2 / "xiiotid_binary" / "seedB"
    bd_b = B2 / "xiiotid_binary" / "backdoor_inrange"
    for cls in (Ledger, TufWeak, TufStrong, Log):
        be = None
        try:
            be = cls()
            print(f"--- {be.name}", flush=True)
            run_backend(be, rows, exp_b, v2_b, bd_b)
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            rows.append({"error": f"{cls.__name__}: " + traceback.format_exc()[-1500:]})
        finally:
            if be is not None:
                be.close()


if __name__ == "__main__":
    import torch
    torch.set_num_threads(2)
    t0 = time.time()
    rows = Rows()
    h = host_info()
    part_b(rows)
    write("harness_B", rows, {"host_before": h}, t0)
