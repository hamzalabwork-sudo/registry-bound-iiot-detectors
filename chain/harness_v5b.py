"""v5 harness, desktop gateway / readers over BOTH backends (round-4 item 3, 7, 8, 11):
  deploy   ModelRegistryV5 on PureChain with fresh v5 test keys; trust-anchor file (sealer set from the operator's
           pin, epoch-0 approvers, registry address, runtime-code hash, checkpoint) signed by k approvers; the s28 TUF
           repository root -> TUF anchor (both provisioned to gateways as files)
  B        same gateway cells over the ledger (PureChain, HTTPS) and TUF (s28 repository, HTTPS): boot, revocation
           latency (n = 5), withheld revocation pushed over the plant channel, TUF mirror serving an old timestamp
  W        bytes per read / per day at 1 s, 10 s, 60 s read intervals, socket level, both backends over HTTPS,
           3 concurrent readers per configuration, one heartbeat transaction / timestamp signing every 10 s
  FL       fleet: 20 concurrent readers per backend (4 processes x 5 threads), propagation latency of 5 revocations
  E        extractor binding and cross-feature consistency flags at the gateway
  CD       desktop costs (as Part C on s28)

  python harness_v5b.py --part deploy|B|W|FL|E|CD
s28 TUF server: started over ssh (tuf_v5.py serve, port 28443, self-signed CA pinned by the anchor); control calls are
HMAC-authenticated with a key generated for this run (runs/v5/work/tuf_ctl.key, deleted with the work dir).
"""
import argparse
import base64
import json
import os
import random
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np  # noqa: E402

import channel_v5 as C  # noqa: E402
import formats_v5 as F  # noqa: E402
import harness_v5_common as H  # noqa: E402
import lightclient_v5 as LC  # noqa: E402
import tuf_v5 as T  # noqa: E402
from manifest import gateway_key  # noqa: E402
from netsim_v5 import ProxyV5  # noqa: E402

S28 = "202.31.134.217"
TUF_PORT = 28443
TUF_URL = f"https://{S28}:{TUF_PORT}/metadata/"
CTL_URL = f"https://{S28}:{TUF_PORT}/"
WORK = H.RUNS / "work"
PC_URL = "https://purechainnode.com"


def ctl_key():
    return (WORK / "tuf_ctl.key").read_bytes().strip()


# ---------------------------------------------------------------- freeze 2: where the TUF repository runs
# The Windows desktop's antivirus (Avast Web/Mail Shield) terminates every TLS connection made on the desktop,
# including loopback and SSH-forwarded ones, and re-signs certificates of private CAs with a root that is NOT in the
# trust store; a TUF client on the desktop therefore cannot verify a pinned repository certificate. Turning
# verification off or exposing the repository through a public tunnel was not done. The parity / bandwidth / fleet
# parts (B, W, FL) therefore run on s28 (no TLS interception): the ledger over the internet (PureChain, verified TLS),
# the TUF repository in this process on s28 over HTTPS with a pinned CA (loopback, NOT a remote host - stated).
LOCAL = None                       # harness_v5s.LocalTuf when running on Linux
BACKENDS = ("ledger", "tuf")       # --backends filter (freeze 5)


def start_local_tuf():
    global LOCAL
    import harness_v5s as S
    WORK.mkdir(parents=True, exist_ok=True)
    d = WORK / f"tuflocal_{int(time.time())}"
    d.mkdir(parents=True)
    LOCAL = S.LocalTuf(d, ts_interval=10.0, ts_expiry=30)
    (H.RUNS / "anchor_tuf_local.json").write_text(json.dumps(LOCAL.anchor(), indent=1))
    (WORK / "tuf_local.json").write_text(json.dumps({"url": LOCAL.url, "ca": LOCAL.cert}))
    return LOCAL


def tuf_url():
    if LOCAL is not None:
        return LOCAL.url
    p = WORK / "tuf_local.json"
    return json.loads(p.read_text())["url"] if p.exists() and os.name != "nt" else TUF_URL


def tuf_ca():
    if LOCAL is not None:
        return LOCAL.cert
    p = WORK / "tuf_local.json"
    return json.loads(p.read_text())["ca"] if p.exists() and os.name != "nt" else str(WORK / "tuf_s28.crt")


def tuf_anchor_path():
    return H.RUNS / ("anchor_tuf_local.json" if os.name != "nt" else "anchor_tuf_s28.json")


def ctl(req):
    if LOCAL is None:
        return T.ctl(CTL_URL, ctl_key(), req, ca_file=str(WORK / "tuf_s28.crt"))
    repo, op = LOCAL.repo, req["op"]
    if op == "release":
        return {"version": repo.release(req["track"], req["version"], req["mh"], req["expires_at"])}
    if op == "assign":
        v, b = repo.assign(req["gw"], req["track"])
        return {"version": v, "bin": b}
    if op == "revoke":
        return {"version": repo.revoke(req["mh"], req.get("reason", "revoked"))}
    if op == "revocation_message":
        return {"metadata_b64": base64.b64encode(repo.revocation_message(req["mh"])).decode()}
    if op == "ts_interval":
        LOCAL.interval = float(req["s"])
        return {"interval": LOCAL.interval}
    if op == "ts_pause":
        LOCAL.paused = bool(req["paused"])
        return {"paused": LOCAL.paused}
    raise ValueError(op)


# ============================================================================ deploy
def cmd_deploy():
    from chain_v5 import ChainV5, RegistryV5
    WORK.mkdir(parents=True, exist_ok=True)
    ch = ChainV5("purechain", v5keys=True)
    R = RegistryV5(ch)
    rec = R.deploy(ch.approvers, 2, 600, 86400, 86400, 3, 86400, 86400, 10, record=True, label="v5")
    art = json.loads((HERE / "ModelRegistryV5.json").read_text())
    from eth_utils import keccak
    code = bytes(ch.w3.eth.get_code(R.address))
    pin = json.loads((HERE / "runs" / "v4" / "purechain_pin.json").read_text())
    blk = ch.w3.eth.get_block(rec["block"] - 1)
    body = {"schema": "p4-trust-anchor/5", "backend": "ledger", "chain_id": ch.chain_id, "registry": R.address,
            "code_keccak": art["runtime_code_keccak"], "sealers": pin["signers"],
            "approvers": [a.address for a in ch.approvers], "k": 2,
            "checkpoint": {"number": blk["number"], "hash": "0x" + bytes(blk["hash"]).hex(),
                           "timestamp": blk["timestamp"]}, "issued_at": int(time.time())}
    anchor = LC.make_anchor(body, ch.approvers[:2])
    LC.check_anchor(anchor)
    (H.RUNS / "anchor_purechain.json").write_text(json.dumps(anchor, indent=1))
    out = {"address": R.address, "block": rec["block"], "gas": rec["gas"], "deployer": ch.deployer.address,
           "approvers": [a.address for a in ch.approvers], "k": 2,
           "runtime_code_keccak_onchain": "0x" + keccak(code).hex(), "runtime_code_keccak_artifact":
           art["runtime_code_keccak"], "anchor_sha256": H.sha_hex(json.dumps(anchor).encode()),
           "sealers_source": "runs/v4/purechain_pin.json (operator-side pin; provisioned to gateways inside the signed "
                             "anchor file - the gateway itself does not trust on first use)", "t": time.time()}
    (H.RUNS / "purechain_v5.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


def cmd_tuf_up():
    """Start the TUF repository server on s28 (fresh repo, fresh keys, self-signed CA) and write the TUF anchor."""
    WORK.mkdir(parents=True, exist_ok=True)
    k = os.urandom(32).hex()
    (WORK / "tuf_ctl.key").write_text(k)
    script = (
        "cd ~/certus/paper4/v5/chain && mkdir -p ~/certus/paper4/v5/tufsrv && cd ~/certus/paper4/v5/tufsrv && "
        "umask 077 && printf %s " + k + " > ctl.key && "
        "../venv/bin/python -c \"import sys; sys.path.insert(0, '../chain'); import harness_v5s as S; "
        "print(S.self_signed('.'))\" && "
        "{ nohup ../venv/bin/python ../chain/tuf_v5.py serve --dir repo --port 28443 --cert tuf.crt --key tuf.key "
        "--ctl-key ctl.key --ts-expiry 30 --ts-interval 10 > server.log 2>&1 & echo $! > srv.pid; } && sleep 4 && "
        "cat tuf.crt")
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", "s28", script], capture_output=True, timeout=120)
    crt = r.stdout.decode()
    crt = crt[crt.index("-----BEGIN CERTIFICATE-----"):]
    (WORK / "tuf_s28.crt").write_text(crt)
    root = base64.b64decode(ctl({"op": "root"})["root_b64"])
    anchor = T.make_tuf_anchor(root, TUF_URL, crt.encode())
    (H.RUNS / "anchor_tuf_s28.json").write_text(json.dumps(anchor, indent=1))
    print("tuf up", anchor["root_sha256"])


# ============================================================================ gateways on the desktop
class DGw:
    def __init__(self, root, gid, policy, backend, port, proxy=None, inbox=None, local_policy=None, extractor=None):
        self.kit = H.GatewayKit(Path(root) / gid, gid)
        self.root = Path(root) / gid
        self.bundle, self.mh = self.kit.bundle(self.root / "bundle", policy=policy)
        self.sink = C.SinkReceiver(0, {gid: self.kit.pub}, host="127.0.0.1", log_path=str(self.root / "sink.jsonl"))
        self.names = [r["name"] for r in json.loads((self.bundle / "feature_schema.json").read_text())["raw_features"]]
        ex = extractor or self.kit.PV.extractor_xiiotid(self.names)
        self.ex_sha = F.extractor_sha256(ex)
        if backend == "ledger":
            reg = {"kind": "proof", "anchor": str(H.RUNS / "anchor_purechain.json"), "url": PC_URL,
                   "confirmations": 2, "max_catchup": 2000}
        elif backend == "tuf":
            reg = {"kind": "tuf", "anchor": str(tuf_anchor_path()), "url": tuf_url(), "ca_file": tuf_ca()}
        else:
            reg = backend
        if proxy:
            reg["proxy"] = proxy
        self.port = port
        self.kit.configure({"bundle": str(self.bundle), "extractor": ex, "sinks": [["127.0.0.1", self.sink.port]],
                            "plant_address": ["127.0.0.1", port], "reader": reg, "inbox": inbox,
                            "local_policy": local_policy or {}})
        self.gw = gateway_key(gid)
        self.pc = None

    def launch(self):
        t0 = time.time()
        self.kit.launch()
        ev = H.wait_for(lambda: self.sink.since(t0, self.kit.gw, "load"), 180)
        if not ev:
            raise RuntimeError(f"no load event: {self.kit.stderr_tail()}")
        time.sleep(0.5)
        return ev[0]

    def client(self):
        if self.pc is None:
            self.pc = C.PlantClient(("127.0.0.1", self.port), self.kit.plant_key)
        return self.pc

    def infer(self, n=1):
        try:
            return self.client().infer(np.zeros((n, len(self.names))), self.ex_sha)
        except Exception:  # noqa: BLE001
            self.pc = None
            return {"st": "error"}, []

    def close(self):
        if self.pc:
            self.pc.close()
        self.kit.stop()
        self.sink.close()


def ledger_admin():
    from chain_v5 import ChainV5, RegistryV5
    dep = json.loads((H.RUNS / "purechain_v5.json").read_text())
    ch = ChainV5("purechain", v5keys=True)
    return ch, RegistryV5(ch, dep["address"])


class LedgerHB:
    def __init__(self, ch, interval):
        self.ch, self.interval, self.sent, self.errors = ch, interval, 0, 0
        self.stop = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self.stop.is_set():
            try:
                self.ch.plain_tx(self.ch.extra[3])
                self.sent += 1
            except Exception:  # noqa: BLE001
                self.errors += 1
                self.ch.nonce = {}
            self.stop.wait(self.interval)


def part_b(rows):
    root = WORK / f"b_{int(time.time())}"
    ch = R = hb = None
    if "ledger" in BACKENDS:
        ch, R = ledger_admin()
        hb = LedgerHB(ch, 5.0)
    if "tuf" in BACKENDS:
        ctl({"op": "ts_interval", "s": 5.0})
    pol = {"on_failure": "bounded", "registry_interval_s": 2.0, "local_interval_s": 1.0, "max_block_age_s": 60.0}
    try:
        for bk, port in (("ledger", 48301), ("tuf", 48302)):
            if bk not in BACKENDS:
                continue
            inbox = root / f"inbox_{bk}"
            inbox.mkdir(parents=True)
            g = DGw(root, f"b5-{bk}-{int(time.time())}", pol, bk, port, inbox=str(inbox))
            nxt = []
            for i in range(6):
                b, m = g.kit.bundle(inbox / f"rel{i}", policy=pol, note=f"release {i}")
                nxt.append((b, m))

            def release(version, m):
                if bk == "ledger":
                    r = R.register(ch.relayer, ch.approvers[:2], g.gw, version, m, int(time.time()) + 3 * 86400)
                    assert r["ok"], r["revert"]
                else:
                    ctl({"op": "release", "track": g.gw.hex(), "version": version, "mh": m.hex(),
                         "expires_at": int(time.time()) + 86400})
                    if version == 1:
                        ctl({"op": "assign", "gw": g.gw.hex(), "track": g.gw.hex()})
            release(1, g.mh)
            if bk == "ledger":
                time.sleep(15)
            ev = g.launch()
            rows.add(f"B_{bk}_01_boot_verified_load", "loaded" if ev["ok"] else "refused", ev["code"],
                     boot=next((e["boot"] for e in g.sink.since(0, g.kit.gw) if e["code"] == "BOOT"), None))
            lat, refused = [], 0
            cur = g.mh
            for i in range(5):
                if i > 0:
                    b, m = nxt[i]
                    release(i + 1, m)
                    ok = H.wait_for(lambda: g.infer()[0].get("st") == "ok" and
                                    any(e.get("manifest") == m.hex() for e in g.sink.since(0, g.kit.gw)
                                        if e["code"] in ("SWITCHED", "OK")), 120, step=0.5)
                    if not ok:
                        rows.rep(f"B_{bk}_02_revocation_latency", i, "error", "new release not active")
                        continue
                    cur = m
                time.sleep(random.Random(5000 + i).uniform(1, 3))
                t0 = time.time()
                if bk == "ledger":
                    r = R.revoke(ch.relayer, ch.approvers[:2], cur)
                    assert r["ok"], r["revert"]
                else:
                    ctl({"op": "revoke", "mh": cur.hex()})
                t_un = H.wait_for(lambda: g.infer()[0].get("st") == "unavailable" and time.time(), 120, step=0.1)
                lat.append(None if not t_un else t_un - t0)
                refused += bool(t_un)
                rows.rep(f"B_{bk}_02_revocation_latency", i, "refused" if t_un else "serving", value=lat[-1])
            st = H.stats(lat)
            rows.add(f"B_{bk}_02_revocation_latency", "measured_numeric", value=st.get("median"), dist=st)
            rows.add(f"B_{bk}_03_all_revoked_refused", "all" if refused == 5 else "some", k_of_n=[refused, 5])
            b, m = nxt[5]
            release(6, m)
            H.wait_for(lambda: g.infer()[0].get("st") == "ok", 120, step=0.5)
            t0 = time.time()
            if bk == "ledger":
                rb = R.revoke_bundle(ch.approvers[:2], m)
                msg = {"type": "revocation", "mh": m.hex(), "reason": rb["reason"].hex(), "epoch": rb["epoch"],
                       "deadline": rb["deadline"], "nonce": rb["nonce"], "sigs": [s.hex() for s in rb["sigs"]]}
            else:
                msg = {"type": "tuf-revocations", "metadata_b64": ctl({"op": "revocation_message",
                                                                       "mh": m.hex()})["metadata_b64"]}
            h, _ = g.client().call("push", msg=msg)
            t_un = H.wait_for(lambda: g.infer()[0].get("st") == "unavailable" and time.time(), 10, step=0.05)
            rows.add(f"B_{bk}_04_withheld_revocation_pushed", "unavailable" if t_un else "serving",
                     value=None if not t_un else round((t_un - t0) * 1e3), accepted=h.get("accepted"))
            g.close()
    finally:
        if hb:
            hb.stop.set()
            rows.append({"cell": "B_heartbeats", "sent": hb.sent, "errors": hb.errors})


def part_w(rows, duration=1800):
    gw = gateway_key(f"w5-{int(time.time())}")
    mh = bytes.fromhex(H.sha_hex(b"w5-release"))
    hb = None
    if "ledger" in BACKENDS:
        ch, R = ledger_admin()
        assert R.register(ch.relayer, ch.approvers[:2], gw, 1, mh, int(time.time()) + 3 * 86400)["ok"]
        hb = LedgerHB(ch, 10.0)
    if "tuf" in BACKENDS:
        ctl({"op": "release", "track": gw.hex(), "version": 1, "mh": mh.hex(), "expires_at": int(time.time()) + 86400})
        ctl({"op": "assign", "gw": gw.hex(), "track": gw.hex()})
        ctl({"op": "ts_interval", "s": 10.0})
    time.sleep(30)
    anchor_l = json.loads((H.RUNS / "anchor_purechain.json").read_text())
    anchor_t = json.loads(tuf_anchor_path().read_text()) if "tuf" in BACKENDS else None
    readers = []
    for bk in BACKENDS:
        for iv in (1.0, 10.0, 60.0):
            for j in range(3):
                px = ProxyV5()
                if bk == "ledger":
                    rd = LC.ProofReaderV5(anchor_l, PC_URL, confirmations=2, proxy=px.addr, max_catchup=2000)
                else:
                    rd = T.TufReaderV5(anchor_t, tuf_url(), WORK / f"w_tuf_{iv}_{j}_{int(time.time())}",
                                       ca_file=tuf_ca(), proxy=px.addr)
                readers.append({"bk": bk, "iv": iv, "j": j, "rd": rd, "px": px, "reads": 0, "errors": 0, "ok": 0})
    for x in readers:                                     # warm-up read (initial sync / bootstrap) excluded
        try:
            x["rd"].verify(gw, mh)
        except Exception:  # noqa: BLE001
            pass
        x["px"].reset()
    stop = threading.Event()

    def loop(x):
        while not stop.is_set():
            t0 = time.time()
            try:
                r = x["rd"].verify(gw, mh)
                x["ok"] += r["code"] == 0
            except Exception:  # noqa: BLE001
                x["errors"] += 1
            x["reads"] += 1
            stop.wait(max(0.0, x["iv"] - (time.time() - t0)))
    t_start = time.time()
    ths = [threading.Thread(target=loop, args=(x,), daemon=True) for x in readers]
    for t in ths:
        t.start()
    time.sleep(duration)
    stop.set()
    for t in ths:
        t.join(timeout=60)
    el = time.time() - t_start
    if hb:
        hb.stop.set()
    per = {}
    for x in readers:
        c = x["px"].counters()
        b = c["bytes_up"] + c["bytes_down"]
        bpr = b / max(1, x["reads"])
        per.setdefault((x["bk"], x["iv"]), []).append({"bytes_per_read": bpr, "reads": x["reads"],
                                                        "errors": x["errors"], "ok": x["ok"],
                                                        "per_day_mb": b / el * 86400 / 1e6,
                                                        "bw": x["rd"].bandwidth()})
        x["px"].close()
    for (bk, iv), v in sorted(per.items()):
        bprs = [y["bytes_per_read"] for y in v]
        mb = [y["per_day_mb"] for y in v]
        rows.add(f"W_{bk}_{int(iv)}s_bytes_per_read", "measured_numeric", value=round(sum(bprs) / len(bprs), 1),
                 per_reader=bprs, per_day_mb=mb, readers=v)
        rows.add(f"W_{bk}_{int(iv)}s_mb_per_day", "measured_numeric", value=round(sum(mb) / len(mb), 2))
    if ("ledger", 1.0) in per:
        l1 = sum(y["per_day_mb"] for y in per[("ledger", 1.0)]) / 3
        l10 = sum(y["per_day_mb"] for y in per[("ledger", 10.0)]) / 3
        rows.add("W_ledger_per_day_ratio_1s_over_10s", "measured_numeric", value=round(l1 / max(1e-9, l10), 2))
    if hb:
        rows.append({"cell": "W_heartbeats", "sent": hb.sent, "errors": hb.errors, "interval_s": 10.0,
                     "tx_per_day_at_interval": 86400 / 10.0, "duration_s": el})


def fleet_worker(argv):
    """python harness_v5b.py --part fleet-worker <backend> <n threads> <gw hex> <watch file> <out file> <id>"""
    bk, n, gwh, watch, out, wid = argv
    anchor = json.loads((H.RUNS / "anchor_purechain.json" if bk == "ledger" else tuf_anchor_path()).read_text())
    gw = bytes.fromhex(gwh)
    lock = threading.Lock()
    f = open(out, "a")

    def loop(i):
        if bk == "ledger":
            rd = LC.ProofReaderV5(anchor, PC_URL, confirmations=2, max_catchup=2000)
        else:
            rd = T.TufReaderV5(anchor, tuf_url(), WORK / f"fl_{wid}_{i}_{int(time.time())}", ca_file=tuf_ca())
        last = {}
        while True:
            try:
                w = json.loads(Path(watch).read_text())
            except Exception:  # noqa: BLE001
                time.sleep(0.5)
                continue
            if w.get("stop"):
                return
            m = bytes.fromhex(w["mh"])
            try:
                c = rd.verify(gw, m)["code"]
            except Exception as ex:  # noqa: BLE001
                c = f"ERR:{getattr(ex, 'code', type(ex).__name__)}"
            if last.get(w["mh"]) != c:
                last[w["mh"]] = c
                with lock:
                    f.write(json.dumps({"t": time.time(), "r": f"{wid}.{i}", "mh": w["mh"], "code": c}) + "\n")
                    f.flush()
            time.sleep(2.0)
    ths = [threading.Thread(target=loop, args=(i,)) for i in range(int(n))]
    for t in ths:
        t.start()
    for t in ths:
        t.join()


def part_fl(rows, procs=4, threads=5, events=5):
    ch = R = hb = None
    if "ledger" in BACKENDS:
        ch, R = ledger_admin()
        hb = LedgerHB(ch, 5.0)
    if "tuf" in BACKENDS:
        ctl({"op": "ts_interval", "s": 5.0})
    try:
        for bk in BACKENDS:
            gw = gateway_key(f"fl5-{bk}-{int(time.time())}")
            watch, out = WORK / f"fl_watch_{bk}.json", WORK / f"fl_out_{bk}_{int(time.time())}.jsonl"
            lat_all, seen = [], 0
            ws = []
            for e in range(events):
                mh = bytes.fromhex(H.sha_hex(f"fl5-{bk}-{e}-{time.time()}".encode()))
                if bk == "ledger":
                    assert R.register(ch.relayer, ch.approvers[:2], gw, e + 1, mh, int(time.time()) + 86400)["ok"]
                else:
                    ctl({"op": "release", "track": gw.hex(), "version": e + 1, "mh": mh.hex(),
                         "expires_at": int(time.time()) + 86400})
                    if e == 0:
                        ctl({"op": "assign", "gw": gw.hex(), "track": gw.hex()})
                watch.write_text(json.dumps({"mh": mh.hex()}))
                if e == 0:
                    ws = [subprocess.Popen([sys.executable, str(HERE / "harness_v5b.py"), "--part", "fleet-worker",
                                            "--args", bk, str(threads), gw.hex(), str(watch), str(out), str(p)],
                                           cwd=str(HERE)) for p in range(procs)]

                def all_ok():
                    try:
                        lines = [json.loads(x) for x in out.read_text().splitlines()]
                    except Exception:  # noqa: BLE001
                        return False
                    ok = {x["r"] for x in lines if x["mh"] == mh.hex() and x["code"] == 0}
                    return len(ok) >= procs * threads
                if not H.wait_for(all_ok, 240, step=1.0):
                    rows.rep(f"FL_{bk}_propagation", e, "error", "not all readers OK before the revocation")
                    continue
                time.sleep(random.Random(6000 + e).uniform(1, 4))
                t0 = time.time()
                if bk == "ledger":
                    assert R.revoke(ch.relayer, ch.approvers[:2], mh)["ok"]
                else:
                    ctl({"op": "revoke", "mh": mh.hex()})

                def all_rev():
                    lines = [json.loads(x) for x in out.read_text().splitlines()]
                    rv = {x["r"]: x["t"] for x in lines if x["mh"] == mh.hex() and x["code"] == 4 and x["t"] >= t0}
                    return rv if len(rv) >= procs * threads else None
                rv = H.wait_for(all_rev, 180, step=1.0)
                if rv is None:
                    lines = [json.loads(x) for x in out.read_text().splitlines()]
                    rv = {x["r"]: x["t"] for x in lines if x["mh"] == mh.hex() and x["code"] == 4 and x["t"] >= t0}
                lats = [t - t0 for t in rv.values()]
                lat_all += lats
                seen += len(lats)
                rows.rep(f"FL_{bk}_propagation", e, "measured", value=round(max(lats), 2) if lats else None,
                         readers=len(lats), dist=H.stats(lats))
            watch.write_text(json.dumps({"stop": True}))
            for w in ws:
                w.wait(timeout=120)
            st = H.stats(lat_all)
            rows.add(f"FL_{bk}_propagation_p50_s", "measured_numeric", value=None if not lat_all else round(st["median"], 2),
                     dist=st)
            rows.add(f"FL_{bk}_propagation_max_s", "measured_numeric", value=None if not lat_all else round(st["max"], 2))
            rows.add(f"FL_{bk}_all_readers_saw_every_revocation", "all" if seen == procs * threads * events else "some",
                     k_of_n=[seen, procs * threads * events])
    finally:
        if hb:
            hb.stop.set()


def part_e(rows):
    import http.server
    import socketserver
    root = WORK / f"e_{int(time.time())}"
    repo = T.TufRepoV5(root / "repo")

    class Q(http.server.SimpleHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass
    d = str(repo.dir)
    qs = socketserver.ThreadingTCPServer(("127.0.0.1", 0), lambda *x, **k: Q(*x, directory=d, **k))
    qs.daemon_threads = True
    threading.Thread(target=qs.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{qs.server_address[1]}/metadata/"
    root.mkdir(parents=True, exist_ok=True)
    (root / "anchor.json").write_text(json.dumps(T.make_tuf_anchor(repo.root_bytes(1), url, b"")))
    reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": url}
    pol = {"on_failure": "bounded", "registry_interval_s": 2.0}
    try:
        names = [r["name"] for r in json.loads((H.REF_BUNDLE / "feature_schema.json").read_text())["raw_features"]]
        import provision_v5 as PV
        other = PV.extractor_xiiotid(names)
        other["window"] = "per flow, 120 s idle timeout (a different extractor configuration)"
        g = DGw(root, "e5-mismatch", pol, dict(reg), 48401, extractor=other)
        b2, m2 = g.kit.bundle(root / "e5-mismatch" / "bundle_std", policy=pol)
        repo.release(g.gw.hex(), 1, m2.hex(), int(time.time()) + 86400)
        repo.assign(g.gw.hex(), g.gw.hex())
        g.kit.cfg["bundle"] = str(b2)
        g.kit.configure({k: v for k, v in g.kit.cfg.items() if k not in ("gateway_id", "install_dir", "threads")})
        t0 = time.time()
        g.kit.launch()
        ev = H.wait_for(lambda: g.sink.since(t0, g.kit.gw, "load"), 120)
        rows.add("E1_bundle_extractor_differs_from_provisioned", "refused" if ev and not ev[0]["ok"] else "loaded",
                 ev[0]["code"] if ev else None)
        g.close()
        g = DGw(root, "e5-ok", pol, dict(reg), 48402)
        repo.release(g.gw.hex(), 1, g.mh.hex(), int(time.time()) + 86400)
        repo.assign(g.gw.hex(), g.gw.hex())
        g.launch()
        h, _ = g.client().infer(np.zeros((2, len(g.names))), "00" * 32)
        rows.add("E2_batch_from_other_extractor", h["st"], h.get("reason"))
        Xs = np.load(WORK / "xiiotid_sample.npz")["X"][:2000]
        h, a = g.client().infer(Xs, g.ex_sha)
        clean = float(a[3].mean()) if h["st"] == "ok" else None
        rows.add("E3_clean_rows_flagged_inconsistent", "measured_numeric", value=clean,
                 out_of_domain=float(a[2].mean()) if h["st"] == "ok" else None)
        Xt = Xs.copy()
        for f, v in (("Des_bytes", 2136761.0), ("Des_ip_bytes", 107957.0), ("Scr_bytes", 7340.0)):
            Xt[:, names.index(f)] = v
        h, a = g.client().infer(Xt, g.ex_sha)
        rows.add("E4_v4_trigger_rows_flagged_inconsistent", "measured_numeric",
                 value=float(a[3].mean()) if h["st"] == "ok" else None)
        g.close()
    finally:
        qs.shutdown()


def bare_server_tcp(bundle, port, plant_key):
    code = (
        "import sys, socket, threading, numpy as np\n"
        f"sys.path.insert(0, {str(HERE)!r}); sys.path.append({str(H.REF_BUNDLE / 'code')!r})\n"
        "import torch; torch.set_num_threads(2)\n"
        "import formats_v5 as F, channel_v5 as C\n"
        f"m, _ = F.read_manifest_v5({str(bundle)!r})\n"
        f"v, det = F.verify_bundle_v5({str(bundle)!r}, m['runtime']['compatible'][0], m['model_code'])\n"
        "s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        f"s.bind(('127.0.0.1', {port})); s.listen(4)\n"
        "def conn(c):\n"
        f"    ss = C.server_handshake(c, bytes.fromhex({plant_key.hex()!r}), {{}})\n"
        "    while True:\n"
        "        try: h, a = ss.recv()\n"
        "        except Exception: return\n"
        "        d = det.decide(a[0])[0]\n"
        "        ss.send({'st': 'ok', 'degraded': False}, [np.asarray(d, np.int64)])\n"
        "while True:\n"
        "    c, _ = s.accept(); threading.Thread(target=conn, args=(c,), daemon=True).start()\n")
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(8)
    return p


def part_cd(rows, reps=5, window=30.0, rate=10.0):
    import psutil
    root = WORK / f"cd_{int(time.time())}"
    ch, R = ledger_admin()
    hb = LedgerHB(ch, 10.0)
    if os.name != "nt":
        ctl({"op": "ts_interval", "s": 10.0})
    pol = {"on_failure": "bounded", "registry_interval_s": 10.0, "local_interval_s": 1.0, "max_block_age_s": 60.0}
    gs, bares = {}, {}
    try:
        bks = (("tuf", 48501), ("ledger", 48502)) if os.name != "nt" else (("ledger", 48502),)
        for bk, port in bks:
            g = DGw(root, f"cd5-{bk}-{int(time.time())}", pol, bk, port)
            if bk == "ledger":
                assert R.register(ch.relayer, ch.approvers[:2], g.gw, 1, g.mh, int(time.time()) + 3 * 86400)["ok"]
                time.sleep(20)
            else:
                ctl({"op": "release", "track": g.gw.hex(), "version": 1, "mh": g.mh.hex(),
                     "expires_at": int(time.time()) + 86400})
                ctl({"op": "assign", "gw": g.gw.hex(), "track": g.gw.hex()})
            g.launch()
            gs[f"ss_{bk}"] = g
        ref = gs.get("ss_tuf") or gs["ss_ledger"]
        for b, port in (("bare_A", 48511), ("bare_B", 48512)):
            bares[b] = (bare_server_tcp(ref.bundle, port, ref.kit.plant_key), port)
        X = np.abs(np.random.default_rng(1).normal(0, 3, (256, len(ref.names))))

        def cpu(pid):
            # freeze 10: on Windows a venv's python.exe is a launcher that runs the interpreter as a CHILD process;
            # count the whole process tree (freeze 9 measured the launcher only: 0 % for every process)
            p = psutil.Process(pid)
            tot = 0.0
            for q in [p] + p.children(recursive=True):
                try:
                    t = q.cpu_times()
                    tot += t.user + t.system
                except psutil.Error:
                    pass
            return tot
        res = {k: {"cpu": [], "p99": []} for k in ("bare_A", "bare_B", *gs)}
        brk = {k: [] for k in gs}
        for rep in range(reps):
            order = list(res)
            random.Random(7000 + rep).shuffle(order)
            for k in order:
                if k.startswith("bare"):
                    pid, addr, key, es = bares[k][0].pid, ("127.0.0.1", bares[k][1]), ref.kit.plant_key, ref.ex_sha
                else:
                    g = gs[k]
                    pid, addr, key, es = g.kit.pid, ("127.0.0.1", g.port), g.kit.plant_key, g.ex_sha
                    s0 = g.client().call("status")[0]["status"]
                pc = C.PlantClient(addr, key)
                c0, t0 = cpu(pid), time.time()
                lat, i, rng = [], 0, np.random.default_rng(rep)
                while time.time() - t0 < window:
                    ts = time.perf_counter()
                    pc.infer(X[i % 256:i % 256 + 1], es)
                    lat.append((time.perf_counter() - ts) * 1e3)
                    i += 1
                    time.sleep(rng.exponential(1.0 / rate))
                c1, t1 = cpu(pid), time.time()
                pc.close()
                res[k]["cpu"].append(100 * (c1 - c0) / (t1 - t0))
                lat.sort()
                res[k]["p99"].append(lat[int(0.99 * (len(lat) - 1))])
                if not k.startswith("bare"):
                    s1 = g.client().call("status")[0]["status"]
                    d = {x: s1["counters"][x] - s0["counters"][x] for x in ("selfcheck_hash_s", "local_check_s",
                                                                             "registry_read_s")}
                    bw0, bw1 = s0["reader"]["bandwidth"], s1["reader"]["bandwidth"]
                    d["seal_s"] = bw1.get("seal_s", 0) - bw0.get("seal_s", 0)
                    d["sig_s"] = bw1.get("sig_s", 0) - bw0.get("sig_s", 0)
                    brk[k].append({x: round(100 * v / (t1 - t0), 3) for x, v in d.items()})
                rows.rep(f"CD_{k}", rep, "measured", value=round(res[k]["cpu"][-1], 3), p99=round(res[k]["p99"][-1], 2))
        aa = [b - a for a, b in zip(res["bare_A"]["cpu"], res["bare_B"]["cpu"])]
        for k in gs:
            dd = [s_ - b for s_, b in zip(res[k]["cpu"], res["bare_A"]["cpu"])]
            rows.add(f"CD_desktop_{k}_minus_bare_cpu_pp", "measured_numeric", value=round(sum(dd) / len(dd), 3),
                     ci95=H.ci95(dd), breakdown_pp=brk[k])
            dp = [s_ - b for s_, b in zip(res[k]["p99"], res["bare_A"]["p99"])]
            rows.add(f"CD_desktop_{k}_minus_bare_p99_ms", "measured_numeric", value=round(sum(dp) / len(dp), 3),
                     ci95=H.ci95(dp))
        ci = H.ci95(aa)
        rows.add("CD_desktop_AA_bare_cpu_pp", "contains_zero" if (ci[0] or 0) <= 0 <= (ci[1] or 0) else
                 "excludes_zero", value=round(sum(aa) / len(aa), 3), ci95=ci)
    finally:
        for b in bares.values():
            b[0].kill()
        for g in gs.values():
            g.close()
        hb.stop.set()


def part_ad(rows):
    """Availability of the LEDGER backend with the gateway on the desktop (same events, policies, seeds and cell names
    as harness_v5s.part_a; moved here in freeze 5 because s28's egress breaks ~half of the TLS handshakes)."""
    root = WORK / f"ad_{int(time.time())}"
    px = ProxyV5()
    ch, R = ledger_admin()
    hb = LedgerHB(ch, 5.0)
    base_pol = {"registry_interval_s": 2.0, "local_interval_s": 1.0, "max_block_age_s": 30.0, "max_offline_s": 30.0}
    seeds = [2001, 2002, 2003, 2004, 2005]
    try:
        for pi, pol in enumerate(("fail_closed", "degraded", "bounded")):
            g = DGw(root, f"ad5-{pol}-{int(time.time())}", {**base_pol, "on_failure": pol}, "ledger", 48601 + pi,
                    proxy=px.addr)
            r = R.register(ch.relayer, ch.approvers[:2], g.gw, 1, g.mh, int(time.time()) + 3 * 86400)
            assert r["ok"], r["revert"]
            time.sleep(15)
            g.launch()
            for ev in ("outage", "blackhole", "reboot", "hb_loss"):
                ttbs, blinds, ttdeg, recov = [], [], [], []
                for i, sd in enumerate(seeds):
                    random.seed(sd)
                    ok = H.wait_for(lambda: (g.client().call("status")[0]["status"]["state"] == "RUNNING"), 120,
                                    step=0.5) if True else None
                    if not ok:
                        rows.rep(f"A_ledger_{pol}_{ev}", i, "error", "not RUNNING before the event")
                        continue
                    time.sleep(random.uniform(2, 6))
                    out, stop = [], threading.Event()

                    def loop():
                        while not stop.is_set():
                            h, _ = g.infer()
                            out.append((time.time(), h.get("st"), h.get("degraded")))
                            time.sleep(0.2)
                    th = threading.Thread(target=loop, daemon=True)
                    th.start()
                    t0 = time.time()
                    if ev in ("outage", "reboot"):
                        px.set_mode("block")
                    elif ev == "blackhole":
                        px.set_mode("blackhole")
                    else:
                        hb.paused = True
                    if ev == "reboot":
                        time.sleep(5)
                        g.kit.stop()
                        g.pc = None
                        time.sleep(2)
                        try:
                            g.kit.launch()
                        except Exception:  # noqa: BLE001
                            pass
                    while time.time() - t0 < 70:
                        time.sleep(0.2)
                    px.set_mode("pass")
                    hb.paused = False
                    t_restore = time.time()
                    H.wait_for(lambda: out and out[-1][1] == "ok" and not out[-1][2], 120, step=0.2)
                    stop.set()
                    th.join()
                    win = [(t - t0, s_, d) for t, s_, d in out if t0 <= t <= t0 + 70]
                    bl = [x for x in win if x[1] != "ok"]
                    ttb = bl[0][0] if bl else None
                    dg = [x for x in win if x[1] == "ok" and x[2]]
                    rc = next((t - t_restore for t, s_, d in out if t >= t_restore and s_ == "ok" and not d), None)
                    ttbs.append(ttb)
                    blinds.append(len(bl) / max(1, len(win)))
                    ttdeg.append(dg[0][0] if dg else None)
                    recov.append(rc)
                    rows.rep(f"A_ledger_{pol}_{ev}", i, "blind" if bl else "never_blind", value=ttb,
                             blind_fraction=round(blinds[-1], 3), t_degraded=ttdeg[-1], recover_s=rc, n=len(win))
                never = sum(t is None for t in ttbs)
                st = H.stats([t for t in ttbs if t is not None])
                rows.add(f"A_ledger_{pol}_{ev}", "never_blind" if never == len(ttbs) else "blind",
                         value=st.get("median") if never < len(ttbs) else None, k_of_n=[never, len(ttbs)],
                         ttb_s=st, blind_fraction=H.stats(blinds), t_degraded=H.stats(ttdeg), recover_s=H.stats(recov),
                         host="desktop")
            g.close()
    finally:
        px.close()
        hb.stop.set()
        rows.append({"cell": "AD_heartbeats", "sent": hb.sent, "errors": hb.errors})


def cmd_tuf_down():
    subprocess.run(["ssh", "-o", "BatchMode=yes", "s28",
                    "cd ~/certus/paper4/v5/tufsrv && kill $(cat srv.pid); rm -f ctl.key tuf.key"], timeout=60)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True)
    ap.add_argument("--args", nargs="*")
    ap.add_argument("--duration", type=int, default=1800)
    ap.add_argument("--backends", default="ledger,tuf")
    a = ap.parse_args()
    global BACKENDS
    BACKENDS = tuple(a.backends.split(","))
    if a.part == "deploy":
        return cmd_deploy()
    if a.part == "tuf-up":
        return cmd_tuf_up()
    if a.part == "tuf-down":
        return cmd_tuf_down()
    if a.part == "fleet-worker":
        return fleet_worker(a.args)
    t0, h0 = time.time(), H.host_info()
    rows = H.Rows()
    if a.part in ("B", "W", "FL") and os.name != "nt" and "tuf" in BACKENDS:
        start_local_tuf()
    {"B": part_b, "W": lambda r: part_w(r, a.duration), "FL": part_fl, "E": part_e, "CD": part_cd,
     "AD": part_ad}[a.part](rows)
    tag = a.part if a.backends == "ledger,tuf" else f"{a.part}_{a.backends.replace(',', '_')}"
    H.write(f"harness_v5_{tag}", rows, {"part": a.part, "backends": BACKENDS, "host_os": os.name}, t0, h0)


if __name__ == "__main__":
    main()
