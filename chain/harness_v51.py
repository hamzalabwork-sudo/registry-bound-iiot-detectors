"""v5.1 harness: the cells of runs/v5/EXPECTED_V5_1.json (all named V51_*), on the v5.1 system code (freeze 11).
  python harness_v51.py --part B                    (desktop; ledger; reuses harness_v5b.part_b unchanged)
  python harness_v51.py --part K                    (desktop; anvil; reuses harness_v5k.part_k unchanged)
  python harness_v51.py --part F                    (desktop; fuzz_reader_v5.py seeds 5, 6 -> fuzz_reader_v51_seed*.json)
  python harness_v51.py --part A --backend ledger   (desktop; PureChain over HTTPS through the proxy)
  python harness_v51.py --part A --backend tuf      (s28; local TUF repository over HTTPS through the proxy)
Results: runs/v5/harness_v51_<part>.json (never the v5 file names).
"""
import argparse
import json
import os
import random
import subprocess
import sys
import threading
import time
from pathlib import Path

os.environ["P4_EXPECTED"] = "EXPECTED_V5_1.json"         # before harness_v5_common is imported (it loads the oracles)
os.environ.pop("P4_RESULT_SUFFIX", None)
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np  # noqa: E402

import harness_v5_common as H  # noqa: E402

assert H.EXP_PATH.name == "EXPECTED_V5_1.json"


class Rows51(H.Rows):
    """Every cell written by the reused v5 parts is recorded (and judged) under its V51_ name."""

    def add(self, cell, observed, code=None, value=None, k_of_n=None, **extra):
        return super().add("V51_" + cell, observed, code, value, k_of_n, **extra)

    def rep(self, cell, i, observed, code=None, value=None, **extra):
        return super().rep("V51_" + cell, i, observed, code, value, **extra)


# ---------------------------------------------------------------------------- B51 / K51
def part_b(rows):
    import harness_v5b as HB
    HB.BACKENDS = ("ledger",)
    HB.part_b(rows)
    reps = [r for r in rows if str(r.get("cell", "")).startswith("V51_B_ledger_02_revocation_latency#")]
    sw = [r for r in reps if not r["cell"].endswith("#0")]
    ok = sum(1 for r in sw if r.get("observed") != "error")
    rows.add("B_ledger_02_switches_completed", "all" if ok == len(sw) else "some", k_of_n=[ok, len(sw)])


def part_k(rows):
    import harness_v5k as HK
    HK.part_k(rows)


# ---------------------------------------------------------------------------- F51
def part_f(rows, cases=400):
    for s in (5, 6):
        out = H.RUNS / f"fuzz_reader_v51_seed{s}.json"
        p = subprocess.run([sys.executable, str(HERE / "fuzz_reader_v5.py"), "--cases", str(cases), "--seed", str(s),
                            "--out", str(out)], capture_output=True, cwd=str(HERE), timeout=7200)
        if not out.exists():
            rows.add(f"KF_seed{s}_no_P2_P3", "error", "no output", error=p.stderr.decode()[-1500:])
            continue
        d = json.loads(out.read_text())
        v = d["violations"]
        p23 = [x for x in v if x["P"] in ("P2", "P3")]
        p1 = [x for x in v if x["P"] == "P1"]
        rows.add(f"KF_seed{s}_no_P2_P3", "none" if not p23 else "violations", value=len(p23))
        rows.add(f"KF_seed{s}_P1_fresh_reader_only",
                 "fresh_only" if all(x.get("reader") == "fresh" for x in p1) else "history_reader_violation",
                 value=sum(1 for x in p1 if x.get("reader") != "fresh"))
        rows.add(f"KF_seed{s}_n_violations", "measured_numeric", value=d["n_violations"], cases=d["cases"],
                 answers=d["answers"], ok_answers=d["ok_answers"], rejected=d["rejected"],
                 revoked=d["revoked_answers"], reject_codes=d["reject_codes"], seconds=d["seconds"])
        rows.add(f"KF_seed{s}_honest_equals_contract", "equal" if not d["p4_mismatches"] else "differs",
                 value=len(d["p4_mismatches"]))


# ---------------------------------------------------------------------------- A51
SEEDS = [2001, 2002, 2003, 2004, 2005]
WINDOW = 60.0
BASE_POL = {"registry_interval_s": 2.0, "local_interval_s": 1.0, "max_block_age_s": 30.0, "max_offline_s": 30.0,
            "on_failure": "bounded"}


def persisted_last_fresh(state_dir):
    try:
        return json.loads((Path(state_dir) / "release_state.json").read_text())["body"].get("last_fresh_wall")
    except Exception:  # noqa: BLE001
        return None


def run_events(rows, bk, g, infer, status_ok, block, unblock, kill, relaunch, state_dir):
    for ev in ("outage", "reboot"):
        res = []
        for i, sd in enumerate(SEEDS):
            random.seed(sd)
            if not H.wait_for(status_ok, 180, step=0.5):
                rows.rep(f"A_{bk}_bounded_{ev}", i, "error", "not RUNNING before the event")
                res.append(None)
                continue
            time.sleep(random.uniform(2, 6))
            out, stop = [], threading.Event()

            def loop():
                while not stop.is_set():
                    h = infer()
                    out.append((time.time(), h.get("st"), h.get("degraded")))
                    time.sleep(0.2)
            th = threading.Thread(target=loop, daemon=True)
            th.start()
            t0 = time.time()
            block()
            lag = None
            if ev == "reboot":
                time.sleep(4.5)
                lf = persisted_last_fresh(state_dir)
                lag = None if lf is None else round(t0 - lf, 2)
                time.sleep(0.5)
                kill()
                time.sleep(2)
                try:
                    relaunch()
                except Exception as ex:  # noqa: BLE001
                    print("relaunch:", ex, flush=True)
            while time.time() - t0 < WINDOW:
                time.sleep(0.2)
            unblock()
            t_restore = time.time()
            H.wait_for(lambda: out and out[-1][1] == "ok" and not out[-1][2], 120, step=0.2)
            stop.set()
            th.join()
            win = [(t - t0, s_, d) for t, s_, d in out if t0 <= t <= t0 + WINDOW]
            rc = next((t - t_restore for t, s_, d in out if t >= t_restore and s_ == "ok" and not d), None)
            bl = [x for x in win if x[1] != "ok"]
            r = {"ttb": bl[0][0] if bl else None, "recover_s": rc, "n": len(win), "lag": lag}
            if ev == "reboot":
                down = next((x for x in win if x[0] >= 4.5 and x[1] != "ok"), None)
                up = next((x for x in win if down and x[0] > down[0] and x[1] == "ok"), None)
                ref = next((x for x in win if up and x[0] > up[0] and x[1] != "ok"), None)
                ok_after = [x for x in win if ref and x[0] > ref[0] and x[1] == "ok"]
                r.update(down=down and down[0], up=up and up[0], up_degraded=bool(up and up[2]),
                         refusal=ref and ref[0], ok_after_refusal=len(ok_after),
                         gap=(up[0] - down[0]) if (up and down) else None,
                         in_band=bool(ref and 10.0 <= ref[0] <= 33.0 and not ok_after))
            res.append(r)
            rows.rep(f"A_{bk}_bounded_{ev}", i, "blind" if bl else "never_blind", value=r["ttb"],
                     **{k: (round(v, 2) if isinstance(v, float) else v) for k, v in r.items()})
        ok = [r for r in res if r is not None]
        if ev == "outage":
            t = [r["ttb"] for r in ok if r["ttb"] is not None]
            st = H.stats(t)
            never = sum(r["ttb"] is None for r in ok)
            rows.add(f"A_{bk}_bounded_outage", "never_blind" if never == len(ok) else "blind",
                     value=st.get("median") if t else None, k_of_n=[never, len(ok)], ttb_s=st,
                     recover_s=H.stats([r["recover_s"] for r in ok]))
        else:
            lags = [r["lag"] for r in ok if r["lag"] is not None]
            rows.add(f"A_{bk}_bounded_reboot_persist_lag_s", "measured_numeric",
                     value=max(lags) if len(lags) == len(SEEDS) else None, lags=lags)
            n_deg = sum(1 for r in ok if r["up_degraded"])
            rows.add(f"A_{bk}_bounded_reboot_cold_start_degraded", "all" if n_deg == len(SEEDS) else "some",
                     k_of_n=[n_deg, len(SEEDS)])
            refs = [r["refusal"] for r in ok if r["refusal"] is not None]
            rows.add(f"A_{bk}_bounded_reboot_refusal_s", "measured_numeric",
                     value=H.stats(refs).get("median") if refs else None, dist=H.stats(refs), n=len(refs))
            n_band = sum(1 for r in ok if r["in_band"])
            rows.add(f"A_{bk}_bounded_reboot_refusal_in_band", "all" if n_band == len(SEEDS) else "some",
                     k_of_n=[n_band, len(SEEDS)])
            gaps = [r["gap"] for r in ok if r["gap"] is not None]
            rows.add(f"A_{bk}_bounded_reboot_restart_gap_s", "measured_numeric",
                     value=H.stats(gaps).get("median") if gaps else None, dist=H.stats(gaps), n=len(gaps))


def part_a_ledger(rows):
    import harness_v5b as HB
    from netsim_v5 import ProxyV5
    root = HB.WORK / f"a51_{int(time.time())}"
    px = ProxyV5()
    ch, R = HB.ledger_admin()
    hb = HB.LedgerHB(ch, 5.0)
    try:
        g = HB.DGw(root, f"a51-ledger-{int(time.time())}", BASE_POL, "ledger", 48701, proxy=px.addr)
        r = R.register(ch.relayer, ch.approvers[:2], g.gw, 1, g.mh, int(time.time()) + 3 * 86400)
        assert r["ok"], r["revert"]
        time.sleep(15)
        g.launch()

        def status_ok():
            try:
                return g.client().call("status")[0]["status"]["state"] == "RUNNING"
            except Exception:  # noqa: BLE001
                g.pc = None
                return False

        def kill():
            g.kit.stop()
            g.pc = None
        run_events(rows, "ledger", g, lambda: g.infer()[0], status_ok, lambda: px.set_mode("block"),
                   lambda: px.set_mode("pass"), kill, g.kit.launch, g.kit.root / "state")
        g.close()
    finally:
        px.close()
        hb.stop.set()
        rows.append({"cell": "A51_heartbeats", "sent": hb.sent, "errors": hb.errors})


def part_a_tuf(rows):
    import harness_v5s as HS
    from netsim_v5 import ProxyV5
    root = HS.tmp_root("A51tuf")
    px = ProxyV5()
    tuf = HS.LocalTuf(root, ts_interval=5.0, ts_expiry=30)
    try:
        (root / "anchor.json").write_text(json.dumps(tuf.anchor()))
        reg = {"kind": "tuf", "anchor": str(root / "anchor.json"), "url": tuf.url, "ca_file": tuf.cert,
               "timeout": 10.0}
        g = HS.Gw(root, "a51-tuf-bounded", BASE_POL, reg, proxy=px.addr)
        tuf.repo.release(g.gw.hex(), int(time.time()) % 100000 + 1, g.mh.hex(), int(time.time()) + 86400)
        g.launch(detach=True)
        x0 = np.zeros((1, len(g.names)))

        def relaunch():
            g.kit.launch(detach=True)
            g.kit.pid = g.kit._find_pid()
        run_events(rows, "tuf", g, lambda: g.infer(x0)[0], lambda: (g.status() or {}).get("state") == "RUNNING",
                   lambda: px.set_mode("block"), lambda: px.set_mode("pass"), g.stop, relaunch,
                   g.kit.root / "state")
        g.close()
    finally:
        px.close()
        tuf.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True, choices=["B", "K", "F", "A"])
    ap.add_argument("--backend", default="ledger", choices=["ledger", "tuf"])
    ap.add_argument("--cases", type=int, default=400)
    a = ap.parse_args()
    t0, h0 = time.time(), H.host_info()
    rows = Rows51()
    name = a.part
    if a.part == "B":
        part_b(rows)
    elif a.part == "K":
        part_k(rows)
    elif a.part == "F":
        part_f(rows, a.cases)
    else:
        (part_a_ledger if a.backend == "ledger" else part_a_tuf)(rows)
        name = f"A_{a.backend}"
    H.write(f"harness_v51_{name}", rows, {"part": a.part, "backend": a.backend, "version": "5.1"}, t0, h0)


if __name__ == "__main__":
    main()
