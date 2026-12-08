"""Shared harness code for v9 (= harness_v8_common with v9 paths, provision_v9 and frozen_v9): result rows checked against EXPECTED_V6.json (numeric predictions with tolerance or
categorical outcomes), result files with code hashes / host / host load, gateway provisioning and launching.

Oracle forms in EXPECTED_V5.json (every cell has one; there is no "measured" oracle):
  {"expect": "<category>"}                          observed must equal it (and code in "codes" if given)
  {"range": [lo, hi]}                              numeric observation must lie in [lo, hi] (inclusive)
  {"min_count": [k, n]}                            at least k of n repetitions must show "expect"
Repetitions of a randomised cell are separate rows "<cell>#<i>"; the cell is scored on its aggregate row "<cell>".
"""
import hashlib
import json
import os
import platform
import socket
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
RUNS = HERE / "runs" / "v9"
EXP_PATH = RUNS / "EXPECTED_V9.json"
REF_BUNDLE = HERE / "runs" / "v3" / "bundles" / "xiiotid" / "export__ss"
RELATIONS = HERE / "runs" / "v5" / "relations_xiiotid.json"
sys.path.append(str(REF_BUNDLE / "code"))           # the model library (p4common / p4data / p4models) for references


def expected():
    if not EXP_PATH.exists():
        return {"cells": []}, None
    raw = EXP_PATH.read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


EXPECTED, EXPECTED_SHA = expected()
BLIND = bool(os.environ.get("P4_BLIND"))      # pre-freeze blinded smoke: outcomes hidden, results not under runs/v9
CELLS = {c["cell"]: c for c in EXPECTED.get("cells", [])}


def load_avg():
    try:
        return [round(x, 2) for x in os.getloadavg()]
    except (AttributeError, OSError):
        try:
            import psutil
            return {"cpu_percent_1s": psutil.cpu_percent(1.0)}
        except Exception:  # noqa: BLE001
            return None


def host_info():
    info = {"host": socket.gethostname(), "platform": platform.platform(), "python": sys.version.split()[0],
            "load": load_avg()}
    try:
        import psutil
        info.update(mem_available_gb=round(psutil.virtual_memory().available / 1e9, 2),
                    logical_cpus=psutil.cpu_count())
    except Exception:  # noqa: BLE001
        pass
    return info


def judge(cell, observed, code=None, value=None, k_of_n=None):
    exp = CELLS.get(cell)
    if exp is None:
        return None
    exp = {**exp, **exp.get("oracle", {})}
    if "range" in exp:
        return value is not None and exp["range"][0] <= value <= exp["range"][1]
    if "min_count" in exp:
        return k_of_n is not None and k_of_n[0] >= exp["min_count"][0] and k_of_n[1] >= exp["min_count"][1]
    return observed == exp.get("expect") and (exp.get("codes") is None or code in exp["codes"])


class Rows(list):
    def add(self, cell, observed, code=None, value=None, k_of_n=None, **extra):
        match = judge(cell, observed, code, value, k_of_n)
        exp = CELLS.get(cell)
        row = {"cell": cell, "observed": observed, "code": code, "value": value, "k_of_n": k_of_n,
               "expected": None if exp is None else {k: {**exp, **exp.get("oracle", {})}.get(k)
                                                     for k in ("expect", "codes", "range", "min_count", "class")},
               "match": match, "t": time.time(), **extra}
        self.append(row)
        if BLIND:                               # blinded harness smoke before the freeze: only errors are shown
            if observed == "error":
                print(f"  [ERROR] {cell}: {code} {str(extra.get('error', ''))[:600]}", flush=True)
            return row
        flag = {True: "OK  ", False: "DIFF", None: "----"}[match]
        v = "" if value is None else f" value={value}"
        print(f"  [{flag}] {cell:44s} -> {observed} {code or ''}{v} {'' if k_of_n is None else k_of_n}", flush=True)
        return row

    def rep(self, cell, i, observed, code=None, value=None, **extra):
        r = {"cell": f"{cell}#{i}", "observed": observed, "code": code, "value": value, "t": time.time(), **extra}
        self.append(r)
        if BLIND:
            return r
        print(f"         {cell}#{i}: {observed} {code or ''} {'' if value is None else value}", flush=True)
        return r


def code_hashes():
    from frozen_v9 import current_freeze_path, frozen
    cur = frozen()
    fz = current_freeze_path()
    eq = None
    if fz.exists():
        want = {ln.split("  ", 1)[1]: ln.split("  ", 1)[0] for ln in fz.read_text().splitlines()
                if ln and not ln.startswith("#")}
        eq = all(cur.get(f) == h for f, h in want.items() if not f.startswith("runs/"))
    return {"files": cur, "freeze_file": fz.name,
            "frozen_file_sha256": hashlib.sha256(fz.read_bytes()).hexdigest() if fz.exists() else None,
            "equals_freeze": eq}


def write(name, rows, meta=None, t0=None, host0=None):
    cells = {}
    for r in rows:
        if "#" not in r.get("cell", "#"):
            cells.setdefault(r["cell"], []).append(r.get("match"))
    ch = code_hashes()
    out = {"code": ch, "confirmatory_code": bool(ch["equals_freeze"]), "expected_file_sha256": EXPECTED_SHA,
           "host_before": host0, "host_after": host_info(),
           "started": time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(t0 or time.time())),
           "duration_s": round(time.time() - (t0 or time.time()), 1), "meta": meta or {}, "rows": rows,
           "summary": {"cells": len(cells), "match": sum(1 for v in cells.values() if all(x is True for x in v)),
                       "diff": sorted(k for k, v in cells.items() if any(x is False for x in v)),
                       "unregistered": sorted(k for k, v in cells.items() if all(x is None for x in v)),
                       "errors": sum(1 for r in rows if r.get("observed") == "error")}}
    RUNS.mkdir(parents=True, exist_ok=True)
    p = RUNS / f"{name}.json"
    if BLIND:
        p = Path(os.environ["P4_BLIND"]) / f"{name}.blind.json"
        p.write_text(json.dumps(out, default=str))
        print(f"-> blinded smoke written outside runs/: errors={out['summary']['errors']}", flush=True)
        return out
    p.write_text(json.dumps(out, indent=1, default=str))
    print(f"-> {p.name}: {out['summary']}", flush=True)
    return out


def cell(rows, name, fn):
    t0 = time.time()
    try:
        fn()
    except Exception as ex:  # noqa: BLE001
        rows.add(name, "error", type(ex).__name__, error=f"{ex} {traceback.format_exc()[-900:]}")
    print(f"     ({name}: {time.time() - t0:.1f} s)", flush=True)


def stats(xs):
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return {"n": 0}
    import statistics as st
    q = lambda p: xs[min(len(xs) - 1, int(round(p * (len(xs) - 1))))]  # noqa: E731
    return {"n": len(xs), "median": q(0.5), "p25": q(0.25), "p75": q(0.75), "min": xs[0], "max": xs[-1],
            "mean": st.fmean(xs)}


def ci95(xs):
    import statistics as st
    n = len(xs)
    if n < 2:
        return [None, None]
    m, s = st.fmean(xs), st.stdev(xs)
    t = {2: 12.71, 3: 4.30, 4: 3.18, 5: 2.78, 6: 2.57, 7: 2.45, 8: 2.36, 9: 2.31, 10: 2.26}.get(n, 2.0)
    return [m - t * s / n ** 0.5, m + t * s / n ** 0.5]


# ============================================================================ gateway provisioning / launch
class GatewayKit:
    """One provisioned v9 gateway: installation, launch lock (runtime id), keys, configuration, state; launch / stop."""

    def __init__(self, root, gw_id, python=None, roots=None, build="production"):
        import provision_v9 as PV
        self.PV = PV
        self.root = Path(root)
        self.gw = gw_id
        self.py = python or sys.executable
        self.inst = PV.install(self.root / "install", build=build)
        self.kd = self.root / "keys"
        self.pub = PV.new_keys(self.kd)
        self.key = (self.kd / "supervisor.key").read_bytes()
        self.plant_key = (self.kd / "plant.key").read_bytes()
        warm, _ = PV.make_bundle_v6(REF_BUNDLE, self.root / "warm", ["0" * 64], RELATIONS, note="warm-up only")
        self.lock_path = self.root / "launch.lock"
        self.lock, self.doc, self.doc_raw = PV.make_lock(self.inst, roots or PV.default_roots(self.py), self.key,
                                                         self.lock_path, warm, python=self.py)
        self.runtime_id = self.doc["runtime_id"]
        self.cfg_path = None
        self.readonly = True                    # v8/v9: --readonly-code is on by default
        self.proc = None

    def bundle(self, dst, policy=None, compatible=None, note="", extractor=None):
        return self.PV.make_bundle_v6(REF_BUNDLE, dst, compatible or [self.runtime_id], RELATIONS, policy, note,
                                      extractor=extractor)

    def configure(self, cfg, service_uid=None, service_gid=None):
        self.cfg = {"gateway_id": self.gw, "install_dir": str(self.inst), "threads": 2, "interop_threads": 1,
                    "env": {"OMP_NUM_THREADS": "2", "MKL_NUM_THREADS": "2", "OMP_WAIT_POLICY": "PASSIVE",
                            "KMP_BLOCKTIME": "0"}, **cfg}
        self.cfg_path = self.PV.provision(self.root / "state", self.kd, self.cfg, service_uid, service_gid)
        return self.cfg_path

    def cmd(self):
        return self.PV.launch_cmd(self.inst, self.kd, self.lock_path, python=self.py, cfg_path=self.cfg_path,
                                  readonly_code=self.readonly)

    def launch(self, env=None, detach=False, extra_env=None):
        e = {"PATH": "/usr/bin:/bin" if os.name != "nt" else os.environ.get("PATH", ""),
             "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""), "HOME": os.environ.get("HOME", str(self.root))}
        if os.name == "nt":
            e = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "LD_"))}
        e.update(extra_env or {})
        self.stderr_path = self.root / f"supervisor_{int(time.time() * 1000)}.err"
        errf = open(self.stderr_path, "wb")
        if detach and os.name != "nt":
            r = subprocess.run(["setsid", "-f", *self.cmd()], env=env or e, stdout=subprocess.DEVNULL, stderr=errf,
                               cwd=str(self.root))
            time.sleep(0.5)
            self.proc = None
            self.pid = self._find_pid()
            return r
        self.proc = subprocess.Popen(self.cmd(), env=env or e, stdout=subprocess.DEVNULL, stderr=errf,
                                     cwd=str(self.root))
        self.pid = self.proc.pid
        return self.proc

    def _find_pid(self, timeout=10):
        t_end = time.time() + timeout
        key = str(self.cfg_path or (self.kd / "config.json"))
        while time.time() < t_end:
            try:
                import psutil
                for p in psutil.process_iter(["pid", "cmdline"]):
                    if p.info["cmdline"] and key in p.info["cmdline"]:
                        return p.info["pid"]
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.2)
        return None

    def alive(self):
        if self.proc is not None:
            return self.proc.poll() is None
        try:
            import psutil
            return self.pid is not None and psutil.pid_exists(self.pid) and \
                psutil.Process(self.pid).status() != "zombie"
        except Exception:  # noqa: BLE001
            return False

    def stop(self):
        try:
            if self.proc is not None and self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(10)
            elif self.pid:
                os.kill(self.pid, 9)
        except Exception:  # noqa: BLE001
            pass

    def stderr_tail(self):
        try:
            return self.stderr_path.read_bytes().decode(errors="replace")[-1500:]
        except Exception:  # noqa: BLE001
            return ""


def wait_for(pred, timeout, step=0.1):
    t_end = time.time() + timeout
    while time.time() < t_end:
        v = pred()
        if v:
            return v
        time.sleep(step)
    return None


def anchor_for_anvil(ch, R, approvers, k=2, issued_at=0):
    import lightclient_v9 as LC
    from eth_utils import keccak
    body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": ch.chain_id, "registry": R.address,
            "code_keccak": "0x" + keccak(bytes(ch.w3.eth.get_code(R.address))).hex(), "sealers": [],
            "approvers": [a.address for a in approvers], "k": k, "checkpoint": None, "issued_at": issued_at}
    return LC.make_anchor(body, approvers[:k])


def sha_hex(b):
    return hashlib.sha256(b).hexdigest()
