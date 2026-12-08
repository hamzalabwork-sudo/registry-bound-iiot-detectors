"""Shared helpers for the post hoc Monte Carlo UQ analyses of paper 4 (uq/UQ_PLAN.md, sha256 ce998e1e...).

POST HOC UQ. Every script imports this module first. It
  * adds the user site-packages explicitly (python -I disables it; DEVIATIONS.md D11),
  * fixes the seeds (master 20261204; analysis k uses SeedSequence([20261204, k])),
  * records sha256 of every input file and of the code, the seeds, B and M in every output file,
  * gives percentile summaries (median and 95 % percentile interval).
"""
import datetime
import hashlib
import json
import platform
import site
import sys
from pathlib import Path

site.addsitedir(site.getusersitepackages())   # D11

import numpy as np  # noqa: E402

UQ = Path(__file__).resolve().parent
P4 = UQ.parent
CHAIN = P4 / "chain"
V5 = CHAIN / "runs" / "v5"
V6 = CHAIN / "runs" / "v6"
OUTDIR = UQ / "out"
FIGDIR = UQ / "figures"
OUTDIR.mkdir(exist_ok=True)
FIGDIR.mkdir(exist_ok=True)

MASTER_SEED = 20261204
B_DEFAULT = 2000
M_DEFAULT = 10000
PLAN_SHA256 = "ce998e1ee0d33b62c37cef0f820afe042901b5ededd2e09e414d51b1d78239bb"


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rng_for(analysis, stream=0):
    """Derived generator: analysis k (U1 = 1 ... U6 = 6); stream separates the M and 2M runs if needed."""
    return np.random.default_rng(np.random.SeedSequence([MASTER_SEED, analysis, stream]))


class Inputs:
    """Load JSON inputs and remember their sha256."""

    def __init__(self):
        self.files = {}

    def path(self, p):
        p = Path(p)
        self.files[str(p.relative_to(P4)).replace("\\", "/")] = sha256_file(p)
        return p

    def json(self, p):
        p = self.path(p)
        return json.loads(p.read_text(encoding="utf-8"))


def summ(x, axis=None):
    """median and 95 % percentile interval."""
    x = np.asarray(x, float)
    return {"median": float(np.nanmedian(x, axis=axis)), "lo95": float(np.nanpercentile(x, 2.5, axis=axis)),
            "hi95": float(np.nanpercentile(x, 97.5, axis=axis))}


def code_hashes(extra=()):
    files = [UQ / "uqcommon.py", Path(sys.argv[0]).resolve()] + [Path(e) for e in extra]
    return {str(Path(f).resolve().relative_to(P4)).replace("\\", "/"): sha256_file(f) for f in files}


def meta(analysis, inputs, B, M, extra_code=(), notes=None):
    return {"label": "POST HOC UQ (paper 4); plan uq/UQ_PLAN.md sha256 " + PLAN_SHA256,
            "analysis": analysis, "written_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "seeds": {"master": MASTER_SEED, "analysis_seed": [MASTER_SEED, int(analysis[1:])],
                      "derivation": "numpy SeedSequence([master, analysis_index, stream, ...]); bootstrap "
                                    "resampling uses a stream that is identical in the M and 2M runs, the Monte Carlo "
                                    "draws a separate stream (see each script)"},
            "B": B, "M": M, "inputs_sha256": inputs.files, "code_sha256": code_hashes(extra_code),
            "env": {"python": sys.version.split()[0], "numpy": np.__version__, "platform": platform.platform()},
            "notes": notes or []}


def flat_numbers(d, prefix=""):
    """Flatten nested dict/list of numbers into {path: value} for the convergence comparison."""
    out = {}
    if isinstance(d, dict):
        for k, v in d.items():
            out.update(flat_numbers(v, f"{prefix}/{k}" if prefix else str(k)))
    elif isinstance(d, (list, tuple)):
        for i, v in enumerate(d):
            out.update(flat_numbers(v, f"{prefix}[{i}]"))
    elif isinstance(d, (int, float, np.integer, np.floating)) and not isinstance(d, bool):
        out[prefix] = float(d)
    return out


def convergence(res_m, res_2m, rel_tol=0.01, abs_floor=None):
    """Compare every reported number of the M run with the 2M run. Relative change > rel_tol is flagged.
    Quantities whose M-run value is 0 are compared in absolute terms (reported separately)."""
    a, b = flat_numbers(res_m), flat_numbers(res_2m)
    keys = sorted(set(a) & set(b))
    flagged, worst, n_zero = [], (None, 0.0), 0
    for k in keys:
        x, y = a[k], b[k]
        if not (np.isfinite(x) and np.isfinite(y)):
            continue
        if x == 0:
            n_zero += 1
            if y != 0 and (abs_floor is None or abs(y) > abs_floor):
                flagged.append({"key": k, "M": x, "2M": y, "rel": None})
            continue
        r = abs(y - x) / abs(x)
        if abs_floor is not None and abs(y - x) <= abs_floor:
            continue
        if r > worst[1]:
            worst = (k, r)
        if r > rel_tol:
            flagged.append({"key": k, "M": x, "2M": y, "rel": r})
    return {"n_compared": len(keys), "n_zero_in_M_run": n_zero, "rel_tol": rel_tol,
            "abs_floor": abs_floor, "max_rel_change": worst[1], "max_rel_key": worst[0],
            "n_flagged_over_tol": len(flagged), "flagged": flagged[:200]}


def jd(o):
    if isinstance(o, np.integer):
        return int(o)
    if isinstance(o, np.floating):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, Path):
        return str(o)
    raise TypeError(type(o))


def write(name, obj):
    p = OUTDIR / name
    p.write_text(json.dumps(obj, indent=1, default=jd), encoding="utf-8")
    print("wrote", p, flush=True)
    return p
