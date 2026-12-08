"""Cross-feature consistency relations derived from TRAINING rows (v5, work item 10; round-4 R1 M1, R7 M1).

The per-feature input domain of v4 ([train min, train max] per raw feature) cannot see a row whose features are
individually plausible but jointly impossible (payload bytes > IP bytes, min > max, a sub-count above its total, ...).
This module derives such cross-feature relations from the TRAINING rows of one dataset/split key (never validation or
test rows), stores them as a canonical JSON document, and checks rows against them with vectorised numpy.

  python consistency_v5.py derive [--keys xiiotid xiiotid_random cic2025 cic2025_time cic2025_dev] [--out runs/v5]
      -> runs/v5/relations_<key>.json        (setup step: training rows only)
  python consistency_v5.py check <key> [--part train|val] [--smoke]      (development: flag rates on train/val only)

Candidate relations come from TEMPLATES written from the feature semantics of each dataset family; every candidate is
then evaluated on the training rows of that key and KEPT IF ITS SUPPORT IS >= 0.9999 (violation rate <= 1e-4 among the
training rows where it applies, and it applies to >= 100 training rows). Relations with support exactly 1 are marked
"hard": true. Dropped candidates are listed with their support (transparency). Bounds fitted on training data (the
min / max bytes-per-packet ratios) hold on 100 % of training rows by construction ("fitted": true).

Families and templates (feature names are the real column names of the cached audit tables):
  X-IIoTID (Zeek conn-style flow rows; Scr_* = originator, Des_* = responder):
    payload <= IP-layer bytes per direction (also in an "unless missed_bytes > 0" form: Zeek capture-loss rows);
    payload + 20 x packets <= IP bytes (>= 20 header bytes per packet); IP bytes / packets and payload / packets
    within the [min, max] ratio seen in training (an MTU-like bound, per direction); packets == 0 => bytes == 0;
    total_packet == Scr_pkts + Des_pkts; total_bytes == Scr_bytes + Des_bytes + Scr_ip_bytes + Des_ip_bytes;
    paket_rate == total_packet / Duration; byte_rate == total_bytes / Duration; Scr/Des_packts_ratio == pkts /
    total_packet; Scr/Des_bytes_ratio == (bytes + ip_bytes) / total_bytes (derived fields, within a relative tolerance
    of 1e-6 plus 1e-6 absolute: the table stores them to about 9 significant digits); count > 0 => count > 0
    implications among the byte / packet counts; binary-flag value => count > 0 or == 0 implications (premise in
    >= 1 % of training rows); the missing-value (NaN) pattern of the row is one seen in training.
  CIC-IIoT-2025 (DataSense 1-s device windows, network_* and log_* aggregates):
    min <= avg <= max and min <= max for every {min, avg, max, std_deviation} family; std <= (max - min) / 2
    (population std); Bhatia-Davis std^2 <= (max - avg)(avg - min); max == min => std == 0 and avg == min;
    {packets, ips, ports, protocols, macs}: dst <= all, src <= all, all <= src + dst; packets_all == src + dst;
    every tcp-flags-<f>_count, fragmented-packets, ips_dst / ports_dst / ports_src / protocols_all <= packets_all;
    ips_all / ports_all / macs_all <= 2 x packets_all; packets_all == 0 => every other network_* field == 0;
    mean inter-packet interval x (packets - 1) <= 1000 ms (1-s window) and == 0 with < 2 packets (same for log
    messages); log_data-types_count <= log_messages_count; per-bit: a TCP flag bit set in tcp-flags_min / _max =>
    the count of that flag >= 1; count / max > 0 => count / max > 0 implications among network count and max fields
    (premise in >= 0.5 % of training rows).

Relation classes. "semantic": follows from protocol / aggregation semantics (every template above except the mined
implications); "structural": the NaN pattern (which fields the extractor produced); "empirical": the MINED implications
(count > 0 => count > 0, flag value => count) that hold on the training rows but encode dataset composition as much
as semantics (e.g. "RST seen => ACK seen" is not a TCP rule). The document's "enforced_classes" = [semantic,
structural] is what a gateway enforces and what the headline flag rates use; the empirical class is reported as an
extended check (the triggered rows of backdoor_v5.py must pass both).

ConsistencyCheck(relations_doc, feature_names[, classes])(X) -> (violation mask per row, {relation id: violating
rows}); classes defaults to the document's enforced_classes. NaN in an operand makes a relation not applicable (NaN /
inf rows are the input-domain check's job), except the NaN-pattern relation. `sha256` is the SHA-256 of the canonical
JSON of the relations document (which includes enforced_classes), so a manifest can bind it; `classes` records which
classes this instance checks.
"""
import argparse
import hashlib
import json
import sys
from itertools import combinations
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

SCHEMA = "p4-consistency-relations/1"
KEEP_SUPPORT = 0.9999
MIN_APPLICABLE = 100
REL_TOL = 1e-6
ABS_TOL = 1e-6
IMPL_PREMISE_X = 0.01          # binary-flag implications (X-IIoTID): premise share of training rows
IMPL_PREMISE_CIC = 0.005       # positivity implications (CIC): premise share of training rows
WINDOW_MS = 1000.0
PH_CACHE = HERE.parent / "posthoc" / "s28" / "cache"
KEYS = ["xiiotid", "xiiotid_random", "cic2025", "cic2025_time", "cic2025_dev"]
ENFORCED = ["semantic", "structural"]
CLASSES = ["semantic", "structural", "empirical"]
TCP_BITS = {"fin": 1, "syn": 2, "rst": 4, "psh": 8, "ack": 16, "urg": 32}


# ============================================================================ data access (train modules)
def train_modules():
    from formats import _train_modules
    return _train_modules()


def register_posthoc(p4data):
    """Register the post hoc CIC device-blocked split key in THIS process only (posthoc/cic_splits.py cache; the same
    mechanism as posthoc/s28/ph_run.py). p4data.py is not modified."""
    if "cic2025_dev" in p4data.DATASETS:
        return
    orig = p4data.cache_path

    def _cp(src, variant):
        if variant == "F_strict__ph":
            return PH_CACHE / f"{src}__{variant}.npz"
        return orig(src, variant)
    p4data.cache_path = _cp
    base = dict(p4data.DATASETS["cic2025"])
    p4data.DATASETS["cic2025_dev"] = dict(base, variant="F_strict__ph", split="dev", role="posthoc", parent="cic2025",
                                          note="POST HOC device-blocked CIC split (posthoc/cic_splits.py)")


def load_data(key, parts=("train",), smoke=None):
    _, p4data, _ = train_modules()
    register_posthoc(p4data)
    return p4data.load(key, smoke=smoke, parts=parts)


def fstr(x):
    x = float(x)
    if not np.isfinite(x):
        raise ValueError(x)
    return repr(x)


def canon_bytes(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def relations_sha256(doc):
    return hashlib.sha256(canon_bytes(doc)).hexdigest()


# ============================================================================ relation evaluation
def _tol(scale):
    return ABS_TOL + REL_TOL * np.abs(scale)


def _finite(*cols):
    m = np.ones(len(cols[0]), bool)
    for c in cols:
        m &= np.isfinite(c)
    return m


def evaluate(rel, X, ix):
    """-> (applicable mask, violation mask) of one relation on rows X (float64, raw features)."""
    k = rel["kind"]
    col = lambda f: X[:, ix[f]]                                              # noqa: E731
    with np.errstate(invalid="ignore", divide="ignore", over="ignore"):
        if k in ("lin_le", "lin_eq"):
            cs = [float(c) for c, _ in rel["terms"]]
            xs = [col(f) for _, f in rel["terms"]]
            app = _finite(*xs)
            if rel.get("unless_pos"):
                g = col(rel["unless_pos"])
                app &= np.isfinite(g) & ~(g > 0)
            s = np.zeros(len(X))
            sc = np.zeros(len(X))
            for c, x in zip(cs, xs):
                s = s + c * x
                sc = sc + np.abs(c * x)
            const = float(rel.get("const", "0.0"))
            d = s - const
            viol = (d > _tol(sc)) if k == "lin_le" else (np.abs(d) > _tol(sc))
            return app, app & viol
        if k == "div_eq":
            out, den = col(rel["out"]), col(rel["den"])
            nums = [col(f) for f in rel["num"]]
            app = _finite(out, den, *nums) & (den > 0)
            num = np.zeros(len(X))
            for x in nums:
                num = num + x
            f = num / np.where(den > 0, den, 1.0)
            return app, app & (np.abs(out - f) > _tol(f))
        if k == "zero_implies_zero":
            z = col(rel["if_zero"])
            app = np.isfinite(z) & (z == 0)
            viol = np.zeros(len(X), bool)
            for f in rel["then_zero"]:
                x = col(f)
                viol |= np.isfinite(x) & (x != 0)
            return app, app & viol
        if k == "pos_implies_pos":
            a, b = col(rel["if_pos"]), col(rel["then_pos"])
            app = np.isfinite(b) & (a > 0)
            return app, app & ~(b > 0)
        if k == "value_implies":
            fl, x = col(rel["flag"]), col(rel["x"])
            app = np.isfinite(x) & (fl == float(rel["value"]))
            bad = ~(x > 0) if rel["then"] == "pos" else (x != 0)
            return app, app & bad
        if k == "bit_implies":
            x, y = col(rel["x"]), col(rel["y"])
            fin = _finite(x, y) & (x >= 0)
            xi = np.where(fin, x, 0).astype(np.int64)
            app = fin & ((xi & int(rel["bit"])) != 0)
            return app, app & (y < 1)
        if k == "std_range":
            sd, mn, mx = col(rel["std"]), col(rel["min"]), col(rel["max"])
            app = _finite(sd, mn, mx)
            return app, app & (sd - (mx - mn) / 2 > _tol(mx - mn))
        if k == "bhatia_davis":
            sd, mn, av, mx = col(rel["std"]), col(rel["min"]), col(rel["avg"]), col(rel["max"])
            app = _finite(sd, mn, av, mx)
            rhs = (mx - av) * (av - mn)
            return app, app & (sd * sd - rhs > _tol((mx - mn) ** 2))
        if k == "const_implies":
            sd, mn, av, mx = col(rel["std"]), col(rel["min"]), col(rel["avg"]), col(rel["max"])
            app = _finite(sd, mn, av, mx) & (mx == mn)
            return app, app & ((np.abs(sd) > _tol(mx)) | (np.abs(av - mn) > _tol(mn)))
        if k == "span":
            iv, n = col(rel["interval"]), col(rel["count"])
            K = float(rel["window"])
            app = _finite(iv, n)
            many = n >= 2
            viol = np.where(many, iv * (n - 1) - K > _tol(K), iv != 0)
            return app, app & viol
        if k == "nan_pattern":
            cols = [ix[f] for f in rel["features"]]
            code = _nan_codes(X[:, cols])
            ok = np.isin(code, np.array([int(p, 2) for p in rel["patterns"]], dtype=np.uint64))
            return np.ones(len(X), bool), ~ok
    raise ValueError(f"unknown relation kind {k}")


def _nan_codes(Xs):
    n, d = Xs.shape
    assert d <= 63
    w = (np.uint64(1) << np.arange(d - 1, -1, -1, dtype=np.uint64))
    return (np.isnan(Xs).astype(np.uint64) * w[None, :]).sum(1).astype(np.uint64)


def relation_features(rel):
    k = rel["kind"]
    if k in ("lin_le", "lin_eq"):
        return [f for _, f in rel["terms"]] + ([rel["unless_pos"]] if rel.get("unless_pos") else [])
    if k == "div_eq":
        return [rel["out"], rel["den"]] + list(rel["num"])
    if k == "zero_implies_zero":
        return [rel["if_zero"]] + list(rel["then_zero"])
    if k == "pos_implies_pos":
        return [rel["if_pos"], rel["then_pos"]]
    if k == "value_implies":
        return [rel["flag"], rel["x"]]
    if k == "bit_implies":
        return [rel["x"], rel["y"]]
    if k in ("std_range", "bhatia_davis", "const_implies"):
        return [rel[x] for x in ("std", "min", "avg", "max") if x in rel]
    if k == "span":
        return [rel["interval"], rel["count"]]
    if k == "nan_pattern":
        return list(rel["features"])
    raise ValueError(k)


class ConsistencyCheck:
    """Vectorised check of the kept relations of one relations document.

    check = ConsistencyCheck(doc, feature_names); bad, counts = check(X)
      bad     bool (n,) : the row violates >= 1 relation
      counts  {relation id: number of violating rows}
    check.sha256 is the SHA-256 of the canonical JSON of `doc` (bind it in a manifest next to input_domain)."""

    def __init__(self, relations_doc, feature_names, classes=None):
        if relations_doc.get("schema") != SCHEMA:
            raise ValueError("not a consistency relations document")
        self.doc = relations_doc
        self.sha256 = relations_sha256(relations_doc)
        self.classes = sorted(classes if classes is not None else relations_doc["enforced_classes"])
        self.ix = {f: i for i, f in enumerate(feature_names)}
        self.relations = [r for r in relations_doc["relations"] if r["class"] in self.classes]
        missing = sorted({f for r in self.relations for f in relation_features(r) if f not in self.ix})
        if missing:
            raise ValueError(f"features missing from the schema: {missing}")
        self.ids = [r["id"] for r in self.relations]

    def matrix(self, X):
        X = np.asarray(X, np.float64)
        V = np.zeros((len(X), len(self.relations)), bool)
        for j, r in enumerate(self.relations):
            V[:, j] = evaluate(r, X, self.ix)[1]
        return V

    def __call__(self, X):
        V = self.matrix(X)
        return V.any(1), {i: int(c) for i, c in zip(self.ids, V.sum(0))}


# ============================================================================ candidate templates
def _rel(kind, rid, **kw):
    cls = {"pos_implies_pos": "empirical", "value_implies": "empirical", "nan_pattern": "structural"}.get(kind,
                                                                                                         "semantic")
    return {"id": rid, "kind": kind, "class": cls, **kw}


def le(a, b, rid=None, unless=None):
    r = _rel("lin_le", rid or f"{a} <= {b}" + (f" unless {unless} > 0" if unless else ""),
             terms=[["1.0", a], ["-1.0", b]], const="0.0")
    if unless:
        r["unless_pos"] = unless
    return r


def lin(kind, rid, terms, const=0.0, unless=None):
    r = _rel(kind, rid, terms=[[fstr(c), f] for c, f in terms], const=fstr(const))
    if unless:
        r["unless_pos"] = unless
    return r


def x_family(F, X):
    """X-IIoTID templates (flow rows, Zeek conn semantics)."""
    ix = {f: i for i, f in enumerate(F)}
    c = lambda f: X[:, ix[f]]                                                # noqa: E731
    out = []
    for s in ("Scr", "Des"):
        b, ip, p = f"{s}_bytes", f"{s}_ip_bytes", f"{s}_pkts"
        out.append(le(b, ip))
        out.append(le(b, ip, unless="missed_bytes"))
        out.append(lin("lin_le", f"{b} + 20*{p} <= {ip}", [(1, b), (20, p), (-1, ip)]))
        out.append(lin("lin_le", f"{b} + 20*{p} <= {ip} unless missed_bytes > 0", [(1, b), (20, p), (-1, ip)],
                       unless="missed_bytes"))
        for num in (ip, b):
            x, n = c(num), c(p)
            m = np.isfinite(x) & np.isfinite(n) & (n > 0)
            r = x[m] / n[m]
            lo, hi = float(r.min()), float(r.max())
            a = lin("lin_le", f"{num} <= {hi:.6g}*{p}", [(1, num), (-hi, p)])
            a["fitted"] = True
            out.append(a)
            if lo > 0:
                a = lin("lin_le", f"{lo:.6g}*{p} <= {num}", [(lo, p), (-1, num)])
                a["fitted"] = True
                out.append(a)
        out.append(_rel("zero_implies_zero", f"{p} == 0 => {b}, {ip} == 0", if_zero=p, then_zero=[b, ip]))
    out.append(lin("lin_eq", "total_packet == Scr_pkts + Des_pkts",
                   [(1, "total_packet"), (-1, "Scr_pkts"), (-1, "Des_pkts")]))
    out.append(lin("lin_eq", "total_bytes == Scr_bytes + Des_bytes + Scr_ip_bytes + Des_ip_bytes",
                   [(1, "total_bytes"), (-1, "Scr_bytes"), (-1, "Des_bytes"), (-1, "Scr_ip_bytes"),
                    (-1, "Des_ip_bytes")]))
    out.append(_rel("div_eq", "paket_rate == total_packet / Duration", out="paket_rate", num=["total_packet"],
                    den="Duration"))
    out.append(_rel("div_eq", "byte_rate == total_bytes / Duration", out="byte_rate", num=["total_bytes"],
                    den="Duration"))
    out.append(_rel("div_eq", "Scr_packts_ratio == Scr_pkts / total_packet", out="Scr_packts_ratio",
                    num=["Scr_pkts"], den="total_packet"))
    out.append(_rel("div_eq", "Des_pkts_ratio == Des_pkts / total_packet", out="Des_pkts_ratio",
                    num=["Des_pkts"], den="total_packet"))
    out.append(_rel("div_eq", "Scr_bytes_ratio == (Scr_bytes + Scr_ip_bytes) / total_bytes", out="Scr_bytes_ratio",
                    num=["Scr_bytes", "Scr_ip_bytes"], den="total_bytes"))
    out.append(_rel("div_eq", "Des_bytes_ratio == (Des_bytes + Des_ip_bytes) / total_bytes", out="Des_bytes_ratio",
                    num=["Des_bytes", "Des_ip_bytes"], den="total_bytes"))
    counts = ["Scr_bytes", "Des_bytes", "Scr_pkts", "Des_pkts", "Scr_ip_bytes", "Des_ip_bytes", "missed_bytes",
              "total_bytes", "total_packet"]
    for a, b in ((a, b) for a in counts for b in counts if a != b):
        if (c(a) > 0).mean() >= IMPL_PREMISE_X:
            out.append(_rel("pos_implies_pos", f"{a} > 0 => {b} > 0", if_pos=a, then_pos=b))
    nums = [f for f in F if f not in counts]
    for fl in nums:
        x = c(fl)
        v = np.unique(x[np.isfinite(x)])
        if len(v) != 2:
            continue
        for val in v:
            if (x == val).mean() < IMPL_PREMISE_X:
                continue
            for cnt in counts:
                for then in ("pos", "zero"):
                    out.append(_rel("value_implies", f"{fl} == {val:g} => {cnt} {'> 0' if then == 'pos' else '== 0'}",
                                    flag=fl, value=fstr(val), x=cnt, then=then))
    pats = sorted({format(int(p), f"0{len(F)}b") for p in np.unique(_nan_codes(X))})
    out.append(_rel("nan_pattern", "NaN pattern seen in training", features=list(F), patterns=pats))
    return out


def cic_family(F, X):
    """CIC-IIoT-2025 templates (DataSense 1-s device windows)."""
    fs = set(F)
    P = "network_"
    out = []
    stats = sorted({f[:-4] for f in F if f.endswith("_avg")})
    for s in stats:
        mn, av, mx, sd = s + "_min", s + "_avg", s + "_max", s + "_std_deviation"
        if not {mn, av, mx} <= fs:
            continue
        out += [le(mn, av), le(av, mx), le(mn, mx)]
        if sd in fs:
            out.append(_rel("std_range", f"{sd} <= ({mx} - {mn})/2", std=sd, min=mn, max=mx))
            out.append(_rel("bhatia_davis", f"{sd}^2 <= ({mx} - {av})({av} - {mn})", std=sd, min=mn, avg=av, max=mx))
            out.append(_rel("const_implies", f"{mx} == {mn} => {sd} == 0, {av} == {mn}", std=sd, min=mn, avg=av,
                            max=mx))
    for g in ("packets", "ips", "ports", "protocols", "macs"):
        a, s_, d_ = f"{P}{g}_all_count", f"{P}{g}_src_count", f"{P}{g}_dst_count"
        if a not in fs:
            continue
        for sub in (s_, d_):
            if sub in fs:
                out.append(le(sub, a))
        if s_ in fs and d_ in fs:
            out.append(lin("lin_le", f"{a} <= {s_} + {d_}", [(1, a), (-1, s_), (-1, d_)]))
    pa = P + "packets_all_count"
    if {P + "packets_src_count", P + "packets_dst_count"} <= fs:
        out.append(lin("lin_eq", f"{pa} == src + dst", [(1, pa), (-1, P + "packets_src_count"),
                                                         (-1, P + "packets_dst_count")]))
    sub_pa = [f for f in F if f.startswith(P + "tcp-flags-") and f.endswith("_count")]
    sub_pa += [P + x for x in ("fragmented-packets", "ips_dst_count", "ips_src_count", "ports_dst_count",
                               "ports_src_count", "protocols_all_count", "protocols_dst_count", "protocols_src_count")]
    for f in sub_pa:
        if f in fs:
            out.append(le(f, pa))
    for f in (P + "ips_all_count", P + "ports_all_count", P + "macs_all_count", P + "macs_dst_count"):
        if f in fs:
            out.append(lin("lin_le", f"{f} <= 2*{pa}", [(1, f), (-2, pa)]))
    others = [f for f in F if f.startswith(P) and f != pa]
    out.append(_rel("zero_implies_zero", f"{pa} == 0 => every other network_* == 0", if_zero=pa, then_zero=others))
    if P + "interval-packets" in fs:
        out.append(_rel("span", f"{P}interval-packets * ({pa} - 1) <= {WINDOW_MS:g}", interval=P + "interval-packets",
                        count=pa, window=fstr(WINDOW_MS)))
    if {"log_interval-messages", "log_messages_count"} <= fs:
        out.append(_rel("span", f"log_interval-messages * (log_messages_count - 1) <= {WINDOW_MS:g}",
                        interval="log_interval-messages", count="log_messages_count", window=fstr(WINDOW_MS)))
    if {"log_data-types_count", "log_messages_count"} <= fs:
        out.append(le("log_data-types_count", "log_messages_count"))
        out.append(_rel("zero_implies_zero", "log_messages_count == 0 => log_data-types_count, log_interval-messages "
                        "== 0", if_zero="log_messages_count",
                        then_zero=[f for f in ("log_data-types_count", "log_interval-messages") if f in fs]))
    for agg in ("min", "max"):
        x = f"{P}tcp-flags_{agg}"
        if x not in fs:
            continue
        for name, bit in TCP_BITS.items():
            y = f"{P}tcp-flags-{name}_count"
            if y in fs:
                out.append(_rel("bit_implies", f"{x} has the {name.upper()} bit => {y} >= 1", x=x, bit=bit, y=y))
    ix = {f: i for i, f in enumerate(F)}
    cnt = [f for f in F if f.startswith(P) and (f.endswith("_count") or f.endswith("_max")
                                                 or f == P + "fragmented-packets")]
    pos = {f: X[:, ix[f]] > 0 for f in cnt}
    for a, b in ((a, b) for a in cnt for b in cnt if a != b):
        if pos[a].mean() >= IMPL_PREMISE_CIC:
            out.append(_rel("pos_implies_pos", f"{a} > 0 => {b} > 0", if_pos=a, then_pos=b))
    out.append(_rel("nan_pattern", "NaN pattern seen in training", features=list(F),
                    patterns=sorted({format(int(p), f"0{len(F)}b") for p in np.unique(_nan_codes(X))})))
    return out


def family(F):
    if "Scr_ip_bytes" in F:
        return "x_iiotid_flow"
    if "network_packets_all_count" in F:
        return "cic_iiot2025_window"
    raise ValueError("no relation templates for this feature set")


def derive(key, smoke=None):
    D = load_data(key, parts=("train",), smoke=smoke)
    F, X = D["features"], D["X_train"]
    fam = family(F)
    cands = x_family(F, X) if fam == "x_iiotid_flow" else cic_family(F, X)
    ix = {f: i for i, f in enumerate(F)}
    kept, dropped = [], []
    seen = set()
    for r in cands:
        assert r["id"] not in seen, r["id"]
        seen.add(r["id"])
        app, viol = evaluate(r, X, ix)
        na, nv = int(app.sum()), int(viol.sum())
        sup = 1.0 - nv / na if na else 0.0
        rec = dict(r, n_applicable=na, n_violations=nv, support=fstr(sup), hard=bool(nv == 0))
        if na >= MIN_APPLICABLE and sup >= KEEP_SUPPORT:
            kept.append(rec)
        else:
            dropped.append({"id": r["id"], "kind": r["kind"], "class": r["class"], "n_applicable": na,
                            "n_violations": nv,
                            "support": fstr(sup)})
    union = np.zeros(len(X), bool)
    union_enf = np.zeros(len(X), bool)
    for r in kept:
        v = evaluate(r, X, ix)[1]
        union |= v
        if r["class"] in ENFORCED:
            union_enf |= v
    sd = D["split_desc"]
    doc = {"schema": SCHEMA, "dataset_key": key, "family": fam,
           "derived_from": {"part": "train", "n_rows": int(len(X)), "smoke_caps": list(smoke) if smoke else None,
                            "train_raw_rows_sha256": sd["train_raw_rows_sha256"],
                            "train_data_sha256": sd.get("train_data_sha256"),
                            "audit_splits_npz_sha256": sd["audit_splits_npz_sha256"], "split": sd["split"],
                            "src": sd["src"], "variant": sd["variant"]},
           "keep_rule": f"support >= {KEEP_SUPPORT} on the training rows where the relation applies, and >= "
                        f"{MIN_APPLICABLE} applicable training rows; 'hard' = support 1",
           "tolerance": {"rel": fstr(REL_TOL), "abs": fstr(ABS_TOL),
                         "rule": "linear / derived relations: |violation| > abs + rel * scale"},
           "enforced_classes": list(ENFORCED),
           "train_rows_flagged": int(union.sum()),
           "train_rows_flagged_enforced": int(union_enf.sum()),
           "kept_by_class": {c: sum(r["class"] == c for r in kept) for c in CLASSES},
           "n_candidates": len(cands), "relations": kept, "dropped": dropped}
    return doc


# ============================================================================ CLI
def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("derive")
    d.add_argument("--keys", nargs="*", default=KEYS)
    d.add_argument("--out", default=str(HERE / "runs" / "v5"))
    c = sub.add_parser("check")
    c.add_argument("key")
    c.add_argument("--part", default="val", choices=["train", "val"])
    c.add_argument("--smoke", action="store_true")
    c.add_argument("--rel-dir", default=str(HERE / "runs" / "v5"))
    c.add_argument("--classes", nargs="*", default=None)
    a = ap.parse_args()
    if a.cmd == "derive":
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        for k in a.keys:
            doc = derive(k)
            p = out / f"relations_{k}.json"
            p.write_bytes(canon_bytes(doc))
            print(f"{k}: {len(doc['relations'])} kept ({sum(r['hard'] for r in doc['relations'])} hard; by class "
                  f"{doc['kept_by_class']}) of {doc['n_candidates']} candidates; train rows flagged (all / enforced) "
                  f"{doc['train_rows_flagged']} / {doc['train_rows_flagged_enforced']} of "
                  f"{doc['derived_from']['n_rows']}; sha256 {relations_sha256(doc)}", flush=True)
    else:
        doc = json.loads((Path(a.rel_dir) / f"relations_{a.key}.json").read_bytes())
        D = load_data(a.key, parts=(a.part,), smoke=(2000, 2000, 0) if a.smoke else None)
        chk = ConsistencyCheck(doc, D["features"], a.classes)
        X, y = D[f"X_{a.part}"], D[f"y_{a.part}"]
        bad, cnt = chk(X)
        nrm = y == D["normal_index"]
        print(json.dumps({"key": a.key, "part": a.part, "classes": chk.classes, "relations_sha256": chk.sha256,
                          "n": int(len(X)), "flag_rate": float(bad.mean()),
                          "flag_rate_normal": float(bad[nrm].mean()), "flag_rate_attack": float(bad[~nrm].mean()),
                          "violations": {k: v for k, v in cnt.items() if v}}, indent=1))


if __name__ == "__main__":
    main()
