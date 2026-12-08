"""Figures of the post hoc Monte Carlo UQ (vector PDF, IEEE column width, the style of
manuscript/scripts/make_figures.py: Okabe-Ito colours + markers + line styles, 8-pt serif, 3.45-in column).

python -I uq/make_uq_figures.py
  -> uq/figures/uq_availability_boff.pdf, uq_bandwidth_envelope.pdf, uq_fault_detection.pdf, uq_fleet_cdf.pdf,
     uq_tau_shift.pdf, figure_data_uq.txt (every plotted value with its source file / key)
Every plotted number is read from uq/out/*.json except the fleet CDF and the analytic fault curves, which are the
closed-form plug-in versions of the same models (stated in figure_data_uq.txt).
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import uqcommon as U  # noqa: E402

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from scipy import stats  # noqa: E402

OI = {"orange": "#E69F00", "sky": "#56B4E9", "green": "#009E73", "blue": "#0072B2", "verm": "#D55E00",
      "purple": "#CC79A7", "black": "#000000", "grey": "#999999"}
plt.rcParams.update({"font.size": 8, "axes.labelsize": 8, "xtick.labelsize": 8, "ytick.labelsize": 8,
                     "legend.fontsize": 7, "font.family": "serif", "pdf.fonttype": 42, "axes.linewidth": 0.6,
                     "lines.linewidth": 1.0})
COLW = 3.45
LOG = []
STY = [(OI["blue"], "o", "-"), (OI["verm"], "s", "--"), (OI["green"], "^", ":"), (OI["black"], "D", "-."),
       (OI["orange"], "v", (0, (5, 1, 1, 1)))]


def J(name):
    p = U.OUTDIR / name
    return json.loads(p.read_text(encoding="utf-8")), U.sha256_file(p)


def log(*a):
    LOG.append(" ".join(str(x) for x in a))


def fig_availability():
    d, h = J("u1_availability.json")
    log(f"## uq_availability_boff.pdf  source uq/out/u1_availability.json (sha256 {h}); share = median blind (or "
        f"stale-serving) s/day / median outage s/day (= degraded stale-serving s/day); scenario 1 outage/day, no reboot")
    fig, axes = plt.subplots(1, 2, figsize=(COLW, 2.8), sharey=True)
    boffs = [10, 30, 60, 120, 300, 600]
    for ci, bk in enumerate(("ledger", "tuf")):
        ax = axes[ci]
        for si, dn in enumerate(("30s", "5min", "1h")):
            key = f"{bk}|outage|{dn}|1/day|reboot 0"
            pol = d["results"][key]["policies"]
            den = pol["degraded"]["stale_serving_exposure_s_per_day"]["median"]
            c, mk, _ = STY[si]
            bl = np.array([pol[f"bounded_{b}"]["blind_s_per_day"]["median"] for b in boffs]) / den
            ex = np.array([pol[f"bounded_{b}"]["stale_serving_exposure_s_per_day"]["median"] for b in boffs]) / den
            ax.plot(boffs, bl, color=c, marker=mk, ms=3, ls="-", lw=1.0)
            ax.plot(boffs, ex, color=c, marker=mk, ms=3, ls="--", lw=1.0, mfc="white")
            fc = pol["fail_closed"]["blind_s_per_day"]["median"] / den
            log(key, "outage s/day", round(den, 2), "blind share", bl.round(4).tolist(), "stale share",
                ex.round(4).tolist(), "fail_closed blind share", round(fc, 4))
        ax.set_xscale("log")
        ax.set_ylim(-0.03, 1.08)
        ax.grid(True, lw=0.3, alpha=0.5)
        ax.set_title("ledger" if bk == "ledger" else "TUF", fontsize=8)
        ax.set_xlabel("offline budget $B_{off}$ (s)")
    axes[0].set_ylabel("share of outage time")
    from matplotlib.lines import Line2D
    hs = [Line2D([], [], color=STY[i][0], marker=STY[i][1], ms=3, ls="none") for i in range(3)]
    hs += [Line2D([], [], color="k", ls="-"), Line2D([], [], color="k", ls="--")]
    fig.legend(hs, ["outage 30 s", "outage 5 min", "outage 1 h", "blind", "stale-serving"], loc="lower center",
               ncol=3, frameon=False, fontsize=6.5, handlelength=1.6, columnspacing=0.8)
    fig.tight_layout(pad=0.3, rect=(0, 0.12, 1, 1))
    fig.savefig(U.FIGDIR / "uq_availability_boff.pdf")
    plt.close(fig)


def fig_bandwidth():
    d, h = J("u2_bandwidth.json")
    log(f"## uq_bandwidth_envelope.pdf  source uq/out/u2_bandwidth.json (sha256 {h}), results/fine_grid_for_figure")
    fg = d["results"]["fine_grid_for_figure"]
    fig, ax = plt.subplots(figsize=(COLW, 2.5))
    for si, r in enumerate((1.0, 0.33, 0.1)):
        rows = sorted([v for v in fg.values() if v["r"] == r], key=lambda v: v["I"])
        I = np.array([v["I"] for v in rows], float)
        med = np.array([v["mb_per_day"]["median"] for v in rows])
        lo = np.array([v["mb_per_day"]["lo95"] for v in rows])
        hi = np.array([v["mb_per_day"]["hi95"] for v in rows])
        c, mk, ls = STY[si]
        ax.fill_between(I, lo, hi, color=c, alpha=0.18, lw=0)
        ax.plot(I, med, color=c, marker=mk, ms=2.5, ls=ls, label=f"ledger, {r:g} block{'' if r == 1 else 's'}/s")
        log("ledger r", r, "I", I.tolist(), "MB/day median", med.round(2).tolist(), "lo95", lo.round(2).tolist(),
            "hi95", hi.round(2).tolist())
    Ig = np.array([1, 2, 5, 10, 15, 20, 30, 45, 60, 90, 120, 300, 600], float)
    ref = d["results"]["tuf_reference_bytes_per_read"]
    for k, lab, c, ls in (("keepalive_v6", "TUF, keep-alive (v6)", OI["black"], "-"),
                          ("no_keepalive_v5", "TUF, handshake per read (v5)", OI["grey"], "--")):
        y = ref[k] * 86400.0 / Ig / 1e6
        ax.plot(Ig, y, color=c, ls=ls, lw=1.0, label=lab)
        log("tuf", k, "bytes/read", ref[k], "MB/day", y.round(3).tolist())
    meas = {1: 280.82, 10: 222.89, 60: 21.8}
    ax.plot(list(meas), list(meas.values()), ls="none", marker="x", color=OI["verm"], ms=4, mew=1.0,
            label="ledger measured (v6 W)")
    log("ledger measured v6 W MB/day (RESULTS_V6 5.8 / harness_v6_W.json *_mb_per_day)", meas)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("read interval $I$ (s)")
    ax.set_ylabel("MB / day per gateway")
    ax.grid(True, lw=0.3, alpha=0.5, which="both")
    ax.legend(loc="lower left", frameon=False, handlelength=2.0, labelspacing=0.12, fontsize=6.5)
    fig.tight_layout(pad=0.3)
    fig.savefig(U.FIGDIR / "uq_bandwidth_envelope.pdf")
    plt.close(fig)


def fig_faults():
    d, h = J("u3_faults.json")
    log(f"## uq_fault_detection.pdf  source uq/out/u3_faults.json (sha256 {h}); analytic lines min(1, d/c)")
    fig, ax = plt.subplots(figsize=(COLW, 2.8))
    cgrid = np.logspace(np.log10(0.05), np.log10(2.0), 200)
    for si, dm in enumerate((10, 50, 250, 1000)):
        c, mk, ls = STY[si]
        ax.plot(cgrid, np.minimum(1, dm / 1000.0 / cgrid), color=c, ls=ls, lw=0.9, label=f"$d$ = {dm} ms")
        for cs in (0.25, 1.0):
            v = d["results"]["curves"][f"d={dm}ms|c={cs}s"]["mc_jittered"]["median"]
            ax.plot([cs], [v], color=c, marker=mk, ms=3.5, ls="none", mfc="white", mew=0.9)
            log(f"d={dm}ms c={cs}s analytic", min(1, dm / 1000 / cs), "MC jittered", round(v, 4))
    emp = d["results"]["comparison"]
    for key, lab, mk, dx in (("pooled_v6_transient", "measured, v6 (120 faults)", "*", 1.0),
                             ("v5_freeze10_M2_SUP_flip_and_restore_50ms", "measured, v5 (20)", "P", 1.08)):
        e = emp[key]
        lo, hi = e["posterior_cri95"]
        ax.errorbar([0.25 * dx], [e["empirical"]], yerr=[[e["empirical"] - lo], [hi - e["empirical"]]],
                    color=OI["black"], marker=mk, ms=5, ls="none", capsize=2, elinewidth=0.8, label=lab)
        log(key, "k/n", e["k"], e["n"], "CrI95", lo, hi)
    ax.set_xscale("log")
    ax.set_xlabel("self-check interval $c$ (s)")
    ax.set_ylabel("P(transient fault detected)")
    ax.set_ylim(-0.02, 1.05)
    ax.grid(True, lw=0.3, alpha=0.5, which="both")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.2), frameon=False, handlelength=2.0, labelspacing=0.12,
              fontsize=6.5, ncol=3, columnspacing=0.8)
    log("caption: lines = analytic min(1, d/c); open markers = Monte Carlo of the jittered schedule (x U(0.5, 1.5)); "
        "filled = measured 50-ms transient faults at c = 0.25 s (Beta(1,1) posterior 95 % CrI; v5 offset for legibility)")
    fig.tight_layout(pad=0.3)
    fig.savefig(U.FIGDIR / "uq_fault_detection.pdf")
    plt.close(fig)


def fig_fleet():
    d, h = J("u6_fleet.json")
    log(f"## uq_fleet_cdf.pdf  plug-in predictive CDF of the U6 model; C_e from uq/out/u6_fleet.json inputs_used "
        f"(sha256 {h}); P(T100 <= t) = mean_e clip((t - C_e) / I, 0, 1)^N")
    fl = d["inputs_used"]["fl"]
    fig, axes = plt.subplots(1, 2, figsize=(COLW, 2.1), sharey=True)
    I = 10.0
    for ai, bk in enumerate(("ledger", "tuf")):
        ax = axes[ai]
        C = np.array([r["min"] for r in fl[bk]])
        t = np.linspace(0, C.max() + I + 1, 600)
        for si, N in enumerate((10, 100, 1000)):
            c, mk, ls = STY[si]
            F100 = np.mean([np.clip((t - ce) / I, 0, 1) ** N for ce in C], axis=0)
            k = int(np.ceil(0.95 * N))
            F95 = np.mean([stats.beta.cdf(np.clip((t - ce) / I, 0, 1), k, N + 1 - k) for ce in C], axis=0)
            ax.plot(t, F100, color=c, ls=ls, label=f"N = {N}, 100 %")
            ax.plot(t, F95, color=c, ls=ls, lw=0.6, alpha=0.7)
            key = f"{bk}|I=10s|N={N}"
            log(key, "C_e", C.round(3).tolist(), "json t100 median", d["results"]["pull"][key]["t100_median_over_fleets"])
        ax.set_title(f"{'ledger' if bk == 'ledger' else 'TUF'}, read every {I:g} s", fontsize=8)
        ax.set_xlabel("time after revocation (s)")
        ax.grid(True, lw=0.3, alpha=0.5)
    axes[0].set_ylabel("P(fleet share refusing)")
    axes[0].legend(loc="lower right", frameon=False, handlelength=1.8, labelspacing=0.12, fontsize=6)
    fig.text(0.5, 0.005, "thick: 100 % of N gateways; thin: 95 %", ha="center", fontsize=6.5)
    fig.tight_layout(pad=0.3, rect=(0, 0.04, 1, 1))
    fig.savefig(U.FIGDIR / "uq_fleet_cdf.pdf")
    plt.close(fig)


def fig_tau():
    d, h = J("u4_detector.json")
    log(f"## uq_tau_shift.pdf  source uq/out/u4_detector.json (sha256 {h}), results/<ds>/groups")
    fig, axes = plt.subplots(1, 2, figsize=(COLW, 2.1))
    for ai, (ds, lab) in enumerate((("cic2025", "CIC IIoT 2025 (device)"), ("xiiotid", "X-IIoTID (host pair)"))):
        ax = axes[ai]
        g = d["results"][ds]["groups"]
        rows = [(r["tau_shift_own"], r.get("fpr_test_at_tau_own"), r.get("fpr_heldout_at_tau_deployed"))
                for r in g if "tau_shift_own" in r]
        rows.sort()
        x = np.arange(len(rows))
        ax.axhline(0, color=OI["grey"], lw=0.6)
        ax.plot(x, [r[0] for r in rows], marker="o", ms=3, ls="none", color=OI["blue"])
        ax.set_title(lab, fontsize=8)
        ax.set_xlabel("group (sorted)")
        ax.grid(True, lw=0.3, alpha=0.5)
        log(ds, "own-site tau shift (sorted)", [round(r[0], 3) for r in rows])
    axes[0].set_ylabel(r"$\tau_g - \tau_{deployed}$ (score units)")
    fig.tight_layout(pad=0.3)
    fig.savefig(U.FIGDIR / "uq_tau_shift.pdf")
    plt.close(fig)


def main():
    for f in (fig_availability, fig_bandwidth, fig_faults, fig_fleet, fig_tau):
        try:
            f()
        except FileNotFoundError as e:
            log("SKIPPED", f.__name__, e)
    log(f"code sha256 {U.sha256_file(Path(__file__))}")
    (U.FIGDIR / "figure_data_uq.txt").write_text("\n".join(LOG) + "\n", encoding="utf-8")
    print("\n".join(LOG[:5]))


if __name__ == "__main__":
    main()
