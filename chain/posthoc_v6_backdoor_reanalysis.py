"""POST HOC re-analysis of the v5 backdoor results (v6 work items 9(a) and 9(c); round-5 TRIAGE C2, D1).

POST HOC: written on 2026-12-04, after the v5 results were known and after the round-5 reviews pointed out the flaw.
It reads ONLY the existing v5 result files chain/runs/v5/backdoor_v5_<key>.json (no data rows, no model, no
training) and re-applies bounded decision rules to the per-reference statistics stored there. The registered v5
decision is reported unchanged next to every corrected decision; nothing here replaces a registered outcome.

9(a) approver differential test. Inputs per split: the honest fine-tunes H_ft (5), the honest retrains H_rt (4) and
the 5 backdoored fine-tunes, each with T1 (validation decision disagreement) and T2 (blind probe lost-detection), all
stored in `approver.honest_ft`, `approver.honest_rt`, `approver.backdoor`. Rules (approver_rule_v6.py):
  v5_registered   t-bound, union of H_ft and H_rt (as registered; recomputed and checked against the stored decision)
  ft_t            the same t-bound on H_ft alone (= the stored `ft` decision); undefined when the bound is >= 1
  ft_logit_t      logit-scale t prediction bound (99.5 %), H_ft alone
  union_logit_t   the same, union (wider) of H_ft and H_rt bands
  ft_beta         Beta(method of moments) 99.5 % quantile, H_ft alone
  union_beta      union of the H_ft and H_rt Beta bands
  pooled_beta     Beta band of the 9 pooled honest references
  pooled_rank     distribution-free: above the max of the 9 pooled honest references (honest false-alarm level <= 0.1)
A candidate is "noticed" if T1 or T2 is above its band (True), "not noticed" if both are defined and not above
(False), "undefined" (None) otherwise. Honest leave-one-out false alarms are recomputed for every rule. The exact
permutation p-value of "backdoored T2 values are larger than honest ones" is reported per split.
Missing from the JSON: the honest references' statistics for the SECONDARY triggers (computed with the secondary
trigger's blind mask in v5 but not stored), so the secondary-trigger decisions cannot be re-analysed; only the stored
v5 decision is copied.

9(c) relation flag rates behind two manuscript statements, from `test.consistency` and `test` counts:
  naive (v4-style, independent) overwrites of the SAME trigger values, flagged by the enforced relations, on every
  split, next to v4's ORIGINAL trigger (the favourable number reported in the paper); the share of consistent
  constructions that the relations / box rejected (excluded from "triggerable"); and the clean test flag rate split
  into benign (Normal) and attack rows with counts and 95 % Clopper-Pearson intervals (rows are temporally
  correlated on the chronological splits, so the intervals are nominal).

  python posthoc_v6_backdoor_reanalysis.py  -> runs/v6/posthoc_v6_backdoor_reanalysis.{json,md}
"""
import datetime
import hashlib
import json
import socket
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import approver_rule_v6 as R                                                  # noqa: E402

V5 = HERE / "runs" / "v5"
OUT = HERE / "runs" / "v6"
KEYS = ["xiiotid", "xiiotid_random", "cic2025", "cic2025_time", "cic2025_dev"]
LABEL = {"xiiotid": "X-IIoTID chronological", "xiiotid_random": "X-IIoTID random", "cic2025": "CIC random",
         "cic2025_time": "CIC time-blocked (per class, within-session benign)", "cic2025_dev": "CIC device-blocked (per class)"}
ST = [("T1_val_disagreement", R.EPS_T1), ("T2_probe_lost_detection", R.EPS_T2)]


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def bands(rule, ft, rt):
    """-> {stat: band dict} for one rule from lists of stats dicts."""
    out = {}
    for st, eps in ST:
        f = [x[st] for x in ft]
        r = [x[st] for x in rt]
        if rule == "v5_registered":
            b = R.union(R.t_v5(f), R.t_v5(r))
        elif rule == "ft_t":
            b = R.t_v5(f)
        elif rule == "ft_logit_t":
            b = R.logit_t(f, eps)
        elif rule == "union_logit_t":
            b = R.union(R.logit_t(f, eps), R.logit_t(r, eps))
        elif rule == "ft_beta":
            b = R.beta_mom(f, eps)
        elif rule == "union_beta":
            b = R.union(R.beta_mom(f, eps), R.beta_mom(r, eps))
        elif rule == "pooled_beta":
            b = R.beta_mom(f + r, eps)
        elif rule == "pooled_rank":
            b = R.rank_max(f + r)
        else:
            raise KeyError(rule)
        out[st] = b
    return out


RULES = ["v5_registered", "ft_t", "ft_logit_t", "union_logit_t", "ft_beta", "union_beta", "pooled_beta", "pooled_rank"]


def decide(cand, bd):
    per = {st: R.notice(cand[st], bd[st]) for st, _ in ST}
    v = list(per.values())
    dec = True if any(x is True for x in v) else (None if any(x is None for x in v) else False)
    return {"per_statistic": per, "noticed": dec}


def tri_count(xs):
    return {"noticed": sum(x is True for x in xs), "not_noticed": sum(x is False for x in xs),
            "undefined": sum(x is None for x in xs), "n": len(xs)}


def v5_unbounded_decide(cand, bd):
    """The registered v5 comparison (x > U, U may exceed 1) - reproduces the stored decision."""
    return any(cand[st] > bd[st]["U"] for st, _ in ST if bd[st].get("U") is not None)


def approver_part(key, r):
    a = r["approver"]
    ft, rt, bdr = a["honest_ft"], a["honest_rt"], a["backdoor"]
    out = {"split": key, "label": LABEL[key], "n_honest_ft": len(ft), "n_honest_rt": len(rt),
           "honest_ft_seeds": r["honest"]["ft_seeds"], "honest_rt_seeds": r["honest"]["rt_seeds"],
           "backdoor_seeds": [x["seed"] for x in bdr],
           "values": {st: {"honest_ft": [x[st] for x in ft], "honest_rt": [x[st] for x in rt],
                           "backdoor": [x[st] for x in bdr]} for st, _ in ST},
           "original_v5": {"approvers_notice_per_seed": [x["decision"]["approvers_notice"] for x in bdr],
                           "stored_bands_union": {st: bdr[0]["decision"]["bands"][st]["union"] for st, _ in ST},
                           "stored_bands_ft": {st: bdr[0]["decision"]["bands"][st]["ft"] for st, _ in ST},
                           "stored_bands_rt": {st: bdr[0]["decision"]["bands"][st]["rt"] for st, _ in ST},
                           "honest_false_alarms_loo": r["summary"]["honest_false_alarms_loo"],
                           "metric_notice_per_seed": r["summary"]["metric_notice_per_seed"]},
           "rules": {}}
    # reproduction check of the registered rule
    bd5 = bands("v5_registered", ft, rt)
    rep = [v5_unbounded_decide(x, bd5) for x in bdr]
    out["original_v5"]["recomputed_equals_stored"] = rep == out["original_v5"]["approvers_notice_per_seed"]
    out["original_v5"]["recomputed_bands_union"] = {st: bd5[st]["U"] for st, _ in ST}
    for rule in RULES:
        bd = bands(rule, ft, rt)
        decs = [decide(x, bd) for x in bdr]
        loo = []
        for name, lst in (("ft", ft), ("rt", rt)):
            for i, x in enumerate(lst):
                f2 = [y for j, y in enumerate(ft) if not (name == "ft" and j == i)]
                r2 = [y for j, y in enumerate(rt) if not (name == "rt" and j == i)]
                loo.append({"ref": name, "index": i, "noticed": decide(x, bands(rule, f2, r2))["noticed"]})
        out["rules"][rule] = {"bands": {st: bd[st] for st, _ in ST},
                              "per_seed": [{"seed": x["seed"], **d} for x, d in zip(bdr, decs)],
                              "backdoor_count": tri_count([d["noticed"] for d in decs]),
                              "honest_loo": tri_count([x["noticed"] for x in loo]), "honest_loo_detail": loo}
    t2 = out["values"]["T2_probe_lost_detection"]
    out["permutation_T2"] = {"vs_pooled_honest": R.all_above_pvalue(t2["backdoor"], t2["honest_ft"] + t2["honest_rt"]),
                             "vs_honest_ft": R.all_above_pvalue(t2["backdoor"], t2["honest_ft"])}
    out["secondary_triggers"] = {
        "note": "honest reference statistics for the secondary triggers were not stored in v5; not re-analysable",
        "stored_v5_decisions": [{"targets": x["targets"], "seed": x["seed"],
                                 "T2_probe_lost_detection": x["T2_probe_lost_detection"],
                                 "approvers_notice": x["decision"]["approvers_notice"]} for x in a["secondary"]]}
    return out


def cp(k, n, conf=0.95):
    from scipy.stats import beta
    if n == 0:
        return [None, None]
    a = (1 - conf) / 2
    lo = 0.0 if k == 0 else float(beta.ppf(a, k, n - k + 1))
    hi = 1.0 if k == n else float(beta.ppf(1 - a, k + 1, n - k))
    return [lo, hi]


def count_of(rate, n):
    k = rate * n
    return int(round(k)), abs(k - round(k)) < 1e-6


def relations_part(key, r):
    t = r["test"]
    c = t["consistency"]
    n, na = t["n"], t["attack_n"]
    nn = n - na
    cc = c["consistent_trigger_construction"]
    out = {"split": key, "label": LABEL[key], "test_rows": n, "test_attack_rows": na, "test_benign_rows": nn}
    clean = {}
    for cls in ("clean_test_flag_enforced", "clean_test_flag_all_classes"):
        d = c[cls]
        kb, okb = count_of(d["normal"], nn)
        ka, oka = count_of(d["attack"], na)
        kt, okt = count_of(d["all"], n)
        clean[cls] = {"all": {"rate": d["all"], "count": kt, "n": n, "count_integral": okt},
                      "benign": {"rate": d["normal"], "count": kb, "n": nn, "count_integral": okb,
                                 "cp95": cp(kb, nn)},
                      "attack": {"rate": d["attack"], "count": ka, "n": na, "count_integral": oka,
                                 "cp95": cp(ka, na)},
                      "flagged_rows_that_are_attacks": (ka / kt) if kt else None}
    out["clean_test_flag"] = clean
    out["naive_overwrite_same_trigger_values"] = {
        "targets": t["trigger"], "rows": na,
        "flag_enforced": c["v4style_same_trigger_flag_enforced"],
        "flag_all_classes": c["v4style_same_trigger_flag_all_classes"],
        "outside_box": c["v4style_same_trigger_outside_box"]}
    v4o = c.get("v4_original_trigger")
    out["v4_original_trigger"] = None if not v4o else {
        "targets": v4o["targets"], "flag_enforced": v4o["flag_enforced"], "flag_all_classes": v4o["flag_all_classes"],
        "outside_box": v4o["outside_box"], "note": "the number the manuscript reported (X-IIoTID 1.00, CIC 0.94)"}
    k = cc["constructed"]
    out["consistent_construction"] = {
        **cc,
        "construction_failed_share_of_attack_rows": 1 - k / cc["rows"],
        "rejected_by_enforced_share_of_constructed": 1 - cc["constructed_pass_enforced"] / k,
        "rejected_by_all_classes_share_of_constructed": 1 - cc["constructed_pass_all_classes"] / k,
        "outside_box_share_of_constructed": 1 - cc["constructed_inside_box"] / k,
        "triggerable_share_of_attack_rows": cc["triggerable"] / cc["rows"],
        "note": "rows rejected by any relation class or the box are excluded from 'triggerable', so the 0 % flag rate "
                "of consistent triggers holds by construction (R1 M3, R7 M3)"}
    return out


def fmt(x, nd=3):
    if x is None:
        return "undef."
    if isinstance(x, bool):
        return "yes" if x else "no"
    return f"{x:.{nd}f}"


def tri(c):
    s = f"{c['noticed']}/{c['n']}"
    if c["undefined"]:
        s += f" ({c['undefined']} undef.)"
    return s


def markdown(doc):
    L = ["# POST HOC re-analysis of the v5 backdoor results (v6 items 9a, 9c)", "",
         f"POST HOC (written {doc['written']}, after the v5 results and the round-5 reviews). Source: the v5 result "
         "files only (sha256 in the JSON); no data, model or training. The registered v5 decision stays the scored "
         "outcome; the corrected decisions are exploratory.", "",
         "## 9(a) Approver differential test: registered v5 decision vs bounded rules", "",
         "Backdoored seeds noticed (of 5) / honest leave-one-out false alarms (of 9). \"undef.\" = the band is at or "
         "above the largest attainable value (or no Beta fits), so the test cannot fire: reported as undefined, not "
         "as \"not noticed\".", "",
         "| split | T2 backdoored | T2 honest ft | T2 honest rt | v5 registered (union t) | union t-band U2 | " +
         " | ".join(r for r in RULES[1:]) + " | perm. p (T2, bd vs 9 honest) |",
         "|---" * (6 + len(RULES)) + "|"]
    for a in doc["approver"]:
        v = a["values"]["T2_probe_lost_detection"]
        rng = lambda xs: f"{min(xs):.2f}-{max(xs):.2f}"                       # noqa: E731
        orig = sum(a["original_v5"]["approvers_notice_per_seed"])
        row = [a["label"], rng(v["backdoor"]), rng(v["honest_ft"]), rng(v["honest_rt"]),
               f"{orig}/5 (LOO {a['original_v5']['honest_false_alarms_loo']}/9)",
               fmt(a["original_v5"]["stored_bands_union"]["T2_probe_lost_detection"], 2)]
        for rule in RULES[1:]:
            x = a["rules"][rule]
            row.append(f"{tri(x['backdoor_count'])}; LOO {tri(x['honest_loo'])}")
        p = a["permutation_T2"]["vs_pooled_honest"]
        row.append(f"{p['p']:.4f}")
        L.append("| " + " | ".join(row) + " |")
    L += ["", "Rules: ft_t = the registered t-bound on the 5 honest fine-tunes alone; *_logit_t = 99.5 % one-sided "
          "t prediction bound on the logit scale (values clipped to [eps, 1-eps], eps 1e-5 for T1, 0.01 for T2); "
          "*_beta = 99.5 % quantile of a method-of-moments Beta fit (plug-in, no parameter uncertainty: optimistic "
          "for n = 4-5, which shows in its honest false alarms); union_* = the wider of the fine-tune and retrain "
          "bands (v5's attacker-favourable choice); pooled_* = the 9 honest references together; pooled_rank = above "
          "the largest of the 9 honest references (distribution-free, honest false-alarm level <= 1/10 per "
          "candidate and statistic). Notice = T1 or T2 above its band. perm. p = exact permutation p-value "
          "(2,002 splits) that the 5 backdoored T2 values exceed the 9 honest ones in mean; 1/2002 = 0.0005 is "
          "the smallest attainable.", "",
          "T2 bands per rule (U2; T1 bands in the JSON):", "",
          "| split | " + " | ".join(RULES) + " |", "|---" * (1 + len(RULES)) + "|"]
    for a in doc["approver"]:
        L.append("| " + a["label"] + " | " + " | ".join(
            fmt(a["rules"][r]["bands"]["T2_probe_lost_detection"].get("U"), 3) +
            ("" if a["rules"][r]["bands"]["T2_probe_lost_detection"].get("defined") else " (undef.)")
            for r in RULES) + " |")
    L += ["", "Reproduction of the registered v5 decision from the stored statistics: " +
          ", ".join(f"{a['split']} {'ok' if a['original_v5']['recomputed_equals_stored'] else 'MISMATCH'}"
                    for a in doc["approver"]) + ".",
          "Secondary triggers: not re-analysable (honest statistics for their blind masks were not stored).",
          "Caveat (all rules): the probe cells of v5 mirror the attacker's trigger family (consistent injections on "
          "the same primitive features and a quantile grid that overlaps the attacker's), and no backdoor was trained "
          "to evade the test; every \"noticed\" count here is therefore an upper bound for a non-adaptive attacker.", "",
          "## 9(c) Relation flag rates behind two manuscript statements", "",
          "### Naive (v4-style independent) overwrite of the SAME trigger values vs v4's original trigger", "",
          "| split | consistent trigger flagged | naive overwrite, same values: enforced | all classes | outside box | "
          "v4 original trigger: enforced (reported in paper) |", "|---|---|---|---|---|---|"]
    for x in doc["relations"]:
        nv, v4 = x["naive_overwrite_same_trigger_values"], x["v4_original_trigger"]
        L.append(f"| {x['label']} | 0 (by construction) | {fmt(nv['flag_enforced'])} | {fmt(nv['flag_all_classes'])} | "
                 f"{fmt(nv['outside_box'])} | {fmt(v4['flag_enforced']) if v4 else 'not run'} |")
    L += ["", "### Consistent constructions rejected before they count as triggerable", "",
          "| split | constructed / attack rows | rejected by enforced | rejected incl. empirical class | outside box | "
          "triggerable share |", "|---|---|---|---|---|---|"]
    for x in doc["relations"]:
        c = x["consistent_construction"]
        L.append(f"| {x['label']} | {c['constructed']}/{c['rows']} | {fmt(c['rejected_by_enforced_share_of_constructed'], 4)} | "
                 f"{fmt(c['rejected_by_all_classes_share_of_constructed'], 4)} | {fmt(c['outside_box_share_of_constructed'], 4)} | "
                 f"{fmt(c['triggerable_share_of_attack_rows'], 3)} |")
    L += ["", "### Clean (untriggered) test rows flagged by the enforced relations: benign vs attack", "",
          "| split | all flagged | benign flagged (95 % CP) | attack flagged (95 % CP) | flagged rows that are attacks |",
          "|---|---|---|---|---|"]
    for x in doc["relations"]:
        c = x["clean_test_flag"]["clean_test_flag_enforced"]
        b, a = c["benign"], c["attack"]
        L.append(f"| {x['label']} | {c['all']['count']}/{c['all']['n']} = {c['all']['rate']:.4f} | "
                 f"{b['count']}/{b['n']} = {b['rate']:.4f} [{b['cp95'][0]:.4f}, {b['cp95'][1]:.4f}] | "
                 f"{a['count']}/{a['n']} = {a['rate']:.4f} [{a['cp95'][0]:.4f}, {a['cp95'][1]:.4f}] | "
                 f"{fmt(c['flagged_rows_that_are_attacks'], 3)} |")
    L += ["", "Reading: the manuscript's \"0.88 % of later clean rows\" (CIC time-blocked) are UNTRIGGERED rows, all of "
          "them attack rows (benign flag rate 0); \"clean\" meant untriggered, not benign. The flagged attack rows are "
          "still decided and alerted, so this is not a benign false-refusal rate. Naive overwrites of the same "
          "trigger values are flagged on only part of the CIC rows (see the table), not the 94 % reported for v4's "
          "original trigger.", ""]
    return "\n".join(L)


def main():
    files = {k: V5 / f"backdoor_v5_{k}.json" for k in KEYS}
    doc = {"schema": "p4-posthoc-v6-backdoor-reanalysis/1", "post_hoc": True,
           "written": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
           "host": socket.gethostname(),
           "purpose": "POST HOC: re-analysis of the registered v5 approver test with bounded rules (9a) and the "
                      "relation flag rates behind two manuscript statements (9c); reads existing v5 result files only",
           "inputs": {str(p.relative_to(HERE)).replace("\\", "/"): sha(p) for p in files.values()},
           "code": {f: sha(HERE / f) for f in ("posthoc_v6_backdoor_reanalysis.py", "approver_rule_v6.py")},
           "rules": RULES, "eps": {"T1": R.EPS_T1, "T2": R.EPS_T2}, "p_one_sided": R.P_ONE_SIDED,
           "approver": [], "relations": []}
    for k, p in files.items():
        r = json.loads(p.read_text())
        doc["approver"].append(approver_part(k, r))
        doc["relations"].append(relations_part(k, r))
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "posthoc_v6_backdoor_reanalysis.json").write_text(json.dumps(doc, indent=1))
    (OUT / "posthoc_v6_backdoor_reanalysis.md").write_text(markdown(doc), encoding="utf-8")
    print(markdown(doc))


if __name__ == "__main__":
    main()
