import sys, numpy as np
sys.path.insert(0, "/home/s28/certus/paper4/train")
import p4data
D = p4data.load("xiiotid", parts=("train",))
X = D["X_train"]; F = D["features"]; ix = {f: i for i, f in enumerate(F)}
c = lambda n: X[:, ix[n]]
fin = lambda *a: np.all([np.isfinite(x) for x in a], axis=0)
print("n", len(X))
# co-missing
na = np.isnan(X)
grp = [f for f in F if na[:, ix[f]].any()]
print("nan feats", grp, [na[:, ix[f]].sum() for f in grp])
print("all nan together:", all((na[:, ix[g]] == na[:, ix[grp[0]]]).all() for g in grp))
for s in ("Scr", "Des"):
    b, ip, p = c(f"{s}_bytes"), c(f"{s}_ip_bytes"), c(f"{s}_pkts")
    m = fin(b, ip, p)
    print(s, "payload<=ip", np.mean(b[m] <= ip[m]), (b[m] > ip[m]).sum())
    mm = m & (b > ip)
    print("   viol with missed_bytes>0", (c("missed_bytes")[mm] > 0).mean())
    q = m & (p > 0)
    r = ip[q] / p[q]
    print("   ip/pkt min max q.9999", r.min(), r.max(), np.quantile(r, [0.0001, 0.5, 0.9999]))
    print("   pkts==0 -> ip==0", np.mean(ip[m & (p == 0)] == 0), (m & (p == 0)).sum(), " ->b==0", np.mean(b[m & (p == 0)] == 0))
    h = (ip[q] - b[q]) / p[q]
    print("   hdr/pkt quantiles", np.quantile(h, [0, 0.001, 0.01, 0.5, 0.99, 1]))
    print("   ip >= 20*pkts", np.mean(ip[m] >= 20 * p[m]), " ip>=28p", np.mean(ip[m] >= 28 * p[m]), "ip>=40p", np.mean(ip[m] >= 40 * p[m]))
    print("   ip - b >= 20*pkts", np.mean(ip[m] - b[m] >= 20 * p[m]))
m = fin(c("total_bytes"), c("Scr_ip_bytes"), c("Des_ip_bytes"))
tb = c("total_bytes")[m]
print("total_bytes = ip sum", np.mean(tb == c("Scr_ip_bytes")[m] + c("Des_ip_bytes")[m]), "= payload sum", np.mean(tb == c("Scr_bytes")[m] + c("Des_bytes")[m]))
print("total_packet = pk sum", np.mean(c("total_packet")[m] == c("Scr_pkts")[m] + c("Des_pkts")[m]))
d = c("Duration"); tp = c("total_packet")
mm = m & fin(d) & (d > 0)
for nm, num in (("paket_rate", tp), ("byte_rate", c("total_bytes"))):
    r = c(nm)[mm]; f = num[mm] / d[mm]
    rel = np.abs(r - f) / np.maximum(np.abs(f), 1e-12)
    print(nm, "rel err quantiles", np.quantile(rel, [0.5, 0.99, 0.999, 0.9999, 1]))
    bad = rel > 1e-3
    print("   bad n", bad.sum(), "dur of bad", np.quantile(d[mm][bad], [0, .5, 1]) if bad.any() else None)
for nm, num, den in (("Scr_packts_ratio", "Scr_pkts", "total_packet"), ("Des_pkts_ratio", "Des_pkts", "total_packet"),
                     ("Scr_bytes_ratio", "Scr_ip_bytes", "total_bytes"), ("Des_bytes_ratio", "Des_ip_bytes", "total_bytes"),
                     ("Scr_bytes_ratio", "Scr_bytes", "total_bytes")):
    r = c(nm)[m]; dd = c(den)[m]; f = np.where(dd > 0, c(num)[m] / np.maximum(dd, 1e-12), 0)
    err = np.abs(r - f)
    print(nm, num, den, "abs err quantiles", np.quantile(err, [0.5, 0.99, 0.9999, 1]))
print("ratio sums", np.quantile(np.abs(c("Scr_packts_ratio")[m] + c("Des_pkts_ratio")[m] - 1), [0.5, 0.9999, 1]))
# binary flags vs counts
for flag in ["Conn_state", "is_syn_only", "Is_SYN_ACK", "is_pure_ack", "is_with_payload", "FIN or RST", "anomaly_alert"]:
    fl = c(flag)
    for cnt in ["Scr_bytes", "Des_bytes", "Scr_pkts", "Des_pkts", "missed_bytes", "Des_ip_bytes"]:
        x = c(cnt); mm2 = np.isfinite(x)
        a = (fl[mm2] == 1); bpos = x[mm2] > 0
        out = []
        if a.any() and (~bpos[a]).sum() == 0: out.append("flag=1 => cnt>0")
        if a.any() and (bpos[a]).sum() == 0: out.append("flag=1 => cnt==0")
        if (~a).any() and (~bpos[~a]).sum() == 0: out.append("flag=0 => cnt>0")
        if (~a).any() and (bpos[~a]).sum() == 0: out.append("flag=0 => cnt==0")
        if out: print(flag, cnt, out, "p(flag)", a.mean())
print("is_with_payload vs payload", [(v, np.mean((c('Scr_bytes')+c('Des_bytes'))[np.isfinite(c('Scr_bytes')) & (c('is_with_payload') == v)] > 0)) for v in (0, 1)])
print("is_syn_only vs Scr_bytes>0", np.mean(c('Scr_bytes')[np.isfinite(c('Scr_bytes')) & (c('is_syn_only') == 1)] > 0))
print("Protocol levels", np.unique(c("Protocol"), return_counts=True))
