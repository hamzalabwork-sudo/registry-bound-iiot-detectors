import sys, numpy as np
sys.path.insert(0, "/home/s28/certus/paper4/train")
import p4data
D = p4data.load("xiiotid", parts=("train",))
X = D["X_train"]; F = D["features"]; ix = {f: i for i, f in enumerate(F)}
c = lambda n: X[:, ix[n]]
m = np.all(np.isfinite(X[:, [ix[f] for f in ["total_bytes","Scr_ip_bytes","Des_ip_bytes","Scr_bytes","Des_bytes","Scr_pkts","Des_pkts"]]]), 1)
tb = c("total_bytes")[m]; sip = c("Scr_ip_bytes")[m]; dip = c("Des_ip_bytes")[m]; sb=c("Scr_bytes")[m]; db=c("Des_bytes")[m]
sp=c("Scr_pkts")[m]; dp=c("Des_pkts")[m]
d = tb - sip - dip
print("tb - ipsum quantiles", np.quantile(d, [0,0.01,0.5,0.99,1]))
for k in (14, 18, 14+4):
    print(k, "tb == ipsum + k*pk", np.mean(tb == sip+dip+k*(sp+dp)))
print("tb - ipsum per packet", np.quantile(d/np.maximum(sp+dp,1), [0,0.01,0.5,0.99,1]))
print("tb >= ipsum", np.mean(tb >= sip + dip))
for nm in ("Scr_bytes_ratio","Des_bytes_ratio"):
    r = c(nm)[m]
    for lab, num, den in (("sip/ipsum", sip, sip+dip), ("sb/bsum", sb, sb+db), ("dip/ipsum", dip, sip+dip), ("db/bsum", db, sb+db)):
        f = np.where(den>0, num/np.maximum(den,1e-12), 0)
        print(nm, lab, np.quantile(np.abs(r-f), [0.5, 0.9999, 1]))
print("sum bytes ratios", np.quantile(np.abs(c("Scr_bytes_ratio")[m]+c("Des_bytes_ratio")[m]-1), [0.5, 0.9999, 1]))
# where ratio sums 0
print("ratio sums zero count", np.sum(c("Scr_bytes_ratio")[m]+c("Des_bytes_ratio")[m] == 0))
# nan structure
na = np.isnan(X)
pat, cnt = np.unique(na, axis=0, return_counts=True)
for p, k in zip(pat, cnt):
    print(k, [F[i] for i in np.flatnonzero(p)])
print("duration zero", np.sum(c("Duration")==0))
