import sys, numpy as np
sys.path.insert(0, "/home/s28/certus/paper4/train")
import p4data
D = p4data.load("xiiotid", parts=("train",))
X = D["X_train"]; F = D["features"]; ix = {f: i for i, f in enumerate(F)}
c = lambda n: X[:, ix[n]]
m = np.all(np.isfinite(X[:, [ix[f] for f in ["total_bytes","Scr_ip_bytes","Des_ip_bytes","Scr_bytes","Des_bytes","Scr_pkts","Des_pkts"]]]), 1)
tb = c("total_bytes")[m]; sip = c("Scr_ip_bytes")[m]; dip = c("Des_ip_bytes")[m]; sb=c("Scr_bytes")[m]; db=c("Des_bytes")[m]
print("tb == all4", np.mean(tb == sb+db+sip+dip))
r = c("Scr_bytes_ratio")[m]
f = (sb+sip)/tb
print("Scr ratio == (sb+sip)/tb", np.quantile(np.abs(r-f), [0.5, 0.9999, 1]))
bad = np.abs(r-f) > 1e-6
print(bad.sum())
# rows with missing Duration but bytes: subset where Scr_bytes nan but pkts finite
mm = np.isnan(c("Scr_bytes")) & np.isfinite(c("Scr_pkts"))
print("rows sb nan pkts finite", mm.sum(), "tb there finite?", np.isfinite(c("total_bytes")[mm]).mean())
