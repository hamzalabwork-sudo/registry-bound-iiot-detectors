import sys, numpy as np
sys.path.insert(0, "/home/s28/certus/paper4/train")
import p4data
D = p4data.load("cic2025", parts=("train",))
X = D["X_train"]; F = D["features"]; ix = {f: i for i, f in enumerate(F)}
c = lambda n: X[:, ix[n]]
print("n", len(X), "nan any", np.isnan(X).any())
stats = sorted({f.rsplit("_", 1)[0] for f in F if f.endswith("_avg")})
P = "network_"
pa, ps, pd_ = c(P+"packets_all_count"), c(P+"packets_src_count"), c(P+"packets_dst_count")
print("pkts src<=all", np.mean(ps <= pa), "dst<=all", np.mean(pd_ <= pa), "all<=src+dst", np.mean(pa <= ps+pd_), "all==src+dst", np.mean(pa == ps+pd_), "all>=max", np.mean(pa >= np.maximum(ps, pd_)))
for s in stats:
    mn, av, mx, sd = c(s+"_min"), c(s+"_avg"), c(s+"_max"), c(s+"_std_deviation")
    print(s, "min<=avg", np.mean(mn <= av + 1e-9), "avg<=max", np.mean(av <= mx + 1e-9), "min<=max", np.mean(mn <= mx),
          "sd<=(mx-mn)/2", np.mean(sd <= (mx-mn)/2 + 1e-9), "sd<=(mx-mn)", np.mean(sd <= (mx-mn)+1e-9),
          "mx==mn=>sd==0", np.mean(sd[mx == mn] == 0), "mx==mn => avg==mn", np.mean(np.abs(av[mx==mn]-mn[mx==mn])<1e-9),
          "all zero frac", np.mean((mx == 0) & (mn == 0)))
    for nn, cnt in (("all", pa), ("src", ps), ("dst", pd_)):
        q = cnt > 0
        prod = av[q] * cnt[q]
        print("    avg*n_%s integral" % nn, np.mean(np.abs(prod - np.round(prod)) < 1e-6 * np.maximum(1, prod)))
for g in ("ips", "macs", "ports", "protocols"):
    a, s_, d_ = c(P+g+"_all_count"), c(P+g+"_src_count") if P+g+"_src_count" in ix else None, c(P+g+"_dst_count")
    print(g, "dst<=all", np.mean(d_ <= a), "src<=all", None if s_ is None else np.mean(s_ <= a),
          "all<=src+dst", None if s_ is None else np.mean(a <= s_ + d_))
fl = ["ack", "fin", "psh", "rst", "syn", "urg"]
for f in fl:
    x = c(P+"tcp-flags-%s_count" % f)
    print(f, "<= pkts_all", np.mean(x <= pa), "<= pkts_dst", np.mean(x <= pd_), "<=pkts_src", np.mean(x <= ps))
print("pkts_all == 0 frac", np.mean(pa == 0))
z = pa == 0
print("  when pa==0 all network zero:", {f: float(np.mean(c(f)[z] == 0)) for f in F if f.startswith(P) and np.mean(c(f)[z] == 0) < 1})
print("payload_max<=ip_max", np.mean(c(P+"payload-length_max") <= c(P+"ip-length_max")),
      "payload_min<=ip_min", np.mean(c(P+"payload-length_min") <= c(P+"ip-length_min")),
      "payload_avg<=ip_avg", np.mean(c(P+"payload-length_avg") <= c(P+"ip-length_avg")+1e-9))
print("frag pkts <= pa", np.mean(c(P+"fragmented-packets") <= pa))
print("ports_all <= 2*pa", np.mean(c(P+"ports_all_count") <= 2*pa), "ips_all <= 2*pa", np.mean(c(P+"ips_all_count") <= 2*pa+0))
print("ports_dst <= pa", np.mean(c(P+"ports_dst_count") <= pa), "ports_src<=pa", np.mean(c(P+"ports_src_count") <= pa))
print("ips_dst <= pa", np.mean(c(P+"ips_dst_count") <= pa), "protocols_all<=pa", np.mean(c(P+"protocols_all_count") <= pa))
print("log: msgs==0 => types==0", np.mean(c("log_data-types_count")[c("log_messages_count")==0]==0), " types<=msgs", np.mean(c("log_data-types_count") <= c("log_messages_count")))
print("interval-packets: pa<=1 =>0?", np.mean(c(P+"interval-packets")[pa <= 1] == 0), np.unique(c(P+"interval-packets")[pa<=1])[:10])
iv = c(P+"interval-packets"); q = pa >= 2
print("interval*(pa-1)<=1000", np.mean(iv[q]*(pa[q]-1) <= 1000+1e-6), "interval*pa<=1000", np.mean(iv[q]*pa[q] <= 1000+1e-6), np.quantile(iv[q]*(pa[q]-1), [0.5,0.99,1]))
print("tcp-flags max vals", np.unique(c(P+"tcp-flags_max"))[:20], "min vals", np.unique(c(P+"tcp-flags_min")))
