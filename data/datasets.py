"""Dataset specifications and a memory-aware loader for the paper-4 data audit (phase 1, data only).

Every CSV is read as text in chunks (dataset files are data; nothing in them is executed).
Per column the loader decides, from the whole file:
  numeric      all non-missing tokens parse as numbers (TRUE/FALSE -> 1/0); stray unparseable tokens
               (< 100 rows) become NaN and are counted as `garbage`
  categorical  otherwise; numeric-looking tokens are canonicalised ("0", "0.0" -> "0") before coding so
               that number formatting cannot act as a label shortcut
Missing-value tokens: '', '-', '?', '#DIV/0!', 'nan', 'NaN', 'NA', 'inf' variants are counted separately.
The converted table is cached in data/cache/<ds>.pkl (delete it to force a re-read).
A spec `path` may be a list of CSV files that share one header: they are read in that order and concatenated,
so raw row numbers continue across files (cic_iiot2025: benign rows 0..136,799, then attack rows).
"""
import pickle
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]          # ...\NEW IEEE paper Hamza
HERE = Path(__file__).resolve().parent
CACHE = HERE / "cache"
MISSING = {"", "-", "?", "#DIV/0!", "nan", "NaN", "NA", "N/A", "null", "None"}
BOOL = {"TRUE": 1.0, "FALSE": 0.0, "True": 1.0, "False": 0.0, "true": 1.0, "false": 0.0}

# --------------------------------------------------------------------------------------------
# Column roles. `drop_id`: identifiers / timestamps / addresses; `drop_payload`: raw payload or
# free-text strings; `drop_quasi`: per-session counters, checksums and similar quasi-identifiers
# (removed in the "strict" variants). Reasons are written to the audit tables.
# --------------------------------------------------------------------------------------------
SPECS = {
    "edge_iiotset": {
        "path": ROOT / "Edge-IIoTset dataset" / "Selected dataset for ML and DL" / "DNN-EdgeIIoT-dataset.csv",
        "bin": "Attack_label", "multi": "Attack_type", "fine": None, "normal": "Normal",
        "bin_attack_values": ["1"],
        # connection key for a grouped split: unordered endpoint pair (IP, TCP port) + UDP port
        "group": {"a": ["ip.src_host", "tcp.srcport"], "b": ["ip.dst_host", "tcp.dstport"], "extra": ["udp.port"]},
        "time": None,   # frame.time holds only "YYYY hh:mm:ss" (month/day lost) and is absent for 2 classes
        "drop_id": {
            "frame.time": "capture timestamp (and truncated: month/day missing)",
            "ip.src_host": "IP address", "ip.dst_host": "IP address",
            "arp.src.proto_ipv4": "IP address (ARP)", "arp.dst.proto_ipv4": "IP address (ARP)",
            "tcp.srcport": "port", "tcp.dstport": "port", "udp.port": "port",
            "icmp.transmit_timestamp": "timestamp (ICMP)",
        },
        "drop_payload": {
            "tcp.payload": "raw payload (hex)", "tcp.options": "raw TCP options (hex, carries TS values)",
            "http.file_data": "HTTP body text", "http.request.full_uri": "URI text (attack string)",
            "http.request.uri.query": "URI query text (attack string)",
            "http.referer": "header text (contains attack strings, e.g. shellshock)",
            "http.request.version": "request-line text (contains attack strings)",
            "mqtt.msg": "MQTT payload (sensor value hex)", "dns.qry.name": "DNS query name text",
        },
        "drop_quasi": {
            "tcp.ack_raw": "raw (absolute) ACK number: random per-connection ISN",
            "tcp.checksum": "checksum: function of payload/addresses", "icmp.checksum": "checksum",
            "tcp.seq": "relative sequence number: position inside a session",
            "tcp.ack": "relative ACK number: position inside a session",
            "udp.stream": "tshark stream index: capture-order identifier",
            "icmp.seq_le": "ICMP sequence counter", "mbtcp.trans_id": "Modbus transaction counter",
        },
    },
    "x_iiotid": {
        "path": ROOT / "X-IIoTID" / "X-IIoTID dataset.csv",
        "bin": "class3", "multi": "class2", "fine": "class1", "normal": "Normal",
        "bin_attack_values": ["Attack"],
        "time": ("Timestamp", "epoch"),
        "drop_id": {"Date": "capture date", "Timestamp": "capture timestamp",
                    "Scr_IP": "IP address", "Des_IP": "IP address",
                    "Scr_port": "port", "Des_port": "port"},
        "drop_payload": {},
        "drop_quasi": {},
    },
    "wustl_iiot": {
        "path": ROOT / "wustl_iiot_2021.csv",
        "bin": "Target", "multi": "Traffic", "fine": None, "normal": "normal",
        "bin_attack_values": ["1"],
        "time": ("StartTime", "datetime"),
        "drop_id": {"StartTime": "flow start timestamp", "LastTime": "flow end timestamp",
                    "SrcAddr": "IP address", "DstAddr": "IP address", "Sport": "port", "Dport": "port"},
        "drop_payload": {},
        "drop_quasi": {"sIpId": "IP identification field (per-host counter)",
                       "dIpId": "IP identification field (per-host counter)",
                       "IdleTime": "epoch-like absolute time value (1.548e9 s)"},
    },
    "ciciot2023": {
        "path": ROOT / "CICIoT2023" / "ciciot2023_prep.csv",
        "bin": None, "multi": "category", "fine": "label", "normal": "benign",
        "bin_attack_values": None,
        "time": None,
        "drop_id": {}, "drop_payload": {}, "drop_quasi": {},
    },
    # CIC IIoT 2025 / DataSense (Firouzi et al., Electronics 14(20):4095, 2025), official 1-s window CSVs as
    # extracted from the release archives (sha256 of the .tar.xz match the release checksum files). Rows are
    # read benign file first, then attack file (same order as paper3/*/prep_cic2025.py, whose output
    # CIC-IIoT-2025/cic_iiot_2025_1s.csv is these rows with 18 columns removed). One row = one device's 1-s window.
    "cic_iiot2025": {
        "path": [ROOT / "CIC-IIoT-2025" / "benign_data" / "benign_samples_1sec.csv",
                 ROOT / "CIC-IIoT-2025" / "attack_data" / "attack_samples_1sec.csv"],
        "bin": "label1", "multi": "label2", "fine": "label4", "normal": "benign",
        "bin_attack_values": ["attack"],
        "time": ("timestamp_start", "iso_utc"),
        "drop_id": {
            "device_name": "device identity (window owner)", "device_mac": "MAC address (device identity)",
            "label_full": "label text (label4 + attacker/target device names): leaks the label",
            "label3": "label text (attack name without category): leaks the label",
            "timestamp": "window id (start_end timestamps)", "timestamp_start": "capture timestamp",
            "timestamp_end": "capture timestamp",
            "network_ips_all": "IP address list", "network_ips_dst": "IP address list",
            "network_ips_src": "IP address list",
            "network_macs_all": "MAC address list", "network_macs_dst": "MAC address list",
            "network_macs_src": "MAC address list",
            "network_ports_all": "port list", "network_ports_dst": "port list", "network_ports_src": "port list",
        },
        "drop_payload": {
            "network_protocols_all": "protocol-name list as text (order-dependent, 2,423 distinct lists); "
                                     "network_protocols_all_count is kept",
            "network_protocols_dst": "protocol-name list as text (order-dependent, 1,670 distinct lists); "
                                     "network_protocols_dst_count is kept",
            "network_protocols_src": "protocol-name list as text (order-dependent, 913 distinct lists); "
                                     "network_protocols_src_count is kept",
        },
        "drop_quasi": {},
    },
}

X_HOST =['Avg_user_time', 'Std_user_time', 'Avg_nice_time', 'Std_nice_time', 'Avg_system_time', 'Std_system_time', 'Avg_iowait_time', 'Std_iowait_time', 'Avg_ideal_time', 'Std_ideal_time', 'Avg_tps', 'Std_tps', 'Avg_rtps', 'Std_rtps', 'Avg_wtps', 'Std_wtps', 'Avg_ldavg_1', 'Std_ldavg_1', 'Avg_kbmemused', 'Std_kbmemused', 'Avg_num_Proc/s', 'Std_num_proc/s', 'Avg_num_cswch/s', 'std_num_cswch/s']
WUSTL_HOSTID = ['sTtl', 'dTtl', 'sTos', 'sDSb']
WUSTL_FLAGGED_B = ["DAppBytes", "DIntPkt", "DstBytes", "DstJitter", "DstLoad", "DstLoss", "DstPkts", "DstRate", "Dur",
                   "Load", "Rate", "SAppBytes", "SIntPkt", "SrcBytes", "SrcJitter", "SrcLoad", "SrcPkts", "SrcRate",
                   "Sum", "SynAck", "TcpRtt", "TotAppByte", "TotBytes", "TotPkts", "dTtl", "pLoss", "sTtl"]
CIC25_SENSOR = ["log_data-ranges_avg", "log_data-ranges_max", "log_data-ranges_min", "log_data-ranges_std_deviation"]
CIC25_TTL = ["network_ttl_avg", "network_ttl_max", "network_ttl_min", "network_ttl_std_deviation"]
CIC25_FRAME = ["network_packet-size_avg", "network_packet-size_max", "network_packet-size_min",
               "network_packet-size_std_deviation"]
CIC25_TDELTA = ["network_time-delta_avg", "network_time-delta_max", "network_time-delta_min",
                "network_time-delta_std_deviation"]
CIC25_LOG = CIC25_SENSOR +["log_data-types", "log_data-types_count", "log_interval-messages", "log_messages_count"]

# Feature/class variants checked per dataset (the last one is the recommended configuration unless
# DATA_AUDIT.md says otherwise). quasi=True also removes drop_quasi; extra_drop removes more columns.
VARIANTS = {
    "edge_iiotset": {
        "A_ids": {"quasi": False, "drop_classes": [], "extra_drop": {}},
        # DDoS_UDP and MITM rows are column-misaligned in this file (frame.time holds an IP / "6.0")
        "B_aligned_noIDcounters": {"quasi": ["tcp.ack_raw", "tcp.checksum", "icmp.checksum", "udp.stream",
                                             "icmp.seq_le", "mbtcp.trans_id"],
                                   "drop_classes": ["DDoS_UDP", "MITM"], "extra_drop": {}},
        # diagnostic: also remove the relative TCP sequence / acknowledgement numbers
        "C_aligned_strict": {"quasi": True, "drop_classes": ["DDoS_UDP", "MITM"], "extra_drop": {}},
    },
    "x_iiotid": {
        "A_ids": {"quasi": False, "drop_classes": [], "extra_drop": {}},
        # host resource statistics are averages over the capture time window of the victim host: they
        # encode the capture session (when), e.g. the whole RDOS class is one 16-minute session
        "B_noHostStats": {"quasi": False, "drop_classes": [],
                          "extra_drop": {c: "host resource statistic (capture-session proxy)" for c in X_HOST}},
    },
    "wustl_iiot": {
        "A_ids": {"quasi": False, "drop_classes": [], "extra_drop": {}},
        "B_strict": {"quasi": True, "drop_classes": [], "extra_drop": {}},
        # IP header TTL / ToS / DS byte fingerprint the sending host (each attack ran from one attacker host)
        "C_strict_noHostFP": {"quasi": True, "drop_classes": [],
                              "extra_drop": {c: "IP header field fingerprinting the sending host" for c in WUSTL_HOSTID}},
        # diagnostic only: remove every feature that alone reached BA >= 0.95 in B_strict
        "D_diag_noFlagged": {"quasi": True, "drop_classes": [],
                             "extra_drop": {c: "single-feature BA >= 0.95 in B_strict" for c in WUSTL_FLAGGED_B}},
    },
    "ciciot2023": {
        "A_asis": {"quasi": False, "drop_classes": [], "extra_drop": {}},
        "B_noNumber": {"quasi": False, "drop_classes": [],
                       "extra_drop": {"Number": "extraction window size (100 for DDoS/DoS/Mirai, 10 otherwise): "
                                                "a property of the dataset's feature extractor, not of traffic"}},
    },
    "cic_iiot2025": {
        # identifiers, label texts, timestamps, IP/MAC/port lists and protocol-name lists dropped
        "A_ids": {"quasi": False, "drop_classes": [], "extra_drop": {}},
        # sensor reading statistics: values of the physical process at capture time; benign was captured on
        # 2025-09-09, attacks in Jan-Jun 2025, so they can encode the capture date rather than the attack
        "B_noSensorValues": {"quasi": False, "drop_classes": [],
                             "extra_drop": {c: "sensor reading value (capture-date proxy)" for c in CIC25_SENSOR}},
        # diagnostic: network features only (all log_* columns removed)
        "C_networkOnly": {"quasi": False, "drop_classes": [],
                          "extra_drop": {c: "log (sensor message) feature" for c in CIC25_LOG}},
        # sensitivity: B minus IP TTL statistics (TTL = sender OS default minus hops: fingerprints the sending
        # host, e.g. the attacker machine; same reasoning as WUSTL variant C)
        "D_noSensorValues_noTTL": {"quasi": False, "drop_classes": [],
                                   "extra_drop": {**{c: "sensor reading value (capture-date proxy)" for c in CIC25_SENSOR},
                                                  **{c: "IP TTL statistic (sending-host fingerprint)" for c in CIC25_TTL}}},
        # inter-packet time deltas carry the capture timestamp resolution: benign and web captures have
        # microsecond timestamps, every other attack capture nanosecond timestamps (cic_iiot2025_check.py)
        "E_noSensorValues_noTimeDelta": {"quasi": False, "drop_classes": [],
                                         "extra_drop": {**{c: "sensor reading value (capture-date proxy)" for c in CIC25_SENSOR},
                                                        **{c: "inter-packet time delta (capture timestamp resolution "
                                                              "differs between captures)" for c in CIC25_TDELTA}}},
        # recommended: sensor values, TTL, time deltas and frame sizes removed. Frame sizes carry Ethernet padding
        # that differs between captures: benign frames are unpadded (54-byte TCP ACKs), every attack capture is
        # padded to 60 bytes (cic_iiot2025_check.py); the IP-level sizes (network_ip-length_*) are kept
        "F_strict": {"quasi": False, "drop_classes": [],
                     "extra_drop": {**{c: "sensor reading value (capture-date proxy)" for c in CIC25_SENSOR},
                                    **{c: "IP TTL statistic (sending-host fingerprint)" for c in CIC25_TTL},
                                    **{c: "inter-packet time delta (capture timestamp resolution differs between "
                                          "captures)" for c in CIC25_TDELTA},
                                    **{c: "frame size incl. Ethernet padding (padding differs between captures)"
                                       for c in CIC25_FRAME}}},
    },
}


def _canon(tokens):
    """Canonical string for categorical coding: numbers -> repr of float, else stripped token."""
    num = pd.to_numeric(tokens, errors="coerce")
    out = tokens.copy()
    m = num.notna()
    out[m] = num[m].map(lambda v: repr(float(v)))
    return out


def _parse_time(s, kind):
    s = s.str.strip()
    if kind == "epoch":
        return pd.to_numeric(s, errors="coerce").to_numpy(float)
    if kind == "iso_utc":      # e.g. 2025-01-23T15:31:10.709000Z
        dt = pd.to_datetime(s, errors="coerce", utc=True, format="ISO8601")
        return (dt - pd.Timestamp("1970-01-01", tz="UTC")).dt.total_seconds().to_numpy(float)
    dt = pd.to_datetime(s, errors="coerce", format="mixed")
    out = (dt - pd.Timestamp("1970-01-01")).dt.total_seconds().to_numpy(float)
    return out


def load(ds, chunksize=400_000, use_cache=True):
    """Return dict(X=DataFrame float64 [all non-label columns], labels=DataFrame[str], time=array|None,
    colinfo=DataFrame, raw_dup_rows=int, n_raw=int)."""
    CACHE.mkdir(exist_ok=True)
    cpath = CACHE / f"{ds}.pkl"
    if use_cache and cpath.exists():
        with open(cpath, "rb") as f:
            return pickle.load(f)
    sp = SPECS[ds]
    label_cols = [c for c in (sp["bin"], sp["multi"], sp["fine"]) if c]
    nums, strs, labs, times, hashes = {}, {}, [], [], []
    stats = {}
    n = 0
    paths = sp["path"] if isinstance(sp["path"], list) else [sp["path"]]   # several files: concatenated in order
    header = None

    def _chunks():
        for p in paths:
            yield from pd.read_csv(p, chunksize=chunksize, dtype=str, keep_default_na=False,
                                   na_filter=False, low_memory=False)

    for ch in _chunks():
        ch.columns = [str(c).strip() for c in ch.columns]
        if header is None:
            header = list(ch.columns)
        elif list(ch.columns) != header:
            raise ValueError(f"{ds}: files do not share one header")
        hashes.append(pd.util.hash_pandas_object(ch, index=False).to_numpy())
        labs.append(ch[label_cols].apply(lambda s: s.str.strip()))
        if sp["time"]:
            times.append(_parse_time(ch[sp["time"][0]], sp["time"][1]))
        for c in ch.columns:
            if c in label_cols:
                continue
            tok = ch[c].str.strip()
            miss = tok.isin(MISSING)
            tok2 = tok.replace(BOOL)
            num = pd.to_numeric(tok2, errors="coerce")
            bad = num.isna() & ~miss
            st = stats.setdefault(c, {"missing": 0, "nonnum": 0, "inf": 0})
            st["missing"] += int(miss.sum())
            st["nonnum"] += int(bad.sum())
            v = num.to_numpy(float)
            st["inf"] += int(np.isinf(v).sum())
            nums.setdefault(c, []).append(v.astype(np.float64))
            if bad.any() or c in strs:
                # keep canonical strings for possibly-categorical columns (re-built below if needed)
                strs.setdefault(c, {})[n] = _canon(tok2.where(~miss, "")).to_numpy(object)
        n += len(ch)
        print(f"  {ds}: read {n:,} rows", flush=True)
    labels = pd.concat(labs, ignore_index=True)
    h = np.concatenate(hashes)
    raw_dup = int(pd.Series(h).duplicated().sum())
    cols, info = {}, []
    for c, parts in nums.items():
        st = stats[c]
        v = np.concatenate(parts)
        is_cat = st["nonnum"] >= 100       # >= 100 non-numeric tokens: a text column, not stray garbage
        if is_cat:
            # rebuild full string column (chunks with no non-numeric tokens were not stored)
            pieces, off = [], 0
            for p in parts:
                if off in strs[c]:
                    pieces.append(strs[c][off])
                else:
                    pieces.append(np.array([repr(float(x)) if not np.isnan(x) else "" for x in p], object))
                off += len(p)
            sv = pd.Series(np.concatenate(pieces))
            codes, uniq = pd.factorize(sv.where(sv != "", None), use_na_sentinel=True)
            v = np.where(codes < 0, np.nan, codes).astype(np.float64)
            kind = "categorical"
        else:
            kind = "numeric"
            if np.isinf(v).any():
                v = v.copy()
        cols[c] = v
        info.append({"column": c, "type": kind, "missing_tokens": st["missing"],
                     "garbage_to_nan": 0 if is_cat else st["nonnum"], "inf": st["inf"],
                     "nonnumeric_tokens": st["nonnum"]})
    X = pd.DataFrame(cols)
    out = {"X": X, "labels": labels, "time": np.concatenate(times) if times else None,
           "colinfo": pd.DataFrame(info), "raw_dup_rows": raw_dup, "n_raw": n}
    with open(cpath, "wb") as f:
        pickle.dump(out, f, protocol=pickle.HIGHEST_PROTOCOL)
    return out
