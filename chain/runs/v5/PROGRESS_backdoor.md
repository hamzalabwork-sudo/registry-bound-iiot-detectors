# v5 work item 10 (backdoor realism) + item 11 check: progress log (append only; times KST)

Code: `chain/consistency_v5.py`, `chain/backdoor_v5.py`, `chain/tests/test_backdoor_v5.py`.
s28 scratch workspace: `~/certus/paper4/v5/backdoor/paper4/{chain,train,posthoc}` (code copies; `train/cache`,
`train/results/runs`, `posthoc/s28/cache`, `posthoc/s28/runs_split` are symlinks to the existing read-only s28
directories; no secret copied, `chain/.secrets` never opened). Interpreter: `~/dacl_env/bin/python` (3.10, torch 2.6
CPU use); the new `~/certus/paper4/v5/venv` had only pip installed (no torch) when checked at 15:06.
Cache equality checked: md5 of the five `train/cache/*.npz` and of `posthoc/s28/cache/cic_iiot2025__F_strict__ph.npz`
identical on desktop and s28. Export weights = run seed 2 weights (sha256 a7c5bd14... xiiotid, 462d5844... cic2025).

- 2026-12-03 15:06-15:20 exploration on s28 (TRAIN rows only of xiiotid and cic2025; scratch scripts
  `~/certus/paper4/v5/explore{1,2,3,4}.py`): X-IIoTID total_bytes = Scr_bytes + Des_bytes + Scr_ip_bytes + Des_ip_bytes
  (100 %), total_packet = Scr_pkts + Des_pkts, rates = totals / Duration, Scr/Des_bytes_ratio = (bytes + ip_bytes) /
  total_bytes, IP bytes / packet in [28, 1378] (Scr), Des_bytes <= Des_ip_bytes 99.978 % (89 % of violations have
  missed_bytes > 0). CIC: stat triples min <= avg <= max, packets_all = src + dst, avg x packets_all integral in only
  82-85 % of rows (per-packet denominator not recoverable), interval-packets x (n - 1) <= 1000.
- 15:22 `consistency_v5.py derive` (setup, TRAIN rows only) on s28, 47 s; 15:33 re-derived after adding relation
  classes. Relations files copied to `chain/runs/v5/relations_<key>.json` (sha256 in the final report).
- 15:24 dev check: `consistency_v5.py check <key> --part val` (validation rows, no test): enforced-class flag rate on
  clean validation rows: xiiotid 1.0e-4, xiiotid_random 1.5e-4 (before class split; enforced-only lower), cic2025 0,
  cic2025_time 1.1e-4 (enforced) vs 5.9 % with the mined implications (=> mined implications moved to the
  "empirical" class, not enforced), cic2025_dev 1.05e-3 (window-size std relation, kept on that split only).
- 15:29 DEV run `backdoor_v5.py --one xiiotid --dev` (p4data smoke mode, smoke "test" drawn from TRAIN), 2 m 42 s.
  Finding: probe statistic over all overwrite cells is dominated by off-manifold probes (honest retrain reached 0.97)
  -> probes restricted to rows the gateway accepts (box + enforced relations) and a BLIND variant (cells sharing a
  (feature, value) pair with the trigger excluded) made the decision statistic. Code changed before any real run.
- 15:35 DEV run `--one cic2025 --dev`: KeyError in the CIC special-packet check (fixed), rerun 4 m 48 s, OK.
- 15:41 DEV run of the driver `backdoor_v5.py --dev` (all five keys, smoke mode) in background on s28, nice 5,
  4 threads; log `~/certus/paper4/v5/backdoor/dev_all.log`, outputs `.../chain/runs/v5/dev/`.
- 15:50 unit tests `python -m pytest chain/tests/test_backdoor_v5.py` on the desktop (synthetic rows): 8 passed after
  two test-data fixes (synthetic flows had no empty-payload flows; float comparison).
- 15:53 dev script `v4flags.py` on s28 (TRAIN and VALIDATION attack rows only): v4 original triggers overwritten ->
  enforced-relation flag rate xiiotid 1.0000 (train) / 1.0000 (val); cic2025 0.9381 / 0.9373. Clean attack rows:
  <= 2e-5.
- Item 11: searched the Desktop (all sub-folders, node_modules excluded), Documents, Downloads, the kagglehub cache
  and s28 home (depth 6) for *.pcap / *.pcapng / *.cap. No capture of X-IIoTID or CIC-IIoT-2025 exists locally
  (X-IIoTID: one CSV; CIC-IIoT-2025: the 1-10 s window CSV archives only). Found: Edge-IIoTset partial pcaps (DDoS ICMP
  Flood 212 MB, OS Fingerprinting 0.1 MB, Uploading 5.5 MB, Normal Temperature_and_Humidity 346 MB), CICIoMT2024
  Bluetooth pcaps (4 files), and four unrelated 5G/LAN recordings under Desktop/atfa_research_simulator. Nothing
  downloaded.
- 16:12 DEV driver run finished (all five keys, smoke mode; nothing read from the real test split): wall time per key
  xiiotid 150 s, xiiotid_random 142 s, cic2025 279 s, cic2025_time 265 s, cic2025_dev 260 s at s28 load 22-29.
  Dev-only observations (smoke "test" = training rows; NOT results): consistent-trigger constructed rows pass the
  enforced relations 100 % on every key; pass incl. empirical class 1.00 (X) / 0.84-0.89 (CIC); triggerable share of
  smoke attack rows 0.61 / 0.77 / 0.72 / 0.77 / 0.74; dev ASR median 0.976 / 0.999 / 0.999 / 1.000 / 1.000; approvers
  notice (union band, blind T2) 2/5, 0/5, 5/5, 5/5, 0/5 seeds; honest leave-one-out false alarms 0/9 on every key;
  device-blocked split: honest fine-tunes vary widely (val TPR 0.60-0.84), so its bands are uninformative.
  Scratch exploration scripts moved to ~/certus/paper4/v5/backdoor/explore/. The real harness has NOT been run.
