# PROGRESS - v7 reader-side verification worker (targeted fix A11; round-6 R2 M2 (c)/(d))
Append-only log, UTC times, 2026-12-04. DEVELOPMENT only (pre-freeze): no registered run. New files only;
lightclient_v4.py / lightclient_v6.py / lightclient_v7.py and every earlier file are untouched (mutants are written to
temporary directories only).

## Files written
- `chain/fuzz_lyingnode_v7.py` - lying-RPC-node fuzzer: (a) proof part on anvil (dev mode, c = 0; 8 queries: OK,
  NOT_ACTIVE x3, MISMATCH, REVOKED, NO_ACTIVE; 24 operators on eth_getProof / eth_getBlockByNumber / eth_blockNumber
  answers), (b) header part on synthetic clique chains (independent header RLP / sealing code; fixed start time
  2026-01-01, deterministic; scenarios FULL gap 15 and TIP gap 119; 17 operators incl. rehashed field tamper, extraData
  tamper, batch swap/dup/reorder/short/extra, null, wrong number, head lie). Oracle: same / rejected (typed) / stale
  (genuine older block = withholding) / violation / untyped.
- `chain/tests/test_lyingnode_v7.py` - deterministic kill-suite version (exact rejection codes), both parts, plus a
  differential test of `mpt_get` against py-trie (HexaryTrie) on tries with crafted neighbour paths (inline nodes,
  extensions, empty children, absence) and HP / nibble unit checks. 22 tests, ~50 s.
- `chain/tests/test_reader_guards_v7.py` - the v6 guard tests ported to ProofReaderV7 (changes C1-C5 listed in its
  header: v7 schema + seq for re-anchors, A9 refusal of old-epoch / epoch -1 pushed revocations, A3 ROLLBACK before A4
  for the re-activated v1) + v7 rule tests (C6: A3 MISMATCH-path floor, superseded at equal version, unsigned observed
  record; A4 seq / checkpoint / issued_at boundaries, anchor checkpoint as first floor, restart; A9 epoch field; A10
  boundary, head time, restore of a refused sync, trust from own checkpoint and re-anchor, restart; A11 wrapper) + C7
  (gap tests after the dev mutation run). 40 tests, ~25 s.
- `chain/mutate_reader_v7.py` - multi-file mutation driver: 81 v7-rule mutants (V01-V81), 71 v6 guard mutants reached
  by v7 (G.., the v6 study's ids minus ProofReaderV6.reanchor / _verify_at), 63 parsing / layout mutants (P01-P63:
  header_fields, Header hash + seal, signer_list, _nibbles, _hp, mpt_get, recover_words, LayoutV6, _proof / _prove,
  _fetch, _link_full, _tip_sync, _check_signer, _time_ok, _header_at) = 215. 11 EQUIVALENT mutants declared in the
  file before the first run. The subprocess asserts the mutated module is the temp copy and the other two readers are
  the originals; the 9 xfail-strict v6 contrast variants of test_regression_v7.py are deselected.
- `runs/v7/dev/repro_truncated_header_batch_v7.py` - reproduction of the reader bug below.

## Log
- ~13:05-13:45 read R2 M2, lightclient_v4/v6/v7, mutate_reader_v6.py, test_reader_guards_v6.py,
  test_regression_v7.py, attacks_v4 (FakeRpc / clique_chain), chain_v6, harness_v7_common. Wrote the fuzzer; smoke
  runs with throw-away DEV seeds 1 and 3 (40 and 400 cases per part, v6 and v7; outputs in the scratchpad only):
  0 violations; v6 37 untyped exceptions in the proof part (TypeError / KeyError / ValueError), v7 0 (all
  MALFORMED_RESPONSE). Header part: untyped exceptions in BOTH (malformed extraData) because sync() is outside v7's
  A11 wrapper (verify() is the gateway's only entry point) - stated, not a bug.
- ~13:45 READER BUG found (see below) while classifying "batch_short" results; reproduced; area NOT extended (no
  test pins the behaviour; the fuzzer keeps its pure-lying-node batch_short operator, which only yields "stale").
- 13:50:54-13:51:37 dev fuzz seeds 90, 91 (40 cases per part, v6 and v7) -> the header part differed slightly between
  runs (chain start time = wall clock). Fixed: synthetic chains start at T0_HEADERS = 2026-01-01T00:00:00Z, the
  "future" timestamp tamper is now +1e8 s.
- 13:53:53-13:54:36 dev fuzz seeds 90, 91 again (header part now identical for v6 and v7).
- 13:54:41-14:22:59 DEV mutation study (`--label dev`, 4 workers): runtime 1694 s (baseline 80 s). 197/215 killed;
  18 survivors = the 11 declared equivalents (V09, V58, G32, G37, G41, G84, P06, P10, P28, P30, P37; none of the
  declared equivalents was killed) + 7 test gaps (V61, V63, V65, V76, P35, P62, P63).
  -> runs/v7/dev/mutation_reader_v7_dev.{json,md}
- 14:23-14:24 added gap tests (kill suite, C7 + 2 lying-node tests): V61 floor raised by an observed record must be
  written at once (real MacStateV6 file, persist_min_s 1 h, restart); V63/V65 tracked active record persisted and
  restored (A -> B seen only after a restart, then A back: ROLLBACK superseded); V76 active record without a releaseOf
  entry (reader = contract verify()); P35 an unrecoverable signature word pair (r = 0) is ignored, not raised; P62
  headers 600 s in the future refused (tolerance 15 s); P63 another header served for the reader's own checkpoint ->
  FORK.
- 14:24:39-14:29:24 re-run of ONLY the 7 gap mutants (`--only V61,V63,V65,V76,P35,P62,P63 --label dev-rerun-gaps`;
  baseline of the extended suite passes, 85 s): 7/7 killed -> runs/v7/dev/mutation_reader_v7_dev_rerun.{json,md}.
  Development total: 204/215 killed, 11 survivors, all declared equivalent (score excl. equivalents 1.0).
- 14:29:36-14:30:19 dev fuzz seeds 90, 91 re-run with the final fuzzer (refactor only: HeaderEnv.anchor_for), 40 cases
  per part -> runs/v7/dev/lyingnode_dev_s{90,91}_{v6,v7}.json:
  | seed | impl | proof: same / rejected / stale / violation / untyped | header: same / rejected / stale / viol / untyped |
  |---|---|---|---|
  | 90 | v6 | 13 / 23 / 1 / 0 / 3 (TypeError 2, KeyError 1) | 1 / 35 / 4 / 0 / 0 |
  | 90 | v7 | 13 / 26 (3 MALFORMED_RESPONSE) / 1 / 0 / 0 | 1 / 35 / 4 / 0 / 0 |
  | 91 | v6 | 9 / 24 / 0 / 0 / 7 (TypeError 7) | 3 / 35 / 2 / 0 / 0 |
  | 91 | v7 | 9 / 31 (7 MALFORMED_RESPONSE) / 0 / 0 / 0 | 3 / 35 / 2 / 0 / 0 |
  DEV seeds used so far: 1, 3, 90, 91 (do not reuse for registered runs).

## READER BUG (reported to the coordinator; not fixed, area not extended)
Truncated header batch = confirmation bypass (lightclient_v6 `_fetch` / `_link_full` / `_tip_sync`, inherited by v7).
The reader never checks that a header batch answer contains every requested number (head - lo + 1 headers). A node that
answers the request for [lo .. head] with the honest headers up to fn - 1 followed by ONE fork header at fn = head - c
(sealed by a single sealer that is out of turn and allowed by recency, any state root, a fresh timestamp) and nothing
after it gets that fork header accepted as the CONFIRMED head with zero confirmations: `conf[-1]` / `[h ... <= head -
c][-1]` is the fork header. Tip mode: the "floor(N/2)+1 distinct sealers" check counts the honest pre-fork headers, so
it passes with 3 headers. Effect: one sealer + a lying RPC node can show the gateway a state root of that one sealer's
choice with a fresh block time (max_block_age does not trip), where the design claims a sealer majority is needed
(e.g. hide a revocation from a gateway that has not seen it; rollback for a fresh gateway). k approver signatures are
still required for an OK answer. Both v6 and v7, both follow modes.
Reproduction (no anvil): `python runs/v7/dev/repro_truncated_header_batch_v7.py <chain dir>` -> prints for v6/v7 x
tip/full "ACCEPTED confirmed head 127 / 103 ... fork? True". Suggested fix (not applied): refuse a batch whose numbers
are not exactly the requested ones (and require len(hs) == head - lo + 1 in _tip_sync / new == head - prev_n in
_link_full).

## Commands for the registered runs (after the freeze; seeds of the coordinator's choice, not 1, 3, 90, 91)
- `ANVIL=<anvil> python fuzz_lyingnode_v7.py --impl v7 --seed <S> --cases 300 --out runs/v7/lyingnode_s<S>_v7.json`
  and the same with `--impl v6 --out runs/v7/lyingnode_s<S>_v6.json` (contrast). ~1 min per impl at 300 cases/part.
- `ANVIL=<anvil> python mutate_reader_v7.py --out runs/v7/mutation_reader_v7.json --label registered --workers 4`
  (~30 min; writes .json + .md; a label not starting with "dev" is recorded as phase "registered").
