# Reader mutation study v7 (lightclient_v7 / _v6 / _v4) - development (pre-freeze) - dev-rerun-gaps

- UTC 2026-12-04T14:29:24Z; runtime 283.8 s (4 workers); baseline survived / end survived
- files: `lightclient_v7.py` (a6b846127aea), `lightclient_v6.py` (50e0745f3714), `lightclient_v4.py` (db5122f9ab04)
- kill suite: `tests/test_reader_guards_v7.py` (428fdf4507a7), `tests/test_regression_v7.py` (0749724c82fd), `tests/test_lyingnode_v7.py` (d3a14b853ebb), `tests/test_lightclient_v6.py` (113c3e3b1e14); 9 v6 contrast variants of test_regression_v7.py deselected
- **7/7 killed** (score 1.0); survivors 0, of which declared equivalent 0 -> score excluding equivalent mutants 1.0
- per file: lightclient_v7.py: 4/4 killed, 0 equivalent; lightclient_v4.py: 1/1 killed, 0 equivalent; lightclient_v6.py: 2/2 killed, 0 equivalent

Survivors: none

| id | file | line | rule | operator | result | killed by / classification |
|---|---|---|---|---|---|---|
| V61 | lightclient_v7.py | 199 | A3 observation persisted (important) | replace 'self._persist()' -> 'pass' | killed | tests/test_reader_guards_v7.py::test_v7_a3_observation_persisted_at_once_with_rate_limited_state |
| V63 | lightclient_v7.py | 65 | A3 tracked active record restored | replace 'dict(d.get("track_active", {}))' -> '{}' | killed | tests/test_reader_guards_v7.py::test_v7_a3_tracked_active_record_survives_restart |
| V65 | lightclient_v7.py | 83 | A3 tracked active record persisted | replace 'getattr(self, "track_active", {})' -> '{}' | killed | tests/test_reader_guards_v7.py::test_v7_a3_tracked_active_record_survives_restart |
| V76 | lightclient_v7.py | 241 | release id of the queried manifest | replace 'aid if (rec is not None and rec["mh"] == mh) else v2[s_rof]' -> 'v2[s_rof]' | killed | tests/test_reader_guards_v7.py::test_v7_active_record_without_release_of_entry |
| P35 | lightclient_v4.py | 325 | invalid signature word -> None (typed) | replace 'except Exception:' -> 'except ValueError:' | killed | tests/test_reader_guards_v7.py::test_a2_unrecoverable_signature_words_ignored |
| P62 | lightclient_v6.py | 335 | header time future tolerance | replace '+ self.future_tol' -> '+ self.future_tol + 7200' | killed | tests/test_lyingnode_v7.py::test_header_future_tolerance |
| P63 | lightclient_v6.py | 430 | checkpoint header unchanged | replace 'H.hash != h' -> 'False' | killed | tests/test_lyingnode_v7.py::test_header_checkpoint_header_replaced |
