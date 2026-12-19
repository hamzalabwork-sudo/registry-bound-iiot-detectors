# Registry-bound deployment of IIoT intrusion detectors

[← Project overview](../README.md)

Run the commands from the repository root unless a section specifies another directory.

Code, test harness, timestamped test log and raw results for the paper *Registry-Bound Deployment of IIoT Intrusion
Detectors* (submitted to the IEEE Internet of Things Journal). A gateway serves an intrusion detector only if the exact
release (model weights, preprocessing, feature schema, threshold, runtime identity) is approved by k of n approvers in a
registry, and it follows revocations, rollbacks and approver rotations. Two registry backends are implemented and
compared: TUF (python-tuf) and a smart-contract registry on the PureChain ledger (clique proof of authority) read
through a light-client proof reader.

**The paper describes one system: the final version, whose files carry the suffix `_v9`** (contract
ModelRegistryV6). The other version folders are the development record; see *How the versions relate to the paper*.

## Layout

| path | content |
|---|---|
| `chain/ModelRegistryV*.sol`, `chain/foundry/` | registry contracts (V6 is the evaluated one), Foundry invariant tests and negative controls |
| `chain/lightclient_v9.py` | ledger proof reader (header seals, `eth_getProof` Merkle proofs, fork latch and evidence, monotone clock, revocation deadlines) |
| `chain/tuf_v9.py` | TUF backend |
| `chain/gateway_v9.py`, `launch_v9.py`, `boot_v9.py`, `channel_v9.py` | gateway supervisor, verifying launcher, boot checks, plant channel |
| `chain/harness_v9*.py`, `chain/expected_v9*.py`, `chain/score_v9.py` | registered test cells, the scripts that wrote the expectations, scoring |
| `chain/tests/test_regression_v9*.py` | regression tests for the v9 reader and socket fixes (fail on v8, pass on v9) |
| `chain/runs/v9/` | evaluated campaign: `EXPECTED_V9.json`, freeze file, timestamps, raw cell results, `score_v9.json`, `tables_v9.md` |
| `chain/runs/v8/` | previous campaign; the paper uses its served detector releases and, marked E, results of components whose code is unchanged in the final version |
| `chain/runs/v2` ... `v7` | earlier designs and campaigns, kept unchanged |
| `chain/RESULTS_V*.md` | per-campaign results, deviations and their attribution |
| `train/`, `posthoc/`, `data/` | detector training (5 deep models), data audit, post hoc analyses |
| `uq/` | Monte Carlo uncertainty analysis (plan, deviations, results, figures) |

## How the versions relate to the paper

The system was built in steps. After each step it was audited (see the last section), defects were fixed in new
files, and the affected tests were re-run under a new freeze. Older files were never edited, so every freeze can still
be checked. Each step's results, deviations and corrections are in `chain/RESULTS_V*.md`.

| version | main change |
|---|---|
| `RESULTS_DEV.md`, P5 | development of the attestation layer on placeholder models; first loader |
| v2 | quorum registry, code- and graph-bound loader, out-of-process monitor, TUF baseline |
| v3 | quorum-path fixes, the supervisor serves decisions, authenticated ledger reads |
| v4 | approver signatures verified by the gateway, isolated boot, data-only bundles, clock floor |
| v5 | the reader as trust boundary, revocations over any channel, TUF behind the supervisor, OS isolation |
| v6 | smaller reader and contract (ModelRegistryV6, the evaluated contract), secure time, approver-bound runtime |
| v7, v8 | targeted reader, launcher and socket fixes; served detector releases; cost study |
| v9 | final version: forging needs a sealer majority, fork latch with evidence, monotone clock, revocation deadlines, plant-socket hardening |

The paper reports results of the final version only. Two kinds of older material appear in it, both labelled:
- **Ablation variants.** The rows "R⁻", "T⁻", "G⁻" and "R⁻⁻" of the ablation table are the earlier readers kept as
  design variants: `lightclient_v8.py`, `tuf_v8.py`, `gateway_v8.py` and `lightclient_v7.py`. The paper describes
  each one by the protections it lacks.
- **Marker E.** Results measured outside the final registered protocol on components whose code did not change in
  the final version (for example the launcher, event and heartbeat code, and the TUF fetcher).

## Checking the timestamped test log

Each campaign freezes its code and expectations before any registered cell runs. A freeze file lists the SHA-256 of
every frozen file; the freeze file itself is time-stamped with OpenTimestamps (`.ots`) and an RFC 3161 token (`.tsr`).

```sh
cd chain/runs/v9
sha256sum FROZEN_V9_freeze1.txt          # dca3b0902e71963bbe9bfd9a1e2138c53cbd6e50b7b584f5abbc10c232e3e782
openssl ts -verify -data FROZEN_V9_freeze1.txt -in FROZEN_V9_freeze1.txt.digicert.tsr -CAfile <system CA bundle>
ots verify FROZEN_V9_freeze1.txt.ots     # OpenTimestamps client
cd ../../..
python verify_freezes.py .               # recomputes the hash of every file listed in every freeze file
```

What to expect from `verify_freezes.py`:
- The last freeze of every campaign (V3, V4, V5 freeze 13, V6 freeze 3, V7 freeze 3, V8 freezes 1 and 2, V9 freeze 1, P4)
  matches the files here. The only missing entries are four files of dataset rows (see Data).
- Earlier freezes inside a campaign list earlier versions of files that were changed for a later freeze. Each such
  change is logged, with its reason, in the campaign's `RESULTS_V*.md` and `PROGRESS*.md`.
- The registered V8 cells ran on freeze 1. Two files changed between V8 freeze 1 and freeze 2 (a defect fix found by
  a registered cell); their freeze-1 versions are kept in `chain/runs/v8/freeze1_code/`.
- The registered V9 cells ran on its single freeze. The freetsa token file `FROZEN_V9_freeze1.txt.tsr` holds only the
  server's error reply (the service refused the request); the DigiCert token is the RFC 3161 proof.
- The V8 and V9 OpenTimestamps proofs are complete (Bitcoin blocks: V8 freeze 1 979,227 at 02:37 UTC, before its
  first cell; V8 freeze 2 979,246; V9 freeze 1 979,294 at 15:02 UTC, about 30 min after its first cell at 14:33 UTC,
  so the V9 pre-run order rests on the DigiCert token). Earlier campaigns' proofs carry calendar attestations only.
- `RESULTS_V*.md` files are not frozen. Corrections made after a campaign are appended in a dated section at the end.

Files are published byte for byte as frozen.

## Registries on PureChain (chain id 900520900520)

| contract | address |
|---|---|
| ModelRegistryV6 (evaluated) | `0x9bEf1cd6a1a89aeA86782B34681D04e0C30e0439` |
| ModelRegistryV5 | `0xdfE8A2021d40Ab35f44089B13048270c1885CE02` |
| ModelRegistryV4 | `0x243187FdcD30e6Ac6d4Fd9466232bAab99c5BD6C` |

The served detector releases are registered on V6 (see `chain/runs/v8/detector/purechain_v8_releases.json`).

## Data

The datasets are not redistributed. Get them from their publishers: X-IIoTID, CIC IIoT 2025 (DataSense) and
Edge-IIoTset. Files that contain dataset feature rows (end-to-end test rows, ambiguity maps, extra-row caches) are left
out; the scripts in `data/`, `posthoc/` and `chain/detector_*` regenerate them from the public datasets.

## What is left out

All private keys (approver, operator, gateway and per-test keys; per-test working directories), dataset caches and
dataset rows, and files over 20 MB. The scripts run with keys that you generate yourself.

## Note on terms in comments and logs

The project was developed with an AI assistant, as disclosed in the paper. Before submission, the design was checked
in several internal audit passes in which AI agents inspected the code, the results and the text. Comments and logs
refer to these passes as "round N", to the individual audit agents as "R1"-"R10", and to the resulting work lists as
"TRIAGE". These are internal pre-submission audits, not journal peer review. The files keep these comments because
they are published exactly as frozen, so that the freeze hashes and timestamps can be checked.

## Licence

MIT (see `LICENSE`).
