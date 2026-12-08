# Registry-bound deployment of IIoT intrusion detectors

Code, test harness, timestamped test log and raw results for the paper *Registry-Bound Deployment of IIoT Intrusion
Detectors* (submitted to the IEEE Internet of Things Journal). A gateway serves an intrusion detector only if the exact
release (model weights, preprocessing, feature schema, threshold, runtime identity) is approved by k of n approvers in a
registry, and it follows revocations, rollbacks and approver rotations. Two registry backends are implemented and
compared: TUF (python-tuf) and a smart-contract registry on the PureChain ledger (clique proof of authority) read
through a light-client proof reader.

## Layout

| path | content |
|---|---|
| `chain/ModelRegistryV*.sol`, `chain/foundry/` | registry contracts (V6 is the evaluated one), Foundry invariant tests and negative controls |
| `chain/lightclient_v8.py` | ledger proof reader (header seals, `eth_getProof` Merkle proofs, revocation handling) |
| `chain/tuf_v8.py` | TUF backend |
| `chain/gateway_v8.py`, `launch_v8.py`, `boot_v8.py` | gateway supervisor, verifying launcher, boot checks |
| `chain/harness_v8*.py`, `chain/expected_v8*.py` | registered test cells and the scripts that wrote the expectations |
| `chain/runs/v8/` | evaluated campaign: `EXPECTED_V8.json`, freeze files, timestamps, raw cell results, `score_v8.json` |
| `chain/runs/v2` ... `v7` | earlier designs and campaigns, kept unchanged |
| `chain/RESULTS_V*.md` | per-campaign results, deviations and their attribution |
| `train/`, `posthoc/`, `data/` | detector training (5 deep models), data audit, post hoc analyses |
| `uq/` | Monte Carlo uncertainty analysis (plan, deviations, results, figures) |

## Checking the timestamped test log

Each campaign freezes its code and expectations before any registered cell runs. A freeze file lists the SHA-256 of
every frozen file; the freeze file itself is time-stamped with OpenTimestamps (`.ots`) and an RFC 3161 token (`.tsr`).

```sh
cd chain/runs/v8
sha256sum FROZEN_V8_freeze1.txt          # 0376222633edb0993cc210e4e6f568afe5cc3e26330dca0cdc87a7e380e9b617
openssl ts -verify -data FROZEN_V8_freeze1.txt -in FROZEN_V8_freeze1.txt.digicert.tsr -CAfile <system CA bundle>
ots verify FROZEN_V8_freeze1.txt.ots     # OpenTimestamps client
cd ../../..
python verify_freezes.py .               # recomputes the hash of every file listed in every freeze file
```

What to expect from `verify_freezes.py`:
- The last freeze of every campaign (V3, V4, V5 freeze 13, V6 freeze 3, V7 freeze 3, V8 freezes 1 and 2, P4) matches
  the files here. The only missing entries are four files of dataset rows (see Data).
- Earlier freezes inside a campaign list earlier versions of files that were changed for a later freeze. Each such
  change is logged, with its reason, in the campaign's `RESULTS_V*.md` and `PROGRESS*.md`.
- The registered V8 cells ran on freeze 1. Two files changed between V8 freeze 1 and freeze 2 (a defect fix found by
  a registered cell); their freeze-1 versions are kept in `chain/runs/v8/freeze1_code/`.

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
