<p align="center">
  <img src="docs/project-icon.svg" alt="Registry-Bound Deployment of IIoT Intrusion Detectors" width="120">
</p>

<p align="center">
  <a href="docs/RESEARCH.md"><img src="https://img.shields.io/badge/Research-Guide-2463C5.svg" alt="Research Guide"></a>
  <a href="chain/"><img src="https://img.shields.io/badge/Source-Code-0B806F.svg" alt="Source Code"></a>
  <a href="PROTOCOL_P4.md"><img src="https://img.shields.io/badge/Study-Protocol-7247B5.svg" alt="Study Protocol"></a>
  <a href="chain/runs/v9/tables_v9.md"><img src="https://img.shields.io/badge/Study-Results-AC521E.svg" alt="Study Results"></a>
</p>

# Registry-Bound Deployment of IIoT Intrusion Detectors

> What exactly did the approvers sign off on? This study binds a gateway's model weights, preprocessing, feature schema, threshold and runtime identity to one approved release.
>
> - 🔐 **Release approval** requires a quorum of authorized reviewers.
> - 🔁 **Gateway supervision** tracks revocations, rollbacks and changes to the approver set.
> - 📋 **Audit records** preserve the expected outcomes, timestamps and results for each test campaign.

## 📦 What's included

- [x] [PureChain proof reader](chain/lightclient_v9.py), [TUF backend](chain/tuf_v9.py) and [gateway supervisor](chain/gateway_v9.py)
- [x] [Pre-registration](PROTOCOL_P4.md), [data audit](DATA_AUDIT.md) and [uncertainty analysis](uq/)
- [x] [Final test campaign](chain/runs/v9/) and [verification script](verify_freezes.py)

[Full research guide](docs/RESEARCH.md)

## 🚀 Quick start

<details>
<summary>Clone the repository</summary>

```bash
git clone https://github.com/hamzalabwork-sudo/registry-bound-iiot-detectors.git
cd registry-bound-iiot-detectors
```

</details>

Start with the [v9 results tables](chain/runs/v9/tables_v9.md). To compare the files in a local checkout with their recorded fingerprints, run the following from the repository root.

```bash
python verify_freezes.py .
```

The verifier covers multiple campaigns. Four files containing dataset rows are omitted. Older records can also refer to files changed by a later, documented revision. Check the campaign and revision before interpreting a difference.

## 📊 Which version does the paper evaluate?

| Component | Version | Role in the study |
|---|---|---|
| Gateway and registry readers | [v9](chain/runs/v9/) | Final registered evaluation |
| PureChain contract | [ModelRegistryV6](chain/ModelRegistryV6.sol) | Evaluated approval registry |
| Detector releases | [v8](chain/runs/v8/) | Releases used by the final campaign |
| Earlier implementations | [Development record](chain/) | Comparisons with selected protections removed |

The paper marks measurements from unchanged components outside the final protocol with **E**. For v9, the DigiCert timestamp establishes the order of the freeze and the first test. The OpenTimestamps confirmation arrived after testing began.

## 📝 Research record and license

The manuscript was submitted to the *IEEE Internet of Things Journal*. The numbered audit rounds in the logs refer to internal checks with AI assistance before submission. The code is available under the [MIT License](LICENSE).

## 📬 Contact

For questions about the study or its implementation, [open an issue](https://github.com/hamzalabwork-sudo/registry-bound-iiot-detectors/issues).
