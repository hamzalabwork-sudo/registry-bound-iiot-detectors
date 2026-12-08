"""v3 bundle -> v4 DATA-ONLY bundle, the approved runtime document, and gateway provisioning helpers.

  python convert_v4.py runtime                 -> runs/v4/runtime_v4.json (approved runtime image: gateway code, model
                                                  library, import closure of an isolated reference installation)
  python convert_v4.py bundle <v3 dir> <dst> [policy JSON]

A v4 bundle = manifest.json + weights.safetensors + feature_schema.json + preprocess.json + vocabulary.json +
input_domain.json (no code, no runtime.json). Every v4 bundle is a new release with its own H.
"""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
V4 = HERE / "runs" / "v4"
RUNTIME = V4 / "runtime_v4.json"
REF_V3 = HERE / "runs" / "v3" / "bundles" / "xiiotid" / "export__ss"
DATA = ("weights.safetensors", "feature_schema.json", "preprocess.json", "vocabulary.json", "input_domain.json")


def _write_bundle(src, dst, m4):
    from formats_v2 import canon
    src, dst = Path(src), Path(dst)
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    for f in DATA:
        shutil.copyfile(src / f, dst / f)
    raw = canon(m4)
    (dst / "manifest.json").write_bytes(raw)
    (dst / "manifest.sha256").write_text(hashlib.sha256(raw).hexdigest() + "\n")
    return dst, hashlib.sha256(raw).digest()


def make_bundle(src_v3, dst, policy=None, note="", runtime=RUNTIME, runtime_sha=None, model_code=None):
    import formats_v4 as F4
    m3 = json.loads((Path(src_v3) / "manifest.json").read_bytes())
    if runtime_sha is None:
        raw = Path(runtime).read_bytes()
        runtime_sha = hashlib.sha256(raw).hexdigest()
        model_code = json.loads(raw)["model_code"]
    m4 = F4.make_v4_manifest(m3, runtime_sha, model_code, policy, note)
    return _write_bundle(src_v3, dst, m4)


def make_runtime(out=RUNTIME):
    from gateway_v4 import install_gateway, py_cmd
    work = V4 / "work"
    inst = install_gateway(work / "install_ref")
    mc = {f: hashlib.sha256((inst / f).read_bytes()).hexdigest() for f in ("p4common.py", "p4data.py", "p4models.py")}
    warm, _ = make_bundle(REF_V3, work / "warm_bundle", {}, "warm-up only", runtime_sha="0" * 64, model_code=mc)
    out.parent.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(py_cmd(inst / "boot_v4.py", "runtime-doc", inst, out, warm), cwd=str(inst),
                       capture_output=True, timeout=600)
    print(r.stdout.decode()[-500:], r.stderr.decode()[-2000:])
    r.check_returncode()
    doc = json.loads(out.read_text())
    print(f"runtime_v4.json: {len(doc['files'])} files; python {doc['python']} torch {doc['torch']} numpy "
          f"{doc['numpy']}; isolated start {doc['isolated_start']}; sha256 "
          f"{hashlib.sha256(out.read_bytes()).hexdigest()}")
    return out


if __name__ == "__main__":
    if sys.argv[1] == "runtime":
        make_runtime()
    elif sys.argv[1] == "bundle":
        pol = json.loads(sys.argv[4]) if len(sys.argv) > 4 else {}
        d, h = make_bundle(sys.argv[2], sys.argv[3], pol)
        print(d, h.hex())
