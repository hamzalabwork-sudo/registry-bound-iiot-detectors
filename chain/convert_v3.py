"""v2 bundle -> v3 bundle (manifest "p4-model-manifest/3": + policy + runtime identity), and the runtime document.

  python convert_v3.py runtime                 -> runs/v3/runtime.json (import closure of a reference installation)
  python convert_v3.py bundle <v2 dir> <dst> [policy JSON]

The v2 manifests stay untouched (they are the registered v2 releases); every v3 bundle is a new release with its own H.
"""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
V3 = HERE / "runs" / "v3"
RUNTIME = V3 / "runtime.json"
REF_BUNDLE = HERE / "runs" / "v2" / "bundles" / "xiiotid_binary" / "export"


def make_runtime(install_dir=None, out=RUNTIME):
    from gateway_v3 import install_gateway
    inst = install_gateway(install_dir or V3 / "work" / "install_ref")
    for f in (inst / "plugins").glob("*"):
        f.unlink()
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, str(inst / "boot_v3.py"), "runtime-doc", str(inst), str(out), str(REF_BUNDLE)],
                   check=True, cwd=str(inst))
    doc = json.loads(out.read_text())
    size = sum((Path(p).stat().st_size if Path(p).exists() else 0) for p in [])
    print(f"runtime.json: {len(doc['files'])} files; python {doc['python']} torch {doc['torch']} numpy {doc['numpy']}"
          f"{size and ''}")
    return out


def make_bundle(src, dst, policy=None, note="", runtime=RUNTIME):
    import formats_v3 as F3
    from formats_v2 import canon
    src, dst = Path(src), Path(dst)
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    m2 = json.loads((src / "manifest.json").read_bytes())
    rt = Path(runtime).read_bytes()
    (dst / "runtime.json").write_bytes(rt)
    m3 = F3.make_v3_manifest(m2, policy or {}, rt, note=note)
    raw = canon(m3)
    (dst / "manifest.json").write_bytes(raw)
    (dst / "manifest.sha256").write_text(hashlib.sha256(raw).hexdigest() + "\n")
    return dst, hashlib.sha256(raw).digest()


if __name__ == "__main__":
    if sys.argv[1] == "runtime":
        make_runtime()
    elif sys.argv[1] == "bundle":
        pol = json.loads(sys.argv[4]) if len(sys.argv) > 4 else {}
        d, h = make_bundle(sys.argv[2], sys.argv[3], pol)
        print(d, h.hex())
