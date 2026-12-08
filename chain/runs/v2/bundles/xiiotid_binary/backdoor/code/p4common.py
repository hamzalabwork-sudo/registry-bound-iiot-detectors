"""Shared helpers for the paper-4 training pipeline: paths, seeding, canonical JSON, hashing, and a
canonical (deterministic) safetensors-format writer/reader.

Canonical JSON = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False),
UTF-8 bytes, no trailing newline. Floats that enter a hashed document are first converted with `fstr`
(Python repr of the float64 value: shortest round-trip string), so the bytes do not depend on the JSON
library's float formatting.
"""
import hashlib
import json
import os
import random
import struct
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent            # paper4/train
P4 = HERE.parent                                   # paper4
DATA_DIR = P4 / "data"
CACHE = HERE / "cache"
CANON_SCHEMA = "p4-canonical-json/1"


# ------------------------------------------------------------------ canonical JSON + hashing
def fstr(x):
    """float -> canonical string (repr of float64). None/NaN are not allowed in hashed documents."""
    x = float(x)
    if not np.isfinite(x):
        raise ValueError(f"non-finite value in a hashed document: {x}")
    return repr(x)


def canon_bytes(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def write_canon(path, obj):
    """Write canonical JSON; return its SHA-256 (hash of exactly the bytes on disk)."""
    b = canon_bytes(obj)
    Path(path).write_bytes(b)
    return sha256_bytes(b)


def array_sha256(a):
    """SHA-256 of a numpy array's little-endian C-order bytes, prefixed by dtype and shape."""
    a = np.ascontiguousarray(a)
    if a.dtype.kind in "iuf" and a.dtype.byteorder == ">":
        a = a.astype(a.dtype.newbyteorder("<"))
    h = hashlib.sha256()
    h.update(f"{a.dtype.str}|{a.shape}|".encode())
    if a.dtype.kind in "OU":
        h.update("\x1f".join(map(str, a.ravel().tolist())).encode("utf-8"))
    else:
        h.update(a.tobytes(order="C"))
    return h.hexdigest()


def dump_json(path, obj):
    """Human-readable JSON (not hashed)."""
    Path(path).write_text(json.dumps(obj, indent=1, sort_keys=True, default=_jdefault), encoding="utf-8")


def _jdefault(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, Path):
        return str(o)
    raise TypeError(type(o))


# ------------------------------------------------------------------ determinism
def set_determinism(seed, threads=None):
    os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
    os.environ.setdefault("PYTHONHASHSEED", "0")
    import torch
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False
    torch.backends.cuda.matmul.allow_tf32 = False
    torch.backends.cudnn.allow_tf32 = False
    # warn_only: an op without a deterministic CUDA kernel warns instead of aborting the run; train_run.py records
    # such warnings in run.json, and the stage-1 determinism check re-trains runs and compares the weights hashes
    torch.use_deterministic_algorithms(True, warn_only=True)
    if threads:
        torch.set_num_threads(int(threads))


# ------------------------------------------------------------------ canonical safetensors
# File layout (safetensors spec): u64 little-endian header length N, N bytes of JSON header (padded with
# spaces to a multiple of 8), then the raw little-endian tensor bytes. Here the header is canonical JSON,
# keys sorted, tensors stored in sorted-key order with contiguous offsets and no __metadata__, so the same
# state_dict always yields the same bytes. Readable by the `safetensors` library.
_DT = {"torch.float32": ("F32", "<f4"), "torch.float64": ("F64", "<f8"), "torch.int64": ("I64", "<i8"),
       "torch.int32": ("I32", "<i4"), "torch.float16": ("F16", "<f2"), "torch.bool": ("BOOL", "|b1"),
       "torch.uint8": ("U8", "|u1")}
_DT_INV = {v[0]: v[1] for v in _DT.values()}


def safetensors_bytes(state):
    header, blobs, off = {}, [], 0
    for k in sorted(state):
        t = state[k].detach().cpu().contiguous()
        code, npdt = _DT[str(t.dtype)]
        b = np.ascontiguousarray(t.numpy()).astype(npdt, copy=False).tobytes(order="C")
        header[k] = {"data_offsets": [off, off + len(b)], "dtype": code, "shape": list(t.shape)}
        off += len(b)
        blobs.append(b)
    h = json.dumps(header, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    h += b" " * ((8 - len(h) % 8) % 8)
    return struct.pack("<Q", len(h)) + h + b"".join(blobs)


def save_safetensors(state, path):
    b = safetensors_bytes(state)
    Path(path).write_bytes(b)
    return sha256_bytes(b), len(b)


def load_safetensors(path):
    import torch
    raw = Path(path).read_bytes()
    n = struct.unpack("<Q", raw[:8])[0]
    header = json.loads(raw[8:8 + n].decode("utf-8"))
    base = 8 + n
    out = {}
    for k, v in header.items():
        if k == "__metadata__":
            continue
        a, b = v["data_offsets"]
        arr = np.frombuffer(raw[base + a:base + b], dtype=_DT_INV[v["dtype"]]).reshape(v["shape"]).copy()
        out[k] = torch.from_numpy(arr)
    return out


def code_sha256(files):
    """Hash of the given source files (name + bytes, CRLF normalised to LF so Windows/Linux copies agree)."""
    h = hashlib.sha256()
    for f in sorted(files, key=lambda p: Path(p).name):
        p = Path(f)
        h.update(p.name.encode() + b"\0" + p.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()
