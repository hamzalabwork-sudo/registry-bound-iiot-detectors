"""Attack tooling for the v5 evaluation.

(1) Colluding sealers on anvil (as v4): sealers that collude can seal ANY state root, so their power over a gateway
    equals writing arbitrary contract storage (anvil_setStorageAt + evm_mine); ForgerV5 knows the V5 layout (Auth with
    recordedAt, set records with executableAt / high-water marks / digest chains).
(2) Signing helpers for forged records: k (or fewer) approver keys sign an arbitrary V5 Action digest.
(3) Linux process-memory access (process_vm_readv / process_vm_writev; same rules as ptrace: same uid AND, with
    kernel.yama.ptrace_scope = 1, the target must be a descendant) for the adaptive memory attacks: find a byte
    pattern in another process and overwrite it; time-boxed flip-and-restore; re-flip after rebuild.
"""
import ctypes
import ctypes.util
import os
import re
import time

from eth_utils import keccak

from lightclient_v5 import LayoutV5, action_digest


# ============================================================================ (1) forged sealed state (anvil)
class ForgerV5:
    def __init__(self, w3, address, art=None):
        self.w3, self.address, self.L = w3, address, LayoutV5(art)

    def put(self, slot, value):
        v = value if isinstance(value, int) else int.from_bytes(bytes(value).rjust(32, b"\0"), "big")
        self.w3.provider.make_request("anvil_setStorageAt",
                                      [self.address, hex(slot), "0x" + v.to_bytes(32, "big").hex()])

    def get(self, slot):
        return int.from_bytes(self.w3.eth.get_storage_at(self.address, slot), "big")

    def mine(self):
        self.w3.provider.make_request("evm_mine", [])

    @staticmethod
    def pack(fields):
        w = 0
        for val, off, nb in fields:
            w |= (int(val) & ((1 << (8 * nb)) - 1)) << (8 * off)
        return w

    def write_auth(self, base, epoch, deadline, nonce, words, recorded=None):
        A = self.L.auth
        rec = (int(self.w3.eth.get_block("latest")["timestamp"]) + 1) if recorded is None else recorded
        self.put(base + A["epoch"][0], self.pack([(epoch, A["epoch"][1], 8), (deadline, A["deadline"][1], 8),
                                                  (rec, A["recordedAt"][1], 8)]))
        self.put(base + A["nonce"][0], nonce)
        s = base + A["sigs"][0]
        self.put(s, len(words))
        for i, w in enumerate(words):
            self.put(self.L.arr(s, i), w)

    def copy_auth(self, src_base, dst_base):
        A = self.L.auth
        for f in ("epoch", "nonce"):
            self.put(dst_base + A[f][0], self.get(src_base + A[f][0]))
        s, d = src_base + A["sigs"][0], dst_base + A["sigs"][0]
        n = self.get(s)
        self.put(d, n)
        for i in range(n):
            self.put(self.L.arr(d, i), self.get(self.L.arr(s, i)))

    def release(self, rid, track, mh, version, expires, activate_now=True, status=2, words=(), epoch=0,
                deadline=2 ** 40, nonce=1, recorded=None):
        R, L = self.L.rel, self.L
        b = L.mslot("releases", rid)
        self.put(b + R["track"][0], track)
        self.put(b + R["manifestHash"][0], mh)
        self.put(b + R["version"][0], self.pack([(version, R["version"][1], 8), (expires, R["expiresAt"][1], 8),
                                                 (int(time.time()), R["approvedAt"][1], 8),
                                                 (int(time.time()), R["activatedAt"][1], 8)]))
        self.put(b + R["status"][0], self.pack([(status, R["status"][1], 1), (int(activate_now), R["activateNow"][1], 1)]))
        self.write_auth(b + R["rel"][0], epoch, deadline, nonce, list(words), recorded)

    def activate(self, track, rid, mh=None):
        self.put(self.L.mslot("activeRelease", track), rid)
        if mh is not None:
            self.put(self.L.mslot("releaseOf", track, mh), rid)

    def unrevoke(self, mh):
        self.put(self.L.mslot("revokedManifest", mh), 0)

    def hide_withdrawal(self, signer, digest):
        self.put(self.L.mslot("withdrawn", bytes.fromhex(signer[2:]), digest), 0)

    def hide_rotation_cancel(self, rp):
        self.put(self.L.mslot("rotationCancel", rp) + self.L.auth["sigs"][0], 0)

    def track_of(self, gw, track, assignment_id=0):
        self.put(self.L.mslot("trackOf", gw), track)
        self.put(self.L.mslot("assignmentOf", gw), assignment_id)

    def set_epoch(self, epoch):
        w0 = self.get(0)
        _, off, _ = self.L.base["epoch"]
        self.put(0, (w0 & ~(((1 << 64) - 1) << (8 * off))) | (epoch << (8 * off)))

    def approver_set(self, epoch, approvers, k, kind=1, words=(), signed_epoch=None, executable_at=0, hw_a=0, hw_r=0,
                     chain_a=b"\0" * 32, chain_r=b"\0" * 32, nonce=None, deadline=2 ** 40, set_epoch=True):
        S, L = self.L.set, self.L
        b = L.mslot("approverSets", epoch)
        self.put(b + S["k"][0], self.pack([(k, S["k"][1], 1), (kind, S["kind"][1], 1)]))
        s = b + S["approvers"][0]
        self.put(s, len(approvers))
        for i, a in enumerate(approvers):
            self.put(L.arr(s, i), int(a, 16))
        self.put(b + S["executableAt"][0], self.pack([(executable_at, S["executableAt"][1], 8),
                                                       (hw_a, S["hwAction"][1], 8), (hw_r, S["hwRev"][1], 8)]))
        self.put(b + S["chainA"][0], chain_a)
        self.put(b + S["chainR"][0], chain_r)
        self.write_auth(b + S["auth"][0], epoch - 1 if signed_epoch is None else signed_epoch, deadline,
                        hw_a + 1 if nonce is None else nonce, list(words))
        if set_epoch:
            self.set_epoch(epoch)


# ============================================================================ (2) signing helpers
def compact_words(sig65):
    sig65 = bytes(sig65)
    r, s, v = sig65[:32], int.from_bytes(sig65[32:64], "big"), sig65[64]
    v = v - 27 if v >= 27 else v
    return [r, ((v << 255) | s).to_bytes(32, "big")]


def sign_words(accts, d):
    out = []
    for a in sorted(accts, key=lambda a: int(a.address, 16)):
        out += compact_words(a.unsafe_sign_hash(d).signature)
    return out


def sign_action(accts, chain_id, address, kind, ph, epoch, deadline, nonce):
    return sign_words(accts, action_digest(chain_id, address, kind, ph, epoch, deadline, nonce))


# ============================================================================ (3) Linux process memory
class _IOVec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


_libc = None


def _lc():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        _libc.process_vm_readv.restype = ctypes.c_ssize_t
        _libc.process_vm_writev.restype = ctypes.c_ssize_t
    return _libc


def vm_read(pid, addr, n):
    buf = ctypes.create_string_buffer(n)
    loc, rem = _IOVec(ctypes.cast(buf, ctypes.c_void_p), n), _IOVec(addr, n)
    r = _lc().process_vm_readv(pid, ctypes.byref(loc), 1, ctypes.byref(rem), 1, 0)
    if r < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return buf.raw[:r]


def vm_write(pid, addr, data):
    buf = ctypes.create_string_buffer(bytes(data), len(data))
    loc, rem = _IOVec(ctypes.cast(buf, ctypes.c_void_p), len(data)), _IOVec(addr, len(data))
    r = _lc().process_vm_writev(pid, ctypes.byref(loc), 1, ctypes.byref(rem), 1, 0)
    if r < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return r


def writable_regions(pid, max_bytes=1 << 31):
    out = []
    with open(f"/proc/{pid}/maps") as f:
        for ln in f:
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+)", ln)
            if not m or "rw" not in m.group(3)[:2]:
                continue
            lo, hi = int(m.group(1), 16), int(m.group(2), 16)
            if hi - lo <= max_bytes and "[vvar]" not in ln and "[vsyscall]" not in ln:
                out.append((lo, hi))
    return out


def find_pattern(pid, pattern, max_hits=64, chunk=1 << 22):
    """Addresses of `pattern` in the writable memory of pid (same-uid, ptrace-permitted reader)."""
    hits, scanned = [], 0
    for lo, hi in writable_regions(pid):
        a = lo
        while a < hi and len(hits) < max_hits:
            n = min(chunk, hi - a)
            try:
                b = vm_read(pid, a, n + len(pattern) - 1 if a + n < hi else n)
            except OSError:
                break
            scanned += len(b)
            i = b.find(pattern)
            while i >= 0 and len(hits) < max_hits:
                hits.append(a + i)
                i = b.find(pattern, i + 1)
            a += n
    return hits, scanned


def flip_at(pid, addrs, bit_offset):
    """Flip one bit at byte offset bit_offset // 8 of every address. Returns the number of writes."""
    n = 0
    for a in addrs:
        p = a + bit_offset // 8
        b = vm_read(pid, p, 1)[0] ^ (1 << (bit_offset % 8))
        n += vm_write(pid, p, bytes([b]))
    return n


def gid_hash(x):
    return keccak(x)
