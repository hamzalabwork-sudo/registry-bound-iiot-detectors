"""Attack tooling for the v6 evaluation.

(1) ForgerV6: colluding sealers = arbitrary contract storage writes on anvil (anvil_setStorageAt + evm_mine), V6 layout.
(2) Signing helpers: k (or fewer) approver keys sign an arbitrary V6 Action digest.
(3) Process-memory helpers (process_vm_readv / writev) are reused from attacks_v5 for the fault-injection campaign.
"""
import time

from attacks_v5 import compact_words, find_pattern, flip_at, vm_read, vm_write, writable_regions  # noqa: F401
from lightclient_v6 import LayoutV6, action_digest


class ForgerV6:
    def __init__(self, w3, address, art=None):
        self.w3, self.address, self.L = w3, address, LayoutV6(art)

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
        for i in range(min(n, 64)):
            self.put(self.L.arr(d, i), self.get(self.L.arr(s, i)))

    def release(self, rid, track, mh, version, expires, status=1, words=(), epoch=0, deadline=2 ** 40, nonce=1,
                recorded=None):
        R, L = self.L.rel, self.L
        b = L.mslot("releases", rid)
        self.put(b + R["track"][0], track)
        self.put(b + R["manifestHash"][0], mh)
        self.put(b + R["version"][0], self.pack([(version, R["version"][1], 8), (expires, R["expiresAt"][1], 8),
                                                 (status, R["status"][1], 1)]))
        self.write_auth(b + R["auth"][0], epoch, deadline, nonce, list(words), recorded)

    def activate(self, track, rid, mh=None):
        self.put(self.L.mslot("activeRelease", track), rid)
        if mh is not None:
            self.put(self.L.mslot("releaseOf", track, mh), rid)

    def unrevoke(self, mh):
        self.put(self.L.mslot("revokedManifest", mh), 0)

    def track_of(self, gw, track, assignment_id=0):
        self.put(self.L.mslot("trackOf", gw), track)
        self.put(self.L.mslot("assignmentOf", gw), assignment_id)

    def set_epoch(self, epoch):
        slot, off, _ = self.L.base["epoch"]
        w0 = self.get(slot)
        self.put(slot, (w0 & ~(((1 << 64) - 1) << (8 * off))) | (epoch << (8 * off)))

    def approver_set(self, epoch, approvers, k, words=(), hw_a=0, hw_r=0, chain_a=b"\0" * 32, chain_r=b"\0" * 32,
                     nonce=None, deadline=2 ** 40, signed_epoch=None, set_epoch=True):
        S, L = self.L.set, self.L
        b = L.mslot("approverSets", epoch)
        self.put(b + S["k"][0], self.pack([(k, S["k"][1], 1)]))
        s = b + S["approvers"][0]
        self.put(s, len(approvers))
        for i, a in enumerate(approvers):
            self.put(L.arr(s, i), int(a, 16))
        self.put(b + S["hwAction"][0], self.pack([(hw_a, S["hwAction"][1], 8), (hw_r, S["hwRev"][1], 8)]))
        self.put(b + S["chainA"][0], chain_a)
        self.put(b + S["chainR"][0], chain_r)
        self.write_auth(b + S["auth"][0], epoch - 1 if signed_epoch is None else signed_epoch, deadline,
                        hw_a + 1 if nonce is None else nonce, list(words))
        if set_epoch:
            self.set_epoch(epoch)


def sign_words(accts, d):
    out = []
    for a in sorted(accts, key=lambda a: int(a.address, 16)):
        out += compact_words(a.unsafe_sign_hash(d).signature)
    return out


def sign_action(accts, chain_id, address, kind, ph, epoch, deadline, nonce):
    return sign_words(accts, action_digest(chain_id, address, kind, ph, epoch, deadline, nonce))


def now_ts():
    return int(time.time())
