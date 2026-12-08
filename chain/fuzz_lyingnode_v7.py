"""Lying-RPC-node fuzzer of the ledger reader (round-6 R2 M2 (c)/(d), TRIAGE A11; v7 targeted fix round).

The reader's RPC endpoint is wrapped by LyingRpc, which forwards every call to the honest endpoint and then mutates the
ANSWER with hypothesis-chosen operators (the endpoint is the T4 adversary: it can return anything, but it cannot sign
for an approver or seal for a sealer, and it cannot invert keccak).

(a) PROOF part (anvil, mode "dev", confirmations 0): an honest ModelRegistryV6 with own-track releases (v1, v2 in epoch
    0, one superseded; v3 in epoch 1 after an honest rotation), a revocation, a group track with two releases (one
    superseded) and an assignment of a group-mode gateway. Queries: 8 (gateway, manifest, mode) pairs (OK, NOT_ACTIVE,
    MISMATCH, REVOKED, NO_ACTIVE). Operators on eth_getProof answers (account proof and storage proofs): node byte
    flip, node drop, list truncation, node duplication, list reorder, node replaced by another GENUINE node or by a
    crafted RLP node (empty branch, branch with an inline child, leaf with a bad HP flag, odd extension path, 3-item
    list, RLP string, garbage, empty), structural edits of a genuine node (blank / inline child, HP prefix corruption),
    malformed hex encodings; storage-proof entries swapped between slots (keys kept), a genuine proof for ANOTHER key,
    entry dropped, entry key changed, "value" field tampered (the reader must ignore it), duplicate entries; account
    JSON fields (codeHash, storageHash, balance, nonce, address; ignored by the reader); eth_getBlockByNumber field
    tamper WITHOUT recomputing the hash (stateRoot, number, timestamp, parentHash, hash), malformed header JSON, a
    genuine header of another number, a null header (one-shot: the reader retries), a lower eth_blockNumber.
    Oracle per answer: the answer (code, version, active manifest) equals the HONEST reader's answer for the same query
    -> "same"; a typed ReadError -> "rejected" (code counted); a different accepted answer -> "violation", unless the
    answer is the honest contract's answer at the (genuine, older) block the reader used -> "stale" (withholding: the
    node can always claim an older head; bounded by the caller's max_block_age, not by proofs); any other exception
    -> "untyped" (v6: may occur; v7: should be MALFORMED_RESPONSE).
(b) HEADER part (synthetic clique chains served by attacks_v4.FakeRpc, mode "clique", confirmations 2; two scenarios:
    FULL = gap 15 headers hash-linked one by one (epoch block inside), TIP = gap 119 tip-synced (epoch header fetched
    separately)). The chains are generated HERE with an independent header RLP / sealing implementation (not
    lightclient_v4.header_fields), so a mutant of the reader's header code cannot make the test chain agree with it.
    Chains start at the fixed time T0_HEADERS, so this part is deterministic.
    Operators: header field tamper WITH hash recomputation (stateRoot, number, difficulty, timestamp +1 s / -1 s / far
    future / -1 h, parentHash);
    extraData tamper (vanity byte, signer list, seal byte, truncation below 97 bytes, v byte, high-s malleation of the
    seal, malformed hex); batch answer swap / duplicate / reorder / shortened / extended; null header (one-shot or
    persistent); genuine header of another number; lower eth_blockNumber. Oracle on rd.sync(): same confirmed
    (number, hash) as the honest reader -> "same"; typed ReadError -> "rejected"; a GENUINE canonical header older
    than the honest one -> "stale"; any other accepted head -> "violation"; other exception -> "untyped" (note: v7's
    A11 wrapper is on verify(), the gateway's only entry point; sync() called directly is outside it).

  ANVIL=<anvil> python fuzz_lyingnode_v7.py --impl v7 --seed 90 --cases 60 --out runs/v7/dev/lyingnode_dev_s90_v7.json
Options: --impl v6|v7, --seed, --cases (proof part), --cases-header (default = --cases), --part both|proof|header.
"""
import argparse
import copy
import json
import os
import random
import socket
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.append(str(HERE))

import rlp  # noqa: E402
from eth_account import Account  # noqa: E402
from eth_utils import keccak  # noqa: E402

import lightclient_v6 as LC6  # noqa: E402
import lightclient_v7 as LC7  # noqa: E402

T0_HEADERS = 1_767_225_600          # synthetic chains start 2026-01-01T00:00:00Z: the header part is deterministic
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
TTL = 30 * 86400


def reader_cls(impl):
    return LC7.ProofReaderV7 if impl == "v7" else LC6.ProofReaderV6


# ============================================================================ independent header encoding (test side)
_OPT = (("baseFeePerGas", "i"), ("withdrawalsRoot", "b"), ("blobGasUsed", "i"), ("excessBlobGas", "i"),
        ("parentBeaconBlockRoot", "b"), ("requestsHash", "b"))


def _hb(h):
    return bytes.fromhex(h[2:]) if h else b""


def hdr_fields(blk, strip_seal=False):
    """Yellow-paper header field list (written independently of lightclient_v4.header_fields)."""
    ex = _hb(blk["extraData"])
    if strip_seal:
        ex = ex[:len(ex) - 65]
    out = [_hb(blk["parentHash"]), _hb(blk["sha3Uncles"]), _hb(blk["miner"]), _hb(blk["stateRoot"]),
           _hb(blk["transactionsRoot"]), _hb(blk["receiptsRoot"]), _hb(blk["logsBloom"])]
    out += [int(blk[k], 16) for k in ("difficulty", "number", "gasLimit", "gasUsed", "timestamp")]
    out += [ex, _hb(blk["mixHash"]), _hb(blk["nonce"])]
    for k, kind in _OPT:
        if blk.get(k) is not None:
            out.append(int(blk[k], 16) if kind == "i" else _hb(blk[k]))
    return out


def rehash(blk):
    blk["hash"] = "0x" + keccak(rlp.encode(hdr_fields(blk))).hex()
    return blk


def seal_header(sealers, parent, number, signer, state_root, ts, list_signers=None, diff=None):
    """A clique header sealed by `signer` (go-ethereum rule: seal = sig over the header without the 65 seal bytes)."""
    mid = b"".join(bytes.fromhex(a.address[2:]) for a in list_signers) if list_signers else b""
    in_turn = [a.address for a in sealers].index(signer.address) == number % len(sealers)
    blk = {"parentHash": "0x" + parent.hex(), "sha3Uncles": "0x" + keccak(rlp.encode([])).hex(),
           "miner": "0x" + "00" * 20, "stateRoot": "0x" + state_root.hex(), "transactionsRoot": "0x" + "22" * 32,
           "receiptsRoot": "0x" + "33" * 32, "logsBloom": "0x" + "00" * 256,
           "difficulty": hex(diff if diff is not None else (2 if in_turn else 1)), "number": hex(number),
           "gasLimit": hex(30_000_000), "gasUsed": "0x0", "timestamp": hex(ts),
           "extraData": "0x" + (b"\0" * 32 + mid + b"\0" * 65).hex(), "mixHash": "0x" + "00" * 32,
           "nonce": "0x0000000000000000", "baseFeePerGas": "0x7"}
    return reseal(blk, signer)


def reseal(blk, signer):
    ex = _hb(blk["extraData"])
    sh = keccak(rlp.encode(hdr_fields(blk, strip_seal=True)))
    sig = signer.unsafe_sign_hash(sh)
    seal = sig.r.to_bytes(32, "big") + sig.s.to_bytes(32, "big") + bytes([sig.v - 27])
    blk["extraData"] = "0x" + (ex[:-65] + seal).hex()
    return rehash(blk)


def make_chain(sealers, n_blocks, t0, epoch_len=100, salt=b""):
    ch = [seal_header(sealers, b"\0" * 32, 0, sealers[0], keccak(b"0" + salt), t0, sealers)]
    for n in range(1, n_blocks):
        ch.append(seal_header(sealers, _hb(ch[-1]["hash"]), n, sealers[n % len(sealers)],
                              keccak(str(n).encode() + salt), t0 + n, sealers if n % epoch_len == 0 else None))
    return ch


# ============================================================================ the lying endpoint
class LyingRpc:
    """Forwards to `inner` and mutates answers. An op is (kind, at, a, b, c); `at` is the index of the call of the op's
    target method (eth_getProof / eth_getBlockByNumber element / batch / eth_blockNumber) it fires on, -1 = every call."""

    def __init__(self, inner, ops=(), ctx=None):
        self.inner, self.ops, self.ctx = inner, list(ops), ctx or {}
        self.n = {}
        self.fired = []
        self.calls = self.bytes_in = self.bytes_out = self.connects = 0
        self.log = []                    # honest profile: (method, params, result)

    def _next(self, m):
        i = self.n.get(m, 0)
        self.n[m] = i + 1
        return i

    def _ops_for(self, target, i):
        for j, op in enumerate(self.ops):
            if OPS[op[0]][0] == target and op[1] in (i, -1):
                yield j, op

    def call(self, m, p):
        self.calls += 1
        i = self._next(m)
        if m == "eth_blockNumber":
            r = self.inner.call(m, p)
            for j, op in self._ops_for("eth_blockNumber", i):
                self.fired.append(j)
                r = OPS[op[0]][1](self, p, r, op)
            return r
        r = copy.deepcopy(self.inner.call(m, p))
        self.log.append((m, copy.deepcopy(p), copy.deepcopy(r)))
        for j, op in self._ops_for(m, i):
            self.fired.append(j)
            r = OPS[op[0]][1](self, p, r, op)
        return r

    def batch(self, calls):
        self.calls += 1
        b = self._next("batch")
        rs = copy.deepcopy(self.inner.batch(calls))
        out = []
        for (m, p), r in zip(calls, rs):
            i = self._next(m)
            self.log.append((m, copy.deepcopy(p), copy.deepcopy(r)))
            for j, op in self._ops_for(m, i):
                self.fired.append(j)
                r = OPS[op[0]][1](self, p, r, op)
            out.append(r)
        for j, op in self._ops_for("batch", b):
            self.fired.append(j)
            out = OPS[op[0]][1](self, calls, out, op)
        return out

    def close(self):
        pass


# ---------------------------------------------------------------- proof answer operators
def _target(r, a):
    """a = 0 -> the account proof; a >= 1 -> storage proof entry (a - 1) mod n. -> (container, key)."""
    if a % 4 == 0 or not r.get("storageProof"):
        return r, "accountProof"
    sp = r["storageProof"]
    return sp[(a - 1) % len(sp)], "proof"


def _node(lst, b):
    return b % len(lst) if lst else None


def _enc(x):
    return "0x" + x.hex()


CRAFTED = [
    ("empty_branch", rlp.encode([b""] * 17)),
    ("branch_inline_child", rlp.encode([[b"\x20", b"\x01"]] + [b""] * 15 + [b""])),
    ("branch_value_slot", rlp.encode([b""] * 16 + [b"\x2a"])),
    ("leaf_bad_hp_flag", rlp.encode([b"\x41" + b"\x12" * 31, b"\x01"])),
    ("leaf_empty_path", rlp.encode([b"", b"\x01"])),
    ("ext_odd_path", rlp.encode([b"\x1a\xbc", b"\x00" * 32])),
    ("ext_short_ref", rlp.encode([b"\x00\xab", b"\x01\x02"])),
    ("three_items", rlp.encode([b"a", b"b", b"c"])),
    ("rlp_string", rlp.encode(b"\x01" * 40)),
    ("garbage", b"\xff\x00\x01"),
    ("empty", b""),
]


def op_node_flip(L, p, r, op):
    c, k = _target(r, op[2])
    lst = c[k]
    i = _node(lst, op[3])
    if i is not None:
        x = bytearray(_hb(lst[i]))
        if x:
            x[op[4] % len(x)] ^= 1 << (op[4] % 8) or 1
            lst[i] = _enc(bytes(x))
    return r


def op_node_drop(L, p, r, op):
    c, k = _target(r, op[2])
    i = _node(c[k], op[3])
    if i is not None:
        del c[k][i]
    return r


def op_node_trunc(L, p, r, op):
    c, k = _target(r, op[2])
    if c[k]:
        c[k] = c[k][:op[3] % len(c[k])]
    return r


def op_node_dup(L, p, r, op):
    c, k = _target(r, op[2])
    i = _node(c[k], op[3])
    if i is not None:
        c[k].insert(op[4] % (len(c[k]) + 1), c[k][i])
    return r


def op_node_reorder(L, p, r, op):
    c, k = _target(r, op[2])
    random.Random(op[4]).shuffle(c[k])
    return r


def op_node_genuine(L, p, r, op):
    c, k = _target(r, op[2])
    i = _node(c[k], op[3])
    pool = [x for x in (L.ctx.get("pool") or []) if i is not None and _hb(x) != _hb(c[k][i])]
    if i is not None and pool:
        c[k][i] = pool[op[4] % len(pool)]
    return r


def op_node_crafted(L, p, r, op):
    c, k = _target(r, op[2])
    i = _node(c[k], op[3])
    if i is not None:
        c[k][i] = _enc(CRAFTED[op[4] % len(CRAFTED)][1])
    return r


def op_node_struct(L, p, r, op):
    """structural edit of a GENUINE node (still valid RLP): blank a child / inline a child / corrupt the HP prefix /
    shorten the path / swap the two items."""
    c, k = _target(r, op[2])
    i = _node(c[k], op[3])
    if i is None:
        return r
    node = rlp.decode(_hb(c[k][i]))
    v = op[4]
    if len(node) == 17:
        kids = [j for j in range(16) if node[j] != b""]
        j = kids[v % len(kids)] if kids else 0
        node[j] = b"" if v % 3 == 0 else ([b"\x20", b"\x01"] if v % 3 == 1 else keccak(node[j] or b"x"))
    elif len(node) == 2:
        hp = bytearray(node[0] or b"\x00")
        if v % 3 == 0:
            hp[0] = (hp[0] & 0x0F) | (((hp[0] >> 4) ^ (1 + v % 3)) << 4)
            node[0] = bytes(hp)
        elif v % 3 == 1:
            node[0] = bytes(hp[:-1]) if len(hp) > 1 else b""
        else:
            node = [node[1], node[0]]
    c[k][i] = _enc(rlp.encode(node))
    return r


def op_node_hexbad(L, p, r, op):
    c, k = _target(r, op[2])
    i = _node(c[k], op[3])
    if i is not None:
        c[k][i] = ["0xzz", "0x" + "a" * 7, None, 12345][op[4] % 4]
    return r


def _sp(r):
    return r.get("storageProof") or []


def op_sto_swap(L, p, r, op):
    sp = _sp(r)
    if len(sp) >= 2:
        i, j = op[3] % len(sp), op[4] % len(sp)
        if i == j:
            j = (i + 1) % len(sp)
        sp[i]["proof"], sp[j]["proof"] = sp[j]["proof"], sp[i]["proof"]
    return r


def op_sto_otherkey(L, p, r, op):
    sp = _sp(r)
    if not sp:
        return r
    i = op[3] % len(sp)
    s = int(sp[i]["key"], 16)
    cand = [x for x in (L.ctx.get("slots") or []) if x != s] + [(s + 1) % 2 ** 256, (s - 1) % 2 ** 256]
    other = cand[op[4] % len(cand)]
    q = L.inner.call("eth_getProof", [p[0], ["0x" + other.to_bytes(32, "big").hex()], p[2]])
    sp[i]["proof"] = q["storageProof"][0]["proof"]
    return r


def op_sto_drop_entry(L, p, r, op):
    sp = _sp(r)
    if sp:
        del sp[op[3] % len(sp)]
    return r


def op_sto_key(L, p, r, op):
    sp = _sp(r)
    if sp:
        i = op[3] % len(sp)
        j = op[4] % len(sp)
        sp[i]["key"] = sp[j]["key"] if j != i else hex(int(sp[i]["key"], 16) + 1)
    return r


def op_sto_value(L, p, r, op):
    sp = _sp(r)
    if sp:
        sp[op[3] % len(sp)]["value"] = hex(op[4] + 1)
    return r


def op_sto_dup_bad_last(L, p, r, op):
    sp = _sp(r)
    if sp:
        x = copy.deepcopy(sp[op[3] % len(sp)])
        x["proof"] = x["proof"][:1]
        sp.append(x)
    return r


def op_sto_dup_bad_first(L, p, r, op):
    sp = _sp(r)
    if sp:
        x = copy.deepcopy(sp[op[3] % len(sp)])
        x["proof"] = x["proof"][:1]
        sp.insert(0, x)
    return r


def op_sto_reorder(L, p, r, op):
    random.Random(op[4]).shuffle(_sp(r))
    return r


def op_acct_field(L, p, r, op):
    f = ["codeHash", "storageHash", "balance", "nonce", "address"][op[3] % 5]
    r[f] = {"codeHash": "0x" + "00" * 32, "storageHash": "0x" + keccak(b"x").hex(), "balance": "0xde0b6b3a7640000",
            "nonce": "0x7", "address": "0x" + "11" * 20}[f]
    return r


def op_proof_malformed(L, p, r, op):
    v = op[4] % 7
    if v == 0:
        r.pop("accountProof", None)
    elif v == 1:
        r.pop("storageProof", None)
    elif v == 2:
        r["storageProof"] = None
    elif v == 3 and _sp(r):
        _sp(r)[0]["key"] = "0xzz"
    elif v == 4:
        return None
    elif v == 5 and _sp(r):
        _sp(r)[0] = "x"
    else:
        r["accountProof"] = "0x" + "ab" * 40
    return r


# ---------------------------------------------------------------- header operators (anvil / dev: NO rehash)
HDR_FIELDS = ["stateRoot", "number", "timestamp", "parentHash", "hash"]


def op_hdr_field(L, p, r, op):
    if r is None:
        return r
    f = HDR_FIELDS[op[3] % len(HDR_FIELDS)]
    if f in ("number", "timestamp"):
        x = int(r[f], 16)
        r[f] = hex(x + 1 if (op[4] % 2 or x == 0) else x - 1)
    else:
        r[f] = "0x" + keccak(op[4].to_bytes(8, "big")).hex()
    return r


def op_hdr_malformed(L, p, r, op):
    if r is None:
        return r
    f = ["stateRoot", "number", "timestamp", "extraData", "difficulty", "parentHash"][op[3] % 6]
    v = op[4] % 4
    if v == 0:
        r.pop(f, None)
    elif v == 1:
        r[f] = None
    elif v == 2:
        r[f] = "0xzz"
    else:
        r[f] = 12345
    return r


def op_hdr_wrongnum(L, p, r, op):
    if r is None:
        return r
    n = int(r["number"], 16) - (1 + op[4] % 3)
    if n < 0:
        return r
    src = L.ctx.get("chain")
    return copy.deepcopy(src[n]) if src is not None else L.inner.call("eth_getBlockByNumber", [hex(n), False])


def op_hdr_null(L, p, r, op):
    return None


def op_head_lie(L, p, r, op):
    return hex(max(0, int(r, 16) - (1 + op[4] % 5)))


def op_head_abs(L, p, r, op):
    """(deterministic tests only) eth_blockNumber answered with the absolute number op[4] (<= the real head)."""
    return hex(min(int(r, 16), op[4]))


# ---------------------------------------------------------------- clique header operators (WITH rehash)
def op_hdr_rehash(L, p, r, op):
    if r is None:
        return r
    f = ["stateRoot", "number", "difficulty", "timestamp", "parentHash"][op[3] % 5]
    v = op[4]
    if f == "stateRoot" or f == "parentHash":
        r[f] = "0x" + keccak(b"t" + v.to_bytes(8, "big")).hex()
    elif f == "number":
        x = int(r[f], 16)
        r[f] = hex(x + 1 if (v % 2 or x == 0) else x - 1)
    elif f == "difficulty":
        r[f] = hex([1, 2, 3, 0][v % 4] if [1, 2, 3, 0][v % 4] != int(r[f], 16) else 3 - int(r[f], 16))
    else:
        r[f] = hex(max(0, int(r[f], 16) + [1, -1, 10 ** 8, -3600][v % 4]))         # +1, -1, far future, -1 h
    return rehash(r)


def _extra(r):
    return bytearray(_hb(r["extraData"]))


def op_extra_vanity(L, p, r, op):
    if r is None:
        return r
    x = _extra(r)
    x[op[4] % 32] ^= 0x5A
    r["extraData"] = _enc(bytes(x))
    return rehash(r)


def op_extra_signers(L, p, r, op):
    if r is None:
        return r
    x = _extra(r)
    mid = bytes(x[32:-65])
    lst = [mid[i:i + 20] for i in range(0, len(mid), 20)]
    v = op[4] % 4
    if v == 0 and lst:
        lst = lst[:-1]                                         # drop one signer
    elif v == 1:
        lst = lst + [keccak(b"stranger")[:20]]                 # add a stranger
    elif v == 2 and len(lst) >= 2:
        lst = [lst[1], lst[0]] + lst[2:]                       # reorder
    else:
        lst = lst + lst[:1] if lst else [keccak(b"s")[:20]]    # duplicate / list on a non-epoch block
    r["extraData"] = _enc(bytes(x[:32]) + b"".join(lst) + bytes(x[-65:]))
    return rehash(r)


def op_extra_seal(L, p, r, op):
    if r is None:
        return r
    x = _extra(r)
    x[len(x) - 65 + op[4] % 64] ^= 1 << (op[3] % 8)
    r["extraData"] = _enc(bytes(x))
    return rehash(r)


def op_extra_rs_overflow(L, p, r, op):
    """r or s >= the curve order (or zero): an invalid signature value, not a different key."""
    if r is None:
        return r
    x = _extra(r)
    bad = [b"\xff" * 32, b"\x00" * 32, SECP_N.to_bytes(32, "big")][op[4] % 3]
    if op[3] % 2:
        x[-65:-33] = bad
    else:
        x[-33:-1] = bad
    r["extraData"] = _enc(bytes(x))
    return rehash(r)


def op_extra_trunc(L, p, r, op):
    if r is None:
        return r
    x = _extra(r)
    r["extraData"] = _enc(bytes(x[:op[4] % 97]))
    return rehash(r)


def op_extra_v(L, p, r, op):
    if r is None:
        return r
    x = _extra(r)
    x[-1] = [2, 3, 27, 28, 255, x[-1] ^ 1, 27 + (x[-1] & 1)][op[4] % 7]
    r["extraData"] = _enc(bytes(x))
    return rehash(r)


def op_extra_malleate(L, p, r, op):
    """the same seal in high-s form (s -> n - s, recovery id flipped): same signer, different header hash."""
    if r is None:
        return r
    x = _extra(r)
    s = int.from_bytes(x[-33:-1], "big")
    x[-33:-1] = (SECP_N - s).to_bytes(32, "big")
    x[-1] ^= 1
    r["extraData"] = _enc(bytes(x))
    return rehash(r)


def op_extra_malformed(L, p, r, op):
    if r is None:
        return r
    r["extraData"] = ["0xzz", None, 7, "0x" + "a" * 195][op[4] % 4]
    return r


def op_hdr_reseal(L, p, r, op):
    """(deterministic tests only; needs SEALER keys, i.e. not a pure lying-node power) re-sealed header variants:
    0 stranger key, 1 genuine signer with the wrong difficulty, 2 the previous block's signer (recency), 3 epoch
    header with another signer list re-sealed by its genuine signer, 4 fork block (other state root) sealed by an
    out-of-turn sealer allowed by recency."""
    if r is None:
        return r
    S, n = L.ctx["S"], int(r["number"], 16)
    N, v = len(S), op[3] % 5
    if v == 0:
        r["stateRoot"] = "0x" + keccak(b"stranger-state").hex()
        return reseal(r, L.ctx["stranger"])
    if v == 1:
        r["difficulty"] = hex(1 if int(r["difficulty"], 16) == 2 else 2)
        return reseal(r, S[n % N])
    if v == 2:
        r["difficulty"] = "0x1"
        return reseal(r, S[(n - 1) % N])
    if v == 3:
        x = _extra(r)
        mid = bytes(x[32:-65])
        mid = mid[:-20] if len(mid) >= 40 else mid + keccak(b"extra-sealer")[:20]
        r["extraData"] = _enc(bytes(x[:32]) + mid + bytes(x[-65:]))
        return reseal(r, S[n % N])
    recent = {S[(n - 1) % N].address, S[(n - 2) % N].address, S[n % N].address}
    rogue = next(a for a in S if a.address not in recent)
    r["stateRoot"] = "0x" + keccak(b"fork" + n.to_bytes(8, "big")).hex()
    r["difficulty"] = "0x1"
    return reseal(r, rogue)


def op_batch_swap(L, calls, rs, op):
    if len(rs) >= 2:
        i, j = op[3] % len(rs), op[4] % len(rs)
        if i == j:
            j = (i + 1) % len(rs)
        rs[i], rs[j] = rs[j], rs[i]
    return rs


def op_batch_dup(L, calls, rs, op):
    if len(rs) >= 2:
        i, j = op[3] % len(rs), op[4] % len(rs)
        if i == j:
            j = (i + 1) % len(rs)
        rs[j] = copy.deepcopy(rs[i])
    return rs


def op_batch_reorder(L, calls, rs, op):
    if len(rs) >= 2:
        o = list(rs)
        random.Random(op[4]).shuffle(rs)
        if rs == o:
            rs.reverse()
    return rs


def op_batch_null(L, calls, rs, op):
    if rs:
        rs[op[3] % len(rs)] = None
    return rs


def op_batch_short(L, calls, rs, op):
    if len(rs) >= 2:
        return rs[:-(1 + op[4] % (len(rs) - 1))]
    return rs


def op_batch_extra(L, calls, rs, op):
    if rs:
        return rs + [copy.deepcopy(rs[op[3] % len(rs)])]
    return rs


# kind -> (target, fn)
OPS = {
    "node_flip": ("eth_getProof", op_node_flip), "node_drop": ("eth_getProof", op_node_drop),
    "node_trunc": ("eth_getProof", op_node_trunc), "node_dup": ("eth_getProof", op_node_dup),
    "node_reorder": ("eth_getProof", op_node_reorder), "node_genuine": ("eth_getProof", op_node_genuine),
    "node_crafted": ("eth_getProof", op_node_crafted), "node_struct": ("eth_getProof", op_node_struct),
    "node_hexbad": ("eth_getProof", op_node_hexbad), "sto_swap": ("eth_getProof", op_sto_swap),
    "sto_otherkey": ("eth_getProof", op_sto_otherkey), "sto_drop_entry": ("eth_getProof", op_sto_drop_entry),
    "sto_key": ("eth_getProof", op_sto_key), "sto_value": ("eth_getProof", op_sto_value),
    "sto_dup_bad_last": ("eth_getProof", op_sto_dup_bad_last),
    "sto_dup_bad_first": ("eth_getProof", op_sto_dup_bad_first),
    "sto_reorder": ("eth_getProof", op_sto_reorder), "acct_field": ("eth_getProof", op_acct_field),
    "proof_malformed": ("eth_getProof", op_proof_malformed),
    "hdr_field": ("eth_getBlockByNumber", op_hdr_field), "hdr_malformed": ("eth_getBlockByNumber", op_hdr_malformed),
    "hdr_wrongnum": ("eth_getBlockByNumber", op_hdr_wrongnum), "hdr_null": ("eth_getBlockByNumber", op_hdr_null),
    "head_lie": ("eth_blockNumber", op_head_lie), "head_abs": ("eth_blockNumber", op_head_abs),
    "hdr_rehash": ("eth_getBlockByNumber", op_hdr_rehash), "extra_vanity": ("eth_getBlockByNumber", op_extra_vanity),
    "extra_signers": ("eth_getBlockByNumber", op_extra_signers), "extra_seal": ("eth_getBlockByNumber", op_extra_seal),
    "extra_rs_overflow": ("eth_getBlockByNumber", op_extra_rs_overflow),
    "extra_trunc": ("eth_getBlockByNumber", op_extra_trunc), "extra_v": ("eth_getBlockByNumber", op_extra_v),
    "extra_malleate": ("eth_getBlockByNumber", op_extra_malleate),
    "extra_malformed": ("eth_getBlockByNumber", op_extra_malformed),
    "hdr_reseal": ("eth_getBlockByNumber", op_hdr_reseal),
    "batch_swap": ("batch", op_batch_swap), "batch_dup": ("batch", op_batch_dup),
    "batch_reorder": ("batch", op_batch_reorder), "batch_null": ("batch", op_batch_null),
    "batch_short": ("batch", op_batch_short), "batch_extra": ("batch", op_batch_extra),
}
PROOF_KINDS = ["node_flip", "node_drop", "node_trunc", "node_dup", "node_reorder", "node_genuine", "node_crafted",
               "node_struct", "node_hexbad", "sto_swap", "sto_otherkey", "sto_drop_entry", "sto_key", "sto_value",
               "sto_dup_bad_last", "sto_dup_bad_first", "sto_reorder", "acct_field", "proof_malformed",
               "hdr_field", "hdr_malformed", "hdr_wrongnum", "hdr_null", "head_lie"]
HEADER_KINDS = ["hdr_rehash", "extra_vanity", "extra_signers", "extra_seal", "extra_rs_overflow", "extra_trunc",
                "extra_v", "extra_malleate", "extra_malformed", "batch_swap", "batch_dup", "batch_reorder",
                "batch_null", "batch_short", "batch_extra", "hdr_wrongnum", "head_lie"]


# ============================================================================ (a) proof part: anvil environment
class ProofEnv:
    """Honest registry on a private anvil. Queries: (name, gateway, manifest, group_mode)."""

    def __init__(self):
        from chain_v6 import AnvilNode, ChainV6, RegistryV6
        from harness_v7_common import anchor_for_anvil
        from manifest import gateway_key, manifest_hash
        self.node = AnvilNode()
        try:
            ch = ChainV6("anvil", n_approvers=4, url=self.node.url)
            self.ch = ch
            R = RegistryV6(ch)
            R.deploy(ch.approvers[:3], 2)
            self.R = R
            A = sorted(ch.approvers[:3], key=lambda a: int(a.address, 16))
            B = sorted(ch.approvers[1:4], key=lambda a: int(a.address, 16))
            now = lambda: max(int(time.time()), ch.now())  # noqa: E731
            g_own, g_rev, g_grp, g_un = (gateway_key(f"ly7-{x}") for x in ("own", "rev", "grp", "unassigned"))
            H = {x: manifest_hash({"ly7": x}) for x in ("o1", "o2", "o3", "r1", "g1", "g2", "unknown")}
            name = b"ly7-group".ljust(32, b"\0")
            ok = [R.register_own(ch.relayer, A[:2], g_own, 1, H["o1"], now() + TTL),
                  R.register_own(ch.relayer, A[:2], g_own, 2, H["o2"], now() + TTL),
                  R.register_own(ch.relayer, A[:2], g_rev, 1, H["r1"], now() + TTL),
                  R.revoke(ch.relayer, A[:2], H["r1"]),
                  R.register_group(ch.relayer, A[:2], name, 1, H["g1"], now() + TTL),
                  R.register_group(ch.relayer, A[:2], name, 2, H["g2"], now() + TTL),
                  R.assign(ch.relayer, A[:2], name, [g_grp]),
                  R.rotate(ch.relayer, A[:2], [b.address for b in B], 2),
                  R.register_own(ch.relayer, B[:2], g_own, 3, H["o3"], now() + TTL)]
            assert all(x["ok"] for x in ok), [x.get("revert") for x in ok]
            self.anchor = anchor_for_anvil(ch, R, ch.approvers[:3])
            self.queries = [("own_ok_epoch1", g_own, H["o3"], False), ("own_superseded_v2", g_own, H["o2"], False),
                            ("own_superseded_v1", g_own, H["o1"], False), ("own_unknown", g_own, H["unknown"], False),
                            ("revoked", g_rev, H["r1"], False), ("group_ok", g_grp, H["g2"], True),
                            ("group_superseded", g_grp, H["g1"], True), ("group_unassigned", g_un, H["g2"], True)]
            self.head = int(ch.w3.eth.block_number)
            self.honest, self.profile = {}, {}
        except Exception:
            self.node.stop()
            raise

    def reader(self, impl, group_mode):
        return reader_cls(impl)(self.anchor, self.node.url, mode="dev", confirmations=0,
                                future_tolerance_s=7 * 86400, group_mode=group_mode)

    @staticmethod
    def key(out):
        return (out["code"], out["version"], bytes(out["active_manifest"]).hex())

    def contract_at(self, q, block):
        _, g, m, gm = q
        now = max(int(time.time()), self.ch.now())
        v = self.R.c.functions.verify(g, m, now, gm).call(block_identifier=block)
        return (int(v[0]), int(v[3]), bytes(v[6]).hex())

    def prepare(self, impl):
        """honest answer + call profile per query (the profile fixes the call counts for `at` and the node pool)."""
        for qi, q in enumerate(self.queries):
            rd = self.reader(impl, q[3])
            lr = LyingRpc(rd.rpc)
            rd.rpc = lr
            out = rd.verify(q[1], q[2])
            pool, slots = [], []
            for m, p, r in lr.log:
                if m == "eth_getProof":
                    pool += r["accountProof"]
                    for x in r["storageProof"]:
                        pool += x["proof"]
                        slots.append(int(x["key"], 16))
            self.honest[(impl, qi)] = (self.key(out), out["block"])
            self.profile[(impl, qi)] = {"n": dict(lr.n), "pool": list(dict.fromkeys(pool)),
                                        "slots": list(dict.fromkeys(slots))}

    def run(self, impl, qi, ops):
        """-> dict(outcome in same|rejected|stale|violation|untyped, code, fired, detail)."""
        q = self.queries[qi]
        prof = self.profile[(impl, qi)]
        ops = [reduce_op(op, prof["n"]) for op in ops]
        rd = self.reader(impl, q[3])
        lr = LyingRpc(rd.rpc, ops, {"pool": prof["pool"], "slots": prof["slots"]})
        rd.rpc = lr
        want, _wblk = self.honest[(impl, qi)]
        res = {"query": q[0], "ops": ops, "fired": sorted(set(lr.fired))}
        try:
            out = rd.verify(q[1], q[2])
        except LC6.ReadError as ex:
            res.update(outcome="rejected", code=ex.code, detail=ex.detail[:160])
        except Exception as ex:  # noqa: BLE001
            res.update(outcome="untyped", code=type(ex).__name__, detail=str(ex)[:160])
        else:
            got = self.key(out)
            if got == want:
                res.update(outcome="same", code=None)
            elif out["block"] < self.head and got == self.contract_at(q, out["block"]):
                res.update(outcome="stale", code=None, detail=f"answer of genuine block {out['block']} < head "
                                                              f"{self.head}: {got}")
            else:
                res.update(outcome="violation", code=None, detail=f"got {got} at block {out['block']}, honest {want}")
        res["fired"] = sorted(set(lr.fired))
        return res

    def close(self):
        self.node.stop()


def reduce_op(op, counts):
    kind, at = op[0], op[1]
    if at == -1:
        return tuple(op)
    tgt = OPS[kind][0]
    n = max(1, counts.get(tgt, 1))
    return (kind, at % n) + tuple(op[2:])


# ============================================================================ (b) header part: synthetic clique chains
class HeaderEnv:
    SCEN = {"full": (106, 90), "tip": (130, 10)}      # (blocks, checkpoint): gap 15 -> linked; gap 119 -> tip sync

    def __init__(self, seed=7):
        self.S = sorted([Account.from_key(keccak(f"p4v7-ly-sealer-{seed}-{i}".encode())) for i in range(4)],
                        key=lambda a: int(a.address, 16))
        self.appr = [Account.from_key(keccak(f"p4v7-ly-appr-{seed}-{i}".encode())) for i in range(3)]
        self.stranger = Account.from_key(keccak(f"p4v7-ly-stranger-{seed}".encode()))
        self.t0 = T0_HEADERS
        self.chains, self.anchors, self.honest, self.profile = {}, {}, {}, {}
        for sc, (nb, ck) in self.SCEN.items():
            chain = make_chain(self.S, nb, self.t0, 100)
            self.chains[sc] = chain
            self.anchors[sc] = self.anchor_for(chain, ck)

    def anchor_for(self, chain, ck):
        """trust anchor (k approver signatures) naming the sealers and chain[ck] as checkpoint."""
        art = json.loads((Path(LC6.__file__).resolve().parent / "ModelRegistryV6.json").read_text())
        c = chain[ck]
        body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": 77, "registry": "0x" + "11" * 20,
                "code_keccak": art["runtime_code_keccak"], "sealers": [a.address for a in self.S],
                "approvers": [a.address for a in self.appr], "k": 2,
                "checkpoint": {"number": ck, "hash": c["hash"], "timestamp": int(c["timestamp"], 16)},
                "issued_at": 0}
        return LC6.make_anchor(body, self.appr[:2])

    def reader(self, impl, sc, ops=(), ctx=None):
        from attacks_v4 import FakeRpc
        rd = reader_cls(impl)(self.anchors[sc], "http://127.0.0.1:1", mode="clique", confirmations=2)
        rd.rpc = LyingRpc(FakeRpc(self.chains[sc]), ops, ctx)
        return rd

    def prepare(self, impl):
        with epoch_len(100):
            for sc in self.SCEN:
                rd = self.reader(impl, sc)
                T = rd.sync()
                self.honest[(impl, sc)] = (T.number, T.hash.hex())
                self.profile[(impl, sc)] = dict(rd.rpc.n)

    def run(self, impl, sc, ops):
        ops = [reduce_op(op, self.profile[(impl, sc)]) for op in ops]
        chain = self.chains[sc]
        rd = self.reader(impl, sc, ops, {"chain": chain, "S": self.S, "stranger": self.stranger})
        res = {"scenario": sc, "ops": ops}
        with epoch_len(100):
            try:
                T = rd.sync()
            except LC6.ReadError as ex:
                res.update(outcome="rejected", code=ex.code, detail=ex.detail[:160])
            except Exception as ex:  # noqa: BLE001
                res.update(outcome="untyped", code=type(ex).__name__, detail=str(ex)[:160])
            else:
                got, want = (T.number, T.hash.hex()), self.honest[(impl, sc)]
                if got == want:
                    res.update(outcome="same", code=None)
                elif T.number < want[0] and chain[T.number]["hash"] == "0x" + T.hash.hex():
                    res.update(outcome="stale", code=None, detail=f"genuine block {T.number} < {want[0]}")
                else:
                    res.update(outcome="violation", code=None, detail=f"accepted {got}, honest {want}")
        res["fired"] = sorted(set(rd.rpc.fired))
        return res


class epoch_len:
    """temporarily set lightclient_v4.EPOCH_LEN (the reader reads it at call time)."""

    def __init__(self, n):
        self.n = n

    def __enter__(self):
        self.old = LC6._L4.EPOCH_LEN
        LC6._L4.EPOCH_LEN = self.n

    def __exit__(self, *a):
        LC6._L4.EPOCH_LEN = self.old


# ============================================================================ driver
def tally(stats, res, ops):
    o = res["outcome"]
    stats["totals"][o] = stats["totals"].get(o, 0) + 1
    for k in sorted({op[0] for op in ops}):
        d = stats["per_operator"].setdefault(k, {"cases": 0, "fired": 0, "same": 0, "rejected": 0, "stale": 0,
                                                 "violation": 0, "untyped": 0, "codes": {}})
        d["cases"] += 1
        d["fired"] += any(ops[j][0] == k for j in res["fired"])
        d[o] += 1
        if res.get("code"):
            d["codes"][res["code"]] = d["codes"].get(res["code"], 0) + 1
    if res.get("code"):
        key = "reject_codes" if o == "rejected" else "untyped_types"
        stats[key][res["code"]] = stats[key].get(res["code"], 0) + 1
    if o == "violation":
        stats["violations"].append(res)
    if o == "untyped":
        stats["untyped"].append(res)
    if o == "stale":
        stats["stale"].append(res)


def new_stats():
    return {"totals": {}, "per_operator": {}, "reject_codes": {}, "untyped_types": {}, "violations": [],
            "untyped": [], "stale": []}


def main():
    from hypothesis import HealthCheck, Phase, given, seed, settings
    from hypothesis import strategies as st
    ap = argparse.ArgumentParser()
    ap.add_argument("--impl", default="v7", choices=["v6", "v7"])
    ap.add_argument("--seed", type=int, default=90)
    ap.add_argument("--cases", type=int, default=60)
    ap.add_argument("--cases-header", type=int, default=None)
    ap.add_argument("--part", default="both", choices=["both", "proof", "header"])
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    from frozen_v7 import code_hashes
    t0 = time.time()
    big = st.integers(0, 2 ** 31)
    out = {"what": "lying-RPC-node fuzzing of the ledger reader (fuzz_lyingnode_v7.py)", "impl": a.impl,
           "seed": a.seed, "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "host": socket.gethostname(),
           "python": sys.version.split()[0]}

    def strategy(kinds):
        op = st.tuples(st.sampled_from(kinds), big, big, big, big)
        return st.lists(op, min_size=1, max_size=2)

    if a.part in ("both", "proof"):
        if not os.environ.get("ANVIL"):
            raise SystemExit("set ANVIL=<anvil executable>")
        env = ProofEnv()
        stats = new_stats()
        try:
            env.prepare(a.impl)
            tp = time.time()

            @seed(a.seed)
            @settings(max_examples=a.cases, deadline=None, database=None, phases=[Phase.generate],
                      suppress_health_check=list(HealthCheck))
            @given(st.integers(0, len(env.queries) - 1), strategy(PROOF_KINDS))
            def prop(qi, ops):
                res = env.run(a.impl, qi, ops)
                tally(stats, res, res["ops"])

            prop()
            stats["seconds"] = round(time.time() - tp, 1)
            stats["cases"] = sum(stats["totals"].values())
            stats["queries"] = [q[0] for q in env.queries]
            stats["honest"] = {env.queries[qi][0]: v[0] for (im, qi), v in env.honest.items() if im == a.impl}
            stats["head"] = env.head
        finally:
            env.close()
        out["proof"] = stats
    if a.part in ("both", "header"):
        henv = HeaderEnv()
        henv.prepare(a.impl)
        stats = new_stats()
        th = time.time()
        scen = list(HeaderEnv.SCEN)

        @seed(a.seed)
        @settings(max_examples=a.cases_header or a.cases, deadline=None, database=None, phases=[Phase.generate],
                  suppress_health_check=list(HealthCheck))
        @given(st.sampled_from(scen), strategy(HEADER_KINDS))
        def hprop(sc, ops):
            res = henv.run(a.impl, sc, ops)
            tally(stats, res, res["ops"])

        hprop()
        stats["seconds"] = round(time.time() - th, 1)
        stats["cases"] = sum(stats["totals"].values())
        stats["honest"] = {sc: v for (im, sc), v in henv.honest.items() if im == a.impl}
        out["header"] = stats
    out["seconds"] = round(time.time() - t0, 1)
    out["code"] = code_hashes()
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=1, default=str))
    summ = {p: {"cases": out[p]["cases"], **out[p]["totals"], "violations": len(out[p]["violations"]),
                "untyped": len(out[p]["untyped"]), "untyped_types": out[p]["untyped_types"],
                "reject_codes": out[p]["reject_codes"], "seconds": out[p]["seconds"]}
            for p in ("proof", "header") if p in out}
    print(json.dumps({"impl": a.impl, "seed": a.seed, **summ}, indent=1), flush=True)


if __name__ == "__main__":
    main()
