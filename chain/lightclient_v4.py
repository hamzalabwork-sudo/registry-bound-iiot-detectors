"""Authenticated registry reads for ModelRegistryV4 (round-3 triage B1, B3, F2): the gateway trusts no RPC node and
no sealer for WHAT it may run - only for WHEN it learns about it.

ProofReaderV4.verify(gateway, manifest) recomputes ModelRegistryV4.verify() at block T = head - c from data the
gateway has checked (as v3: header hashes, parent links, clique seals against the PINNED sealer set, in-turn
difficulty, recency, epoch signer lists, eth_getProof Merkle-Patricia proofs of the registry account, its code hash and
the storage slots) and, new in v4:

  B1  approver signatures: an OK / SUSPECT / EXPIRED answer is accepted only if the active release record carries k
      valid EIP-712 signatures (stored in contract storage, proven with eth_getProof) of the approver set of the epoch
      it was signed in, and a staged release also k signatures of its activation; a gateway on a group track also
      needs k signatures of the assignment that lists it; a REVOKED answer is acted on only with k signatures of the
      revocation. The approver set is followed from the gateway's PINNED set (epoch 0) along the k-signed set records
      (rotation / suspension). A forged record (sealer collusion, here simulated by writing storage directly) ->
      ReadError(SIGNATURE_INVALID). Gateway-local floors (MAC-protected): highest version accepted, highest
      assignment id, highest epoch -> an older signed state is refused (ROLLBACK).
  B3  clock: now_eff = max(wall clock, highest sealed block time seen + monotonic time elapsed since it was seen);
      the persisted highest block time is the floor after a restart. Header timestamps must not decrease along the
      chain and must not lie more than future_tolerance_s ahead of now_eff (HEADER_TIME). Block age =
      now_eff - ts(T); the caller applies max_block_age_s (STALE).
      Resync beyond max_catchup: re-anchor at the latest clique epoch (checkpoint) header, which must be sealed by a
      pinned sealer and list exactly the pinned set, linked to the following floor(N/2)+1 headers by distinct pinned
      sealers, then verify a recency window at the head (as a bootstrap) - event RESYNC. A changed sealer set at the
      epoch header -> SIGNER_SET_CHANGED (needs re-provisioning; not automated).
  F2  proofs are fetched only when a NEW block is confirmed (otherwise the last verified answer for block T is reused,
      one eth_blockNumber call per read); one persistent HTTP(S) keep-alive connection, optionally through a CONNECT
      proxy (the harness's socket-level byte counter); seal and signature recovery time is measured.
Persisted state is MAC-protected (HMAC-SHA256 under the supervisor key; NOT sealed to a platform: no TPM, no
rollback protection by itself - the gateway never serves from it at a cold start, see gateway_v4).
mode="dev" (anvil, no seals): seal checks are skipped; hashes, linkage, timestamps, proofs and SIGNATURES are checked.
"""
import hashlib
import hmac
import http.client
import json
import os
import threading
import time
import urllib.parse
from pathlib import Path

import rlp
from eth_abi import encode as abi_encode
from eth_keys import keys as ek
from eth_utils import keccak, to_checksum_address

HERE = Path(__file__).resolve().parent
ART = HERE / "ModelRegistryV4.json"
EMPTY_TRIE = keccak(rlp.encode(b""))
EPOCH_LEN = 30_000
K_RELEASE, K_ACTIVATE, K_REVOKE, K_ROTATE, K_SUSPEND, K_ASSIGN = 1, 2, 3, 5, 7, 8
ZERO_ADDR = "0x" + "00" * 20


def addr_key(a):
    """Clique orders sealers by address BYTES; checksummed strings (mixed case) sort differently (freeze 4 fix)."""
    return int(a, 16)


class ReadError(RuntimeError):
    """code: HEADER_INVALID | HEADER_TIME | SEAL_INVALID | SIGNER_UNKNOWN | SIGNER_SET_CHANGED | RECENCY | FORK |
    PROOF_INVALID | CODE_MISMATCH | CHAIN_ID | SIGNATURE_INVALID | ROLLBACK | UNREACHABLE"""

    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


# ============================================================================ MAC-protected state
class MacState:
    """JSON file + HMAC-SHA256 under the supervisor key. `status` after load: ok | missing | forged. Integrity only:
    an older authentic file can be restored (no freshness) - the gateway therefore never starts serving from it."""

    def __init__(self, path, key: bytes, label):
        self.path, self.key, self.label = Path(path), key, label
        self.status, self.data = "missing", {}
        self._lock = threading.Lock()
        if self.path.exists():
            try:
                doc = json.loads(self.path.read_text())
                body = json.dumps(doc["body"], sort_keys=True, separators=(",", ":")).encode()
                ok = hmac.compare_digest(doc["mac"], hmac.new(key, label.encode() + b"\0" + body, "sha256").hexdigest())
                self.status = "ok" if ok else "forged"
                if ok:
                    self.data = doc["body"]
            except Exception:  # noqa: BLE001
                self.status = "forged"

    def save(self, data):
        with self._lock:
            self.data = dict(data)
            body = json.dumps(self.data, sort_keys=True, separators=(",", ":")).encode()
            mac = hmac.new(self.key, self.label.encode() + b"\0" + body, "sha256").hexdigest()
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"body": self.data, "mac": mac}))
            os.replace(tmp, self.path)


# ============================================================================ JSON-RPC: one keep-alive connection
class Rpc:
    """Persistent HTTP/1.1 connection (TLS handshake once, not per request). proxy="host:port": HTTP CONNECT tunnel
    (used by the harness to count every byte on the socket, TLS records and HTTP headers included)."""

    def __init__(self, url, timeout=10.0, proxy=None):
        self.url, self.timeout, self.proxy = url, timeout, proxy
        u = urllib.parse.urlsplit(url)
        self.https = u.scheme == "https"
        self.host, self.port = u.hostname, u.port or (443 if self.https else 80)
        self.path = u.path or "/"
        self.bytes_out = self.bytes_in = self.calls = self.connects = 0
        self._lock = threading.Lock()
        self._conn = None
        self._ctx = None
        if self.https:
            import ssl

            import truststore
            self._ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    def _connect(self):
        if self.proxy:
            ph, pp = self.proxy.split(":")
            c = (http.client.HTTPSConnection(ph, int(pp), timeout=self.timeout, context=self._ctx) if self.https
                 else http.client.HTTPConnection(ph, int(pp), timeout=self.timeout))
            c.set_tunnel(self.host, self.port)
        else:
            c = (http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self._ctx)
                 if self.https else http.client.HTTPConnection(self.host, self.port, timeout=self.timeout))
        self.connects += 1
        return c

    def _post(self, body):
        data = json.dumps(body).encode()
        with self._lock:
            for attempt in range(2):
                try:
                    if self._conn is None:
                        self._conn = self._connect()
                    self._conn.request("POST", self.path, body=data, headers={"Content-Type": "application/json"})
                    resp = self._conn.getresponse()
                    out = resp.read()
                    if resp.status != 200:
                        raise OSError(f"HTTP {resp.status}")
                    break
                except Exception as ex:  # noqa: BLE001
                    try:
                        self._conn.close()
                    except Exception:  # noqa: BLE001
                        pass
                    self._conn = None
                    if attempt == 1:
                        raise ReadError("UNREACHABLE", f"{type(ex).__name__}: {str(ex)[:80]}") from None
            self.bytes_out += len(data)
            self.bytes_in += len(out)
            self.calls += 1
        return json.loads(out)

    def call(self, method, params):
        r = self._post({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        if "error" in r:
            raise ReadError("UNREACHABLE", f"{method}: {str(r['error'])[:100]}")
        return r["result"]

    def batch(self, calls):
        if not calls:
            return []
        out = self._post([{"jsonrpc": "2.0", "id": i, "method": m, "params": p} for i, (m, p) in enumerate(calls)])
        if not isinstance(out, list):
            raise ReadError("UNREACHABLE", f"batch not supported: {str(out)[:80]}")
        res = {o["id"]: o for o in out}
        vals = []
        for i in range(len(calls)):
            o = res.get(i)
            if o is None or "error" in o:
                raise ReadError("UNREACHABLE", f"batch item {i}: {str(o)[:80]}")
            vals.append(o["result"])
        return vals

    def close(self):
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:  # noqa: BLE001
                    pass
                self._conn = None


# ============================================================================ headers
def _b(h):
    return bytes.fromhex(h[2:]) if h else b""


def _i(h):
    return int(h, 16)


OPTIONAL = (("baseFeePerGas", "i"), ("withdrawalsRoot", "b"), ("blobGasUsed", "i"), ("excessBlobGas", "i"),
            ("parentBeaconBlockRoot", "b"), ("requestsHash", "b"))
STATS = {"seal_recoveries": 0, "seal_s": 0.0, "sig_recoveries": 0, "sig_s": 0.0}


def header_fields(blk, strip_seal=False):
    extra = _b(blk["extraData"])
    if strip_seal:
        extra = extra[:-65]
    f = [_b(blk["parentHash"]), _b(blk["sha3Uncles"]), _b(blk["miner"]), _b(blk["stateRoot"]),
         _b(blk["transactionsRoot"]), _b(blk["receiptsRoot"]), _b(blk["logsBloom"]), _i(blk["difficulty"]),
         _i(blk["number"]), _i(blk["gasLimit"]), _i(blk["gasUsed"]), _i(blk["timestamp"]), extra,
         _b(blk["mixHash"]), _b(blk["nonce"])]
    for k, kind in OPTIONAL:
        if blk.get(k) is not None:
            f.append(_i(blk[k]) if kind == "i" else _b(blk[k]))
    return f


class Header:
    __slots__ = ("number", "hash", "parent", "state_root", "ts", "difficulty", "extra", "signer", "raw")

    def __init__(self, blk, clique):
        self.raw = blk
        self.number, self.ts, self.difficulty = _i(blk["number"]), _i(blk["timestamp"]), _i(blk["difficulty"])
        self.parent, self.state_root, self.extra = _b(blk["parentHash"]), _b(blk["stateRoot"]), _b(blk["extraData"])
        h = keccak(rlp.encode(header_fields(blk)))
        if h != _b(blk["hash"]):
            raise ReadError("HEADER_INVALID", f"block {self.number}: hash does not match its fields")
        self.hash = h
        self.signer = None
        if clique:
            if len(self.extra) < 97:
                raise ReadError("SEAL_INVALID", f"block {self.number}: no seal")
            seal = self.extra[-65:]
            v = seal[64] - 27 if seal[64] >= 27 else seal[64]
            if v not in (0, 1):
                raise ReadError("SEAL_INVALID", f"block {self.number}: v={seal[64]}")
            t0 = time.perf_counter()
            try:
                sig = ek.Signature(seal[:64] + bytes([v]))
                self.signer = sig.recover_public_key_from_msg_hash(
                    keccak(rlp.encode(header_fields(blk, strip_seal=True)))).to_checksum_address()
            except Exception as ex:  # noqa: BLE001
                raise ReadError("SEAL_INVALID", f"block {self.number}: {type(ex).__name__}") from None
            finally:
                STATS["seal_recoveries"] += 1
                STATS["seal_s"] += time.perf_counter() - t0

    def signer_list(self):
        lst = self.extra[32:-65]
        return sorted((to_checksum_address(lst[i:i + 20]) for i in range(0, len(lst), 20)), key=addr_key)


# ============================================================================ Merkle-Patricia proofs
def _nibbles(b):
    out = []
    for x in b:
        out += [x >> 4, x & 15]
    return out


def _hp(path):
    n = _nibbles(path)
    flag = n[0]
    leaf = flag >= 2
    return (n[1:] if flag % 2 == 1 else n[2:]), leaf


def mpt_get(root, key, proof):
    """Value stored under keccak(key) in the trie with `root`, using only proof nodes whose hash is checked; None
    for a proven absence. Raises ReadError(PROOF_INVALID) on any inconsistency."""
    nodes = {keccak(n): n for n in proof}
    path = _nibbles(keccak(key))
    want, i = root, 0
    if root == EMPTY_TRIE:
        return None
    for _ in range(200):
        if isinstance(want, (bytes, bytearray)):
            if len(want) != 32 or want not in nodes:
                raise ReadError("PROOF_INVALID", "missing or unreferenced node")
            node = rlp.decode(nodes[want])
        else:
            node = want
        if len(node) == 17:
            if i == len(path):
                return node[16] or None
            child = node[path[i]]
            i += 1
            if child == b"":
                return None
            want = child
        elif len(node) == 2:
            seg, leaf = _hp(node[0])
            if leaf:
                return node[1] if path[i:] == seg else None
            if path[i:i + len(seg)] != seg:
                return None
            i += len(seg)
            want = node[1]
        else:
            raise ReadError("PROOF_INVALID", f"node with {len(node)} items")
    raise ReadError("PROOF_INVALID", "proof too deep")


# ============================================================================ EIP-712 (gateway side; same as the contract)
DOMAIN_TH = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
ACTION_TH = keccak(text="Action(uint8 kind,bytes32 payloadHash,uint64 epoch,uint64 deadline,uint256 nonce)")


def action_digest(chain_id, address, kind, payload_hash, epoch, deadline, nonce):
    dom = keccak(abi_encode(["bytes32", "bytes32", "bytes32", "uint256", "address"],
                            [DOMAIN_TH, keccak(text="ModelRegistry"), keccak(text="4"), int(chain_id), address]))
    s = keccak(abi_encode(["bytes32", "uint8", "bytes32", "uint64", "uint64", "uint256"],
                          [ACTION_TH, kind, payload_hash, epoch, deadline, nonce]))
    return keccak(b"\x19\x01" + dom + s)


def recover_words(digest, words):
    """Signer addresses of EIP-2098 compact signature words [r0, vs0, r1, vs1, ...] (None for an invalid one)."""
    out = []
    t0 = time.perf_counter()
    for i in range(0, len(words) - 1, 2):
        r, vs = int.from_bytes(words[i], "big"), int.from_bytes(words[i + 1], "big")
        v, s = vs >> 255, vs & ((1 << 255) - 1)
        try:
            out.append(ek.Signature(vrs=(v, r, s)).recover_public_key_from_msg_hash(digest).to_checksum_address())
        except Exception:  # noqa: BLE001
            out.append(None)
        STATS["sig_recoveries"] += 1
    STATS["sig_s"] += time.perf_counter() - t0
    return out


def quorum_ok(signers, approvers, k):
    good = {s for s in signers if s is not None and s in approvers}
    return len(good) >= k and len(good) == len([s for s in signers if s is not None]) and None not in signers


# ============================================================================ V4 storage layout
class LayoutV4:
    def __init__(self, art=None):
        a = json.loads(Path(art or ART).read_text())
        lay = a["storage_layout"]
        self.base = {s["label"]: (int(s["slot"]), s["offset"], s["type"]) for s in lay["storage"]}
        self.types = lay["types"]
        self.code_keccak = bytes.fromhex(a["runtime_code_keccak"][2:])

        def members(name):
            t = next(k for k in self.types if k.startswith(f"t_struct({name})"))
            return {m["label"]: (int(m["slot"]), m["offset"], int(self.types[m["type"]]["numberOfBytes"]))
                    for m in self.types[t]["members"]}
        self.rel, self.auth, self.rev = members("Release"), members("Auth"), members("Revocation")
        self.asg, self.set = members("Assignment"), members("SetRecord")

    @staticmethod
    def _pad(x):
        if isinstance(x, int):
            return x.to_bytes(32, "big")
        return bytes(x).rjust(32, b"\0")

    def mslot(self, label, *keys):
        s = self.base[label][0]
        for k in keys:
            s = int.from_bytes(keccak(self._pad(k) + self._pad(s)), "big")
        return s

    @staticmethod
    def arr(slot, i):
        return int.from_bytes(keccak(slot.to_bytes(32, "big")), "big") + i

    @staticmethod
    def field(word, off, nb):
        return (word >> (8 * off)) & ((1 << (8 * nb)) - 1)

    def word0(self, label, w):
        _, off, t = self.base[label]
        return self.field(w, off, int(self.types[t]["numberOfBytes"]))


# ============================================================================ the reader
class ProofReaderV4:
    backend = "evm-proof-v4"

    def __init__(self, address, url, chain_id, approvers, k, mode="clique", signers=None, confirmations=2,
                 state=None, timeout=10.0, max_catchup=5000, art=None, future_tolerance_s=15.0, proxy=None,
                 check_signatures=True):
        self.address = to_checksum_address(address)
        self.rpc = Rpc(url, timeout, proxy)
        self.chain_id, self.mode, self.c = chain_id, mode, confirmations
        self.signers = sorted((to_checksum_address(s) for s in (signers or [])), key=addr_key)   # clique order
        if mode == "clique" and len(self.signers) == 0:
            raise ValueError("clique mode needs the pinned signer set")
        self.L = LayoutV4(art)
        self.state = state
        self.max_catchup, self.future_tol = max_catchup, future_tolerance_s
        self.check_signatures = check_signatures
        self._lock = threading.Lock()
        self.reads = self.proof_rounds = self.cached_answers = self.lag_retries = self.resyncs = 0
        self.events = []
        self.reorgs = 0
        self.ckpt = None
        self.recent = []
        self.max_block = self.max_block_ts = 0
        self._mono_at_max = None
        # gateway-local floors and verified approver sets (epoch -> [k, sorted approvers]); epoch 0 = the pin
        self.sets = {0: [int(k), sorted(to_checksum_address(a) for a in approvers)]}
        self.floor_version, self.floor_assignment, self.floor_epoch = 0, 0, 0
        self.verified = {}                     # record fingerprint -> True (signatures already checked)
        self.last = None                       # (T number, key) -> answer (fetch proofs only on a new block)
        self.state_status = "none"
        if state is not None:
            self.state_status = state.status
            d = state.data
            if state.status == "ok" and d.get("address") == self.address:
                if d.get("ckpt_number") is not None:
                    self.ckpt = (d["ckpt_number"], bytes.fromhex(d["ckpt_hash"]))
                self.recent = d.get("recent", [])
                self.max_block, self.max_block_ts = d.get("max_block", 0), d.get("max_block_ts", 0)
                for e, v in d.get("sets", {}).items():
                    self.sets[int(e)] = v
                self.floor_version = d.get("floor_version", 0)
                self.floor_assignment = d.get("floor_assignment", 0)
                self.floor_epoch = d.get("floor_epoch", 0)
        self._chain_checked = False

    # ------------------------------------------------------------------ clock (B3)
    def now(self):
        """max(wall clock, highest sealed block time seen + monotonic time since it was seen)."""
        wall = time.time()
        if self._mono_at_max is None:
            return max(wall, float(self.max_block_ts))
        return max(wall, self.max_block_ts + (time.monotonic() - self._mono_at_max))

    # ------------------------------------------------------------------ persistence
    def _persist(self):
        if self.state is None:
            return
        self.state.save({"address": self.address,
                         "ckpt_number": self.ckpt[0] if self.ckpt else None,
                         "ckpt_hash": self.ckpt[1].hex() if self.ckpt else None,
                         "recent": self.recent, "max_block": self.max_block, "max_block_ts": self.max_block_ts,
                         "sets": {str(e): v for e, v in self.sets.items()}, "floor_version": self.floor_version,
                         "floor_assignment": self.floor_assignment, "floor_epoch": self.floor_epoch})

    # ------------------------------------------------------------------ headers
    def _check_signer(self, h, recent):
        if self.mode != "clique":
            return recent
        n = len(self.signers)
        if h.signer not in self.signers:
            raise ReadError("SIGNER_UNKNOWN", f"block {h.number} sealed by {h.signer}")
        in_turn = self.signers.index(h.signer) == h.number % n
        if h.difficulty != (2 if in_turn else 1):
            raise ReadError("SEAL_INVALID", f"block {h.number}: difficulty {h.difficulty}, in_turn={in_turn}")
        lim = n // 2
        if h.signer in recent[-lim:]:
            raise ReadError("RECENCY", f"block {h.number}: {h.signer} sealed again within {lim + 1} blocks")
        if h.number % EPOCH_LEN == 0 and h.signer_list() != self.signers:
            raise ReadError("SIGNER_SET_CHANGED", f"epoch block {h.number} lists another signer set")
        return (recent + [h.signer])[-lim:]

    def _check_times(self, hs, prev_ts):
        lim = self.now() + self.future_tol
        for h in hs:
            if h.ts < prev_ts:
                raise ReadError("HEADER_TIME", f"block {h.number}: timestamp {h.ts} < parent {prev_ts}")
            if h.ts > lim:
                raise ReadError("HEADER_TIME", f"block {h.number}: timestamp {h.ts} more than "
                                                f"{self.future_tol:.0f} s in the future")
            prev_ts = h.ts

    def _headers(self, lo, hi):
        out = []
        for a in range(lo, hi + 1, 200):
            b = min(hi, a + 199)
            for attempt in range(7):
                blks = self.rpc.batch([("eth_getBlockByNumber", [hex(n), False]) for n in range(a, b + 1)])
                if all(blk is not None for blk in blks):
                    break
                self.lag_retries += 1
                time.sleep(0.5)
            else:
                raise ReadError("UNREACHABLE", "header missing on the serving node (lagging node)")
            for blk in blks:
                out.append(Header(blk, self.mode == "clique"))
        return out

    def _window(self, head):
        """Verify the last c + floor(N/2) + 1 headers (linkage, seals, recency, times); return confirmed T."""
        lo = max(0, head - self.c - max(1, len(self.signers) // 2))
        hs = self._headers(lo, head)
        for x, y in zip(hs, hs[1:]):
            if y.parent != x.hash or y.number != x.number + 1:
                raise ReadError("FORK", f"headers {x.number}->{y.number} not linked")
        self._check_times(hs, 0)
        recent = []
        for h in hs:
            recent = self._check_signer(h, recent)
        conf = [h for h in hs if h.number <= head - self.c]
        if not conf:
            raise ReadError("HEADER_INVALID", "chain shorter than the confirmation depth")
        T = conf[-1]
        if T.number < self.max_block or T.ts < self.max_block_ts:
            raise ReadError("FORK", f"confirmed block {T.number} below the highest block seen ({self.max_block})")
        self.recent = [h.signer for h in hs if h.number <= T.number][-(len(self.signers) // 2):] \
            if self.mode == "clique" else []
        self.ckpt = (T.number, T.hash)
        self._accept(T)
        return T

    def _reanchor(self, head):
        """Gap beyond max_catchup: re-anchor at the latest epoch checkpoint header (pinned signer list, sealed by a
        pinned sealer, followed by headers of distinct pinned sealers), then verify a window at the head."""
        e = head - head % EPOCH_LEN
        w = max(1, len(self.signers) // 2) + 1
        if self.mode == "clique" and e > 0 and e + w <= head:
            hs = self._headers(e, e + w)
            for x, y in zip(hs, hs[1:]):
                if y.parent != x.hash:
                    raise ReadError("FORK", "epoch checkpoint headers not linked")
            if hs[0].signer_list() != self.signers:
                raise ReadError("SIGNER_SET_CHANGED", f"epoch block {e} lists another signer set (re-provision)")
            recent = []
            for h in hs:
                recent = self._check_signer(h, recent)
            self._check_times(hs, 0)
        self.resyncs += 1
        self.events.append(("RESYNC", f"gap {head - (self.ckpt[0] if self.ckpt else 0)} > {self.max_catchup}; "
                                      f"re-anchored at epoch block {e}", time.time()))
        return self._window(head)

    def sync(self):
        if not self._chain_checked:
            cid = int(self.rpc.call("eth_chainId", []), 16)
            if cid != self.chain_id:
                raise ReadError("CHAIN_ID", f"{cid} != {self.chain_id}")
            self._chain_checked = True
        head = int(self.rpc.call("eth_blockNumber", []), 16)
        if self.ckpt is None:
            return self._window(head)
        n0, h0 = self.ckpt
        if head < n0:
            raise ReadError("FORK", f"head {head} below the confirmed checkpoint {n0} (frozen or rolled-back node)")
        if head - n0 > self.max_catchup:
            return self._reanchor(head)
        T0 = self.last[2] if self.last and self.last[0] == n0 else None
        if head - self.c <= n0 and T0 is not None:
            return T0                                     # nothing newly confirmed: no header fetch beyond the head
        hs = self._headers(n0 + 1, head) if head > n0 else []
        prev, recent = h0, list(self.recent)
        for h in hs:
            if h.parent != prev:
                self.reorgs += 1
                raise ReadError("FORK", f"block {h.number} does not extend the confirmed chain")
            recent = self._check_signer(h, recent)
            prev = h.hash
        self._check_times(hs, self.max_block_ts if self.max_block == n0 else 0)
        conf = [h for h in hs if h.number <= head - self.c]
        if conf:
            T = conf[-1]
            lim = max(1, len(self.signers) // 2)
            self.recent = (list(self.recent) + [h.signer for h in conf])[-lim:] if self.mode == "clique" else []
            self.ckpt = (T.number, T.hash)
            self._accept(T)
            return T
        return T0 if T0 is not None else self._header_at(n0, h0)

    def _header_at(self, n, h):
        blk = self.rpc.call("eth_getBlockByNumber", [hex(n), False])
        H = Header(blk, self.mode == "clique")
        if H.hash != h:
            raise ReadError("FORK", f"checkpoint {n} changed")
        return H

    def _accept(self, T):
        if T.number >= self.max_block:
            self.max_block, self.max_block_ts = T.number, T.ts
            self._mono_at_max = time.monotonic()
        self._persist()

    # ------------------------------------------------------------------ proofs
    def _prove(self, T, slots):
        slots = list(dict.fromkeys(slots))
        for attempt in range(7):
            try:
                r = self.rpc.call("eth_getProof", [self.address, ["0x" + s.to_bytes(32, "big").hex() for s in slots],
                                                   hex(T.number)])
                break
            except ReadError:
                if attempt == 6:
                    raise
                self.lag_retries += 1
                time.sleep(0.5)
        self.proof_rounds += 1
        acc = mpt_get(T.state_root, bytes.fromhex(self.address[2:]), [_b(x) for x in r["accountProof"]])
        if acc is None:
            raise ReadError("CODE_MISMATCH", "no account at the registry address")
        _nonce, _bal, sroot, chash = rlp.decode(acc)
        if chash != self.L.code_keccak:
            raise ReadError("CODE_MISMATCH", "account code is not ModelRegistryV4")
        got = {}
        sp = {int(x["key"], 16): x for x in r["storageProof"]}
        for s in slots:
            x = sp.get(s)
            if x is None:
                raise ReadError("PROOF_INVALID", f"slot {s:#x} missing")
            v = mpt_get(sroot, s.to_bytes(32, "big"), [_b(p) for p in x["proof"]])
            got[s] = int.from_bytes(rlp.decode(v), "big") if v is not None else 0
        return got

    def _auth_at(self, T, base):
        """Prove an Auth struct at slot `base` -> (epoch, deadline, nonce, words)."""
        A = self.L.auth
        s_ed, s_n, s_sig = base + A["epoch"][0], base + A["nonce"][0], base + A["sigs"][0]
        v = self._prove(T, [s_ed, s_n, s_sig])
        nw = v[s_sig]
        if nw > 64:
            raise ReadError("SIGNATURE_INVALID", f"{nw} signature words")
        ws = self._prove(T, [self.L.arr(s_sig, i) for i in range(nw)]) if nw else {}
        words = [ws[self.L.arr(s_sig, i)].to_bytes(32, "big") for i in range(nw)]
        ep = self.L.field(v[s_ed], A["epoch"][1], 8)
        dl = self.L.field(v[s_ed], A["deadline"][1], 8)
        return ep, dl, v[s_n], words

    def _check_auth(self, T, base, kind, payload_hash, what):
        ep, dl, nonce, words = self._auth_at(T, base)
        k, appr = self._set(T, ep)
        d = action_digest(self.chain_id, self.address, kind, payload_hash, ep, dl, nonce)
        signers = recover_words(d, words)
        if not quorum_ok(signers, appr, k):
            raise ReadError("SIGNATURE_INVALID", f"{what}: {sum(s in appr for s in signers if s)} valid "
                                                 f"signature(s) of epoch-{ep} approvers, {k} needed")
        return ep

    def _set(self, T, e):
        if e not in self.sets:
            raise ReadError("SIGNATURE_INVALID", f"approver set of epoch {e} not verified")
        return self.sets[e][0], set(self.sets[e][1])

    def _follow_sets(self, T, epoch):
        """Verify the approver-set records from the highest verified epoch up to `epoch` (each signed by k of the
        previous set)."""
        if epoch < self.floor_epoch:
            raise ReadError("ROLLBACK", f"registry epoch {epoch} < {self.floor_epoch} already seen")
        S = self.L.set
        e0 = max(self.sets)
        for e in range(e0 + 1, epoch + 1):
            base = self.L.mslot("approverSets", e)
            s0, s1, s2 = base + S["k"][0], base + S["replacement"][0], base + S["approvers"][0]
            v = self._prove(T, [s0, s1, s2])
            k = self.L.field(v[s0], S["k"][1], 1)
            kind = self.L.field(v[s0], S["kind"][1], 1)
            susp = to_checksum_address(self.L.field(v[s0], S["suspended"][1], 20).to_bytes(20, "big"))
            repl = to_checksum_address(v[s1].to_bytes(32, "big")[-20:])
            na = v[s2]
            if na > 32 or k < 2 or k > na:
                raise ReadError("SIGNATURE_INVALID", f"approver set {e}: k={k} n={na}")
            av = self._prove(T, [self.L.arr(s2, i) for i in range(na)])
            appr = [to_checksum_address(av[self.L.arr(s2, i)].to_bytes(32, "big")[-20:]) for i in range(na)]
            pk, prev = self.sets[e - 1][0], set(self.sets[e - 1][1])
            if kind == 1:
                ph = keccak(abi_encode(["address[]", "uint8"], [appr, k]))
                kk = K_ROTATE
            elif kind == 2:
                want = (prev - {susp}) | ({repl} if repl != to_checksum_address(ZERO_ADDR) else set())
                if set(appr) != want or k != pk:
                    raise ReadError("SIGNATURE_INVALID", f"suspension record {e} does not match the previous set")
                ph = keccak(abi_encode(["address", "address"], [susp, repl]))
                kk = K_SUSPEND
            else:
                raise ReadError("SIGNATURE_INVALID", f"approver set {e}: kind {kind}")
            ep, dl, nonce, words = self._auth_at(T, base + S["auth"][0])
            if ep != e - 1:
                raise ReadError("SIGNATURE_INVALID", f"approver set {e} signed in epoch {ep}")
            signers = recover_words(action_digest(self.chain_id, self.address, kk, ph, ep, dl, nonce), words)
            if kind == 2 and susp in signers:
                raise ReadError("SIGNATURE_INVALID", "suspended key signed its own suspension")
            if not quorum_ok(signers, prev, pk):
                raise ReadError("SIGNATURE_INVALID", f"approver set {e} lacks {pk} signatures of set {e - 1}")
            self.sets[e] = [k, sorted(appr)]
        self.floor_epoch = max(self.floor_epoch, epoch)

    # ------------------------------------------------------------------ verify
    def verify(self, gateway: bytes, manifest_hash: bytes, now_ts=None):
        with self._lock:
            self.reads += 1
            try:
                T = self.sync()
                key = (bytes(gateway), bytes(manifest_hash))
                if self.last and self.last[0] == T.number and self.last[1] == key:
                    self.cached_answers += 1
                    out = dict(self.last[3])
                else:
                    out = self._verify_at(T, gateway, manifest_hash)
                    self.last = (T.number, key, T, dict(out))
                    self._persist()
                out["now_eff"] = self.now()
                tnow = max(int(out["now_eff"]), T.ts)
                c = out["code_static"]
                if c == 0 and tnow >= out["expires_at"]:
                    c = 3
                elif c == 0 and out["suspect_until"] > tnow:
                    c = 8
                out["code"] = c
                return out
            except ReadError as ex:
                self.events.append((ex.code, ex.detail[:160], time.time()))
                raise

    def _verify_at(self, T, gw, mh):
        L, R = self.L, self.L.rel
        gw, mh = bytes(gw), bytes(mh)
        base_w = 0
        s_track, s_asg, s_floor = L.mslot("trackOf", gw), L.mslot("assignmentOf", gw), L.mslot("gwFloor", gw)
        s_rev = L.mslot("revokedManifest", mh)
        v = self._prove(T, [base_w, s_track, s_asg, s_floor, s_rev])
        epoch = L.word0("epoch", v[base_w])
        if self.check_signatures:
            self._follow_sets(T, epoch)
        track = v[s_track].to_bytes(32, "big") if v[s_track] else gw
        aid_x = v[s_asg]
        s_act, s_rof = L.mslot("activeRelease", track), L.mslot("releaseOf", track, mh)
        v2 = self._prove(T, [s_act, s_rof])
        aid = v2[s_act]
        out = {"track": track, "active_id": aid, "epoch": epoch, "block": T.number, "block_ts": T.ts, "id": 0,
               "version": 0, "expires_at": 0, "suspect_until": 0, "active_manifest": b"\0" * 32, "active_version": 0,
               "auth": {"signer": T.signer, "confirmations": self.c, "signatures_checked": self.check_signatures}}
        rec = None
        if aid:
            rb = L.mslot("releases", aid)
            slots = [rb + R["track"][0], rb + R["manifestHash"][0], rb + R["version"][0], rb + R["status"][0],
                     L.mslot("suspectUntil", aid)]
            rv = self._prove(T, slots)
            rec = {"track": rv[slots[0]].to_bytes(32, "big"), "mh": rv[slots[1]].to_bytes(32, "big"),
                   "version": L.field(rv[slots[2]], R["version"][1], 8),
                   "expires": L.field(rv[slots[2]], R["expiresAt"][1], 8),
                   "status": L.field(rv[slots[3]], R["status"][1], 1),
                   "activate_now": L.field(rv[slots[3]], R["activateNow"][1], 1), "base": rb,
                   "suspect": rv[slots[4]]}
            out["active_manifest"], out["active_version"] = rec["mh"], rec["version"]
        rid = aid if (rec is not None and rec["mh"] == mh) else v2[s_rof]
        out["id"] = rid
        if rid and rid == aid:
            out["version"], out["expires_at"], out["suspect_until"] = rec["version"], rec["expires"], rec["suspect"]
        elif rid:                                   # a non-active record (NOT_ACTIVE): report its fields as verify()
            rb = L.mslot("releases", rid)
            sv, ss = rb + R["version"][0], L.mslot("suspectUntil", rid)
            xv = self._prove(T, [sv, ss])
            out["version"], out["expires_at"] = L.field(xv[sv], R["version"][1], 8), L.field(xv[sv], R["expiresAt"][1], 8)
            out["suspect_until"] = xv[ss]
        if v[s_rev]:
            code = 4
        elif rid == 0:
            code = 1 if aid == 0 else 2
        elif rid != aid:
            code = 5
        elif rec["version"] < L.field(v[s_floor], 0, 8):
            code = 9
        else:
            code = 0                       # time-dependent part (EXPIRED / SUSPECT) applied by verify()
        out["code_static"] = code
        if not self.check_signatures:
            return out
        # ------------------------------------------------ B1: the gateway checks the approvals itself
        if code == 4:
            self._check_revocation(T, mh)
        if code == 0:
            if rec["track"] != track or rec["status"] != 2:
                raise ReadError("SIGNATURE_INVALID", "active record inconsistent with its track / status")
            if v[s_track]:
                self._check_assignment(T, gw, track, aid_x)
            self._check_release(T, aid, rec)
            if rec["version"] < self.floor_version:
                raise ReadError("ROLLBACK", f"version {rec['version']} < {self.floor_version} accepted before")
            self.floor_version = max(self.floor_version, rec["version"])
        return out

    def _check_release(self, T, rid, rec):
        fp = ("rel", rid, rec["track"], rec["mh"], rec["version"], rec["expires"], rec["activate_now"])
        if fp in self.verified:
            return
        R = self.L.rel
        ph = keccak(abi_encode(["bytes32", "uint64", "bytes32", "uint64", "bool"],
                               [rec["track"], rec["version"], rec["mh"], rec["expires"], bool(rec["activate_now"])]))
        self._check_auth(T, rec["base"] + R["rel"][0], K_RELEASE, ph, f"release {rid}")
        if not rec["activate_now"]:
            pa = keccak(abi_encode(["bytes32", "bytes32", "uint64"], [rec["track"], rec["mh"], rec["version"]]))
            self._check_auth(T, rec["base"] + R["act"][0], K_ACTIVATE, pa, f"activation of release {rid}")
        self.verified[fp] = True

    def _check_revocation(self, T, mh):
        fp = ("rev", mh)
        if fp in self.verified:
            return
        base = self.L.mslot("revocations", mh)
        s_reason = base + self.L.rev["reason"][0]
        reason = self._prove(T, [s_reason])[s_reason].to_bytes(32, "big")
        ph = keccak(abi_encode(["bytes32", "bytes32"], [mh, reason]))
        self._check_auth(T, base + self.L.rev["auth"][0], K_REVOKE, ph, "revocation")
        self.verified[fp] = True

    def _check_assignment(self, T, gw, track, aid_x):
        if aid_x < self.floor_assignment:
            raise ReadError("ROLLBACK", f"assignment {aid_x} older than {self.floor_assignment} seen before")
        fp = ("asg", aid_x, track)
        if fp not in self.verified:
            A = self.L.asg
            base = self.L.mslot("assignments", aid_x)
            s_t, s_g = base + A["track"][0], base + A["gateways"][0]
            v = self._prove(T, [s_t, s_g])
            if v[s_t].to_bytes(32, "big") != track or v[s_g] > 256:
                raise ReadError("SIGNATURE_INVALID", "assignment record does not match trackOf")
            gv = self._prove(T, [self.L.arr(s_g, i) for i in range(v[s_g])])
            gws = [gv[self.L.arr(s_g, i)].to_bytes(32, "big") for i in range(v[s_g])]
            if bytes(gw) not in gws:
                raise ReadError("SIGNATURE_INVALID", "gateway not listed in its signed assignment")
            ph = keccak(abi_encode(["bytes32", "bytes32"], [track, keccak(b"".join(gws))]))
            self._check_auth(T, base + A["auth"][0], K_ASSIGN, ph, f"assignment {aid_x}")
            self.verified[fp] = True
        self.floor_assignment = max(self.floor_assignment, aid_x)

    def bandwidth(self):
        return {"calls": self.rpc.calls, "bytes_out": self.rpc.bytes_out, "bytes_in": self.rpc.bytes_in,
                "connects": self.rpc.connects, "lag_retries": self.lag_retries, "proof_rounds": self.proof_rounds,
                "cached_answers": self.cached_answers, "resyncs": self.resyncs, **STATS}


def pinned_purechain(path=None):
    p = Path(path or HERE / "runs" / "v4" / "purechain_pin.json")
    return json.loads(p.read_text())
