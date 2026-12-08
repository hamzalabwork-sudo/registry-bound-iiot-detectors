"""Authenticated registry reads for ModelRegistryV3 (round-2 triage C1): the gateway trusts no RPC node.

ProofReaderV3.verify(gateway, manifest, now) answers exactly what ModelRegistryV3.verify() would answer at block
T = head - c (c confirmations), computed by the gateway itself from data it has checked:
  1. headers: every header from the last confirmed checkpoint up to the head is fetched (batched JSON-RPC), its hash is
     recomputed from its fields (so the node cannot misreport hash, parentHash or stateRoot), the chain is linked by
     parentHash back to the persisted checkpoint, and on a clique chain (PureChain) each header's seal is recovered and
     must be in the PINNED signer set, difficulty must be 1/2 with 2 iff the signer is in turn, and the clique recency
     rule must hold (a signer seals at most one of any floor(N/2)+1 consecutive blocks; carried across reads); at
     epoch checkpoints the signer list in extraData must equal the pinned set;
  2. the account of the registry is proven against stateRoot(T) with eth_getProof (Merkle-Patricia proof); its
     codeHash must equal the pinned keccak of the V3 runtime code (no other contract can answer);
  3. the storage slots verify() reads (trackOf, activeRelease, releaseOf, revokedManifest, the release records,
     suspectUntil, epoch) are proven against the account's storageRoot; verify() is then recomputed in Python;
  4. freshness: T's timestamp is covered by the seal, so block age = now - ts(T) cannot be faked by a node (only by
     sealers); the caller applies max_block_age_s.
With c >= floor(N/2) (N = 4 on PureChain: c >= 2) a fork that hides a revocation needs headers by floor(N/2)+1
distinct sealers (3 of 4); a single compromised sealer or any number of lying nodes cannot produce one.
Persisted state (checkpoint number/hash, recent signers, highest block) lives in a SealedState (HMAC with a key the
supervisor holds); a missing or forged state file is reported, never silently trusted.
On a dev chain without seals (anvil) mode="dev" skips step 1's seal checks but keeps hashes, linkage and proofs.
"""
import hashlib
import hmac
import json
import os
import threading
import time
import urllib.request
from pathlib import Path

import rlp
from eth_keys import keys as ek
from eth_utils import keccak, to_checksum_address

HERE = Path(__file__).resolve().parent
ART = HERE / "ModelRegistryV3.json"
EMPTY_TRIE = keccak(rlp.encode(b""))
EPOCH_LEN = 30_000


class ReadError(RuntimeError):
    """code: HEADER_INVALID | SEAL_INVALID | SIGNER_UNKNOWN | RECENCY | FORK | PROOF_INVALID | CODE_MISMATCH |
    CHAIN_ID | UNREACHABLE | STATE_FORGED"""

    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


# ============================================================================ sealed state (HMAC)
class SealedState:
    """JSON file + HMAC-SHA256 with a key only the supervisor should be able to read (key file permissions / a
    separate OS account are the deployment's job; here both run as one user, see RESULTS_V3). `status` after load:
    ok | missing | forged."""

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


def load_or_create_key(path):
    p = Path(path)
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(os.urandom(32))
    return p.read_bytes()


# ============================================================================ JSON-RPC with byte accounting
class Rpc:
    def __init__(self, url, timeout=10.0):
        self.url, self.timeout = url, timeout
        self.bytes_out = self.bytes_in = self.calls = 0
        self._lock = threading.Lock()
        if url.startswith("https"):
            import truststore
            truststore.inject_into_ssl()

    def _post(self, body):
        data = json.dumps(body).encode()
        req = urllib.request.Request(self.url, data=data, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as f:
                out = f.read()
        except Exception as ex:  # noqa: BLE001
            raise ReadError("UNREACHABLE", f"{type(ex).__name__}: {str(ex)[:80]}") from None
        with self._lock:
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


# ============================================================================ headers
def _b(h):
    return bytes.fromhex(h[2:]) if h else b""


def _i(h):
    return int(h, 16)


OPTIONAL = (("baseFeePerGas", "i"), ("withdrawalsRoot", "b"), ("blobGasUsed", "i"), ("excessBlobGas", "i"),
            ("parentBeaconBlockRoot", "b"), ("requestsHash", "b"))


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
            try:
                sig = ek.Signature(seal[:64] + bytes([v]))
                self.signer = sig.recover_public_key_from_msg_hash(
                    keccak(rlp.encode(header_fields(blk, strip_seal=True)))).to_checksum_address()
            except Exception as ex:  # noqa: BLE001
                raise ReadError("SEAL_INVALID", f"block {self.number}: {type(ex).__name__}") from None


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
            node = want                              # embedded (< 32 bytes) node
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


# ============================================================================ V3 storage layout
class LayoutV3:
    def __init__(self, art=None):
        a = json.loads(Path(art or ART).read_text())
        lay = a["storage_layout"]
        self.base = {s["label"]: (int(s["slot"]), s["offset"], s["type"]) for s in lay["storage"]}
        self.types = lay["types"]
        rel_t = next(k for k in self.types if k.startswith("t_struct(Release)"))
        self.rel = {m["label"]: (int(m["slot"]), m["offset"], self.types[m["type"]]["numberOfBytes"])
                    for m in self.types[rel_t]["members"]}
        self.code_keccak = bytes.fromhex(a["runtime_code_keccak"][2:])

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

    def release_slot(self, rid, member):
        return self.mslot("releases", rid) + self.rel[member][0]

    def unpack(self, word, member):
        _, off, nb = self.rel[member]
        return (word >> (8 * off)) & ((1 << (8 * int(nb))) - 1)

    def epoch_of(self, word0):
        _, off, _ = self.base["epoch"]
        return (word0 >> (8 * off)) & ((1 << 64) - 1)


# ============================================================================ the reader
class ProofReaderV3:
    backend = "evm-proof"

    def __init__(self, address, url, chain_id, mode="clique", signers=None, confirmations=2, state=None,
                 timeout=10.0, max_catchup=5000, art=None):
        self.address = to_checksum_address(address)
        self.rpc = Rpc(url, timeout)
        self.chain_id, self.mode, self.c = chain_id, mode, confirmations
        self.signers = sorted(to_checksum_address(s) for s in (signers or []))
        if mode == "clique" and len(self.signers) == 0:
            raise ValueError("clique mode needs the pinned signer set")
        self.L = LayoutV3(art)
        self.state = state                     # SealedState or None (in-memory only)
        self.max_catchup = max_catchup
        self._lock = threading.Lock()
        self.reads = self.stale_reads = self.lag_retries = 0
        self.cache = {}
        self.events = []                       # (code, detail) of rejected reads
        self.reorgs = 0
        self.ckpt = None                       # (number, hash bytes)
        self.recent = []                       # signers of the last floor(N/2) confirmed blocks
        self.max_block = self.max_block_ts = 0
        self.state_status = "none"
        if state is not None:
            self.state_status = state.status
            if state.status == "ok" and state.data.get("address") == self.address:
                d = state.data
                self.ckpt = (d["ckpt_number"], bytes.fromhex(d["ckpt_hash"]))
                self.recent = d.get("recent", [])
                self.max_block, self.max_block_ts = d.get("max_block", 0), d.get("max_block_ts", 0)
        self._chain_checked = False

    # ------------------------------------------------------------------ headers
    def _persist(self):
        if self.state is None:
            return
        self.state.save({"address": self.address, "ckpt_number": self.ckpt[0], "ckpt_hash": self.ckpt[1].hex(),
                         "recent": self.recent, "max_block": self.max_block, "max_block_ts": self.max_block_ts})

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
        if h.number % EPOCH_LEN == 0:
            lst = h.extra[32:-65]
            got = sorted(to_checksum_address(lst[i:i + 20]) for i in range(0, len(lst), 20))
            if got != self.signers:
                raise ReadError("SIGNER_UNKNOWN", f"epoch block {h.number} lists another signer set")
        return (recent + [h.signer])[-lim:]

    def _headers(self, lo, hi):
        """A load-balanced endpoint may route a request to a node that has not seen the head yet (PureChain): a
        missing header is retried (6 x 0.5 s) and then reported as UNREACHABLE (not as an invalid header)."""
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

    def sync(self):
        """Verify headers up to the head; returns the confirmed header T = head - c."""
        if not self._chain_checked:
            cid = int(self.rpc.call("eth_chainId", []), 16)
            if cid != self.chain_id:
                raise ReadError("CHAIN_ID", f"{cid} != {self.chain_id}")
            self._chain_checked = True
        head = int(self.rpc.call("eth_blockNumber", []), 16)
        if self.ckpt is None:                    # bootstrap: verify the last c + window headers
            lo = max(0, head - self.c - max(1, len(self.signers) // 2))
            hs = self._headers(lo, head)
            recent = []
            for x, y in zip(hs, hs[1:]):
                if y.parent != x.hash or y.number != x.number + 1:
                    raise ReadError("FORK", f"headers {x.number}->{y.number} not linked")
            for h in hs:
                recent = self._check_signer(h, recent)
            conf = [h for h in hs if h.number <= head - self.c]
            if not conf:
                raise ReadError("HEADER_INVALID", "chain shorter than the confirmation depth")
            T = conf[-1]
            self.recent = [h.signer for h in hs if h.number <= T.number][-(len(self.signers) // 2):] \
                if self.mode == "clique" else []
            self.ckpt = (T.number, T.hash)
            self._accept(T)
            return T
        n0, h0 = self.ckpt
        if head < n0:
            raise ReadError("FORK", f"head {head} below the confirmed checkpoint {n0} (frozen or rolled-back node)")
        if head - n0 > self.max_catchup:
            raise ReadError("HEADER_INVALID", f"{head - n0} headers to catch up (> {self.max_catchup})")
        hs = self._headers(n0 + 1, head) if head > n0 else []
        prev, recent = h0, list(self.recent)
        for h in hs:
            if h.parent != prev:
                self.reorgs += 1
                raise ReadError("FORK", f"block {h.number} does not extend the confirmed chain (reorg deeper than "
                                        f"c={self.c} or a forged branch)")
            recent = self._check_signer(h, recent)
            prev = h.hash
        conf = [h for h in hs if h.number <= head - self.c]
        if conf:
            T = conf[-1]
            lim = max(1, len(self.signers) // 2)
            self.recent = (list(self.recent) + [h.signer for h in conf])[-lim:] if self.mode == "clique" else []
            self.ckpt = (T.number, T.hash)
            self._accept(T)
            return T
        # no newly confirmed block: re-use the checkpoint header
        return self._header_at(n0, h0)

    def _header_at(self, n, h):
        blk = self.rpc.call("eth_getBlockByNumber", [hex(n), False])
        H = Header(blk, self.mode == "clique")
        if H.hash != h:
            raise ReadError("FORK", f"checkpoint {n} changed")
        return H

    def _accept(self, T):
        if T.number >= self.max_block:
            self.max_block, self.max_block_ts = T.number, T.ts
        self._persist()

    # ------------------------------------------------------------------ proofs
    def _prove(self, T, slots):
        for attempt in range(7):                         # lagging node: state of block T not there yet
            try:
                r = self.rpc.call("eth_getProof", [self.address, ["0x" + s.to_bytes(32, "big").hex() for s in slots],
                                                   hex(T.number)])
                break
            except ReadError:
                if attempt == 6:
                    raise
                self.lag_retries += 1
                time.sleep(0.5)
        acc = mpt_get(T.state_root, bytes.fromhex(self.address[2:]), [_b(x) for x in r["accountProof"]])
        if acc is None:
            raise ReadError("CODE_MISMATCH", "no account at the registry address")
        nonce, bal, sroot, chash = rlp.decode(acc)
        if chash != self.L.code_keccak:
            raise ReadError("CODE_MISMATCH", "account code is not ModelRegistryV3")
        got = {}
        sp = {int(x["key"], 16): x for x in r["storageProof"]}
        for s in slots:
            x = sp.get(s)
            if x is None:
                raise ReadError("PROOF_INVALID", f"slot {s:#x} missing")
            v = mpt_get(sroot, s.to_bytes(32, "big"), [_b(p) for p in x["proof"]])
            got[s] = int.from_bytes(rlp.decode(v), "big") if v is not None else 0
        return got

    def verify(self, gateway: bytes, manifest_hash: bytes, now_ts: int):
        with self._lock:
            self.reads += 1
            try:
                T = self.sync()
                return self._verify_at(T, gateway, manifest_hash, now_ts)
            except ReadError as ex:
                self.events.append((ex.code, ex.detail[:120], time.time()))
                raise

    def _verify_at(self, T, gw, mh, now_ts):
        L = self.L
        key = (bytes(gw), bytes(mh))
        guess = self.cache.get(key, {})
        rounds = 0
        while True:
            rounds += 1
            t = guess.get("track", bytes(gw))
            slots = {"word0": 0, "trackOf": L.mslot("trackOf", gw), "active": L.mslot("activeRelease", t),
                     "releaseOf": L.mslot("releaseOf", t, mh), "revoked": L.mslot("revokedManifest", t, mh)}
            rid, aid = guess.get("id", 0), guess.get("aid", 0)
            if rid:
                slots["r_ver"] = L.release_slot(rid, "version")
                slots["susp"] = L.mslot("suspectUntil", rid)
            if aid:
                slots["a_mh"] = L.release_slot(aid, "manifestHash")
                slots["a_ver"] = L.release_slot(aid, "version")
            vals = self._prove(T, list(dict.fromkeys(slots.values())))
            v = {k: vals[s] for k, s in slots.items()}
            track = v["trackOf"].to_bytes(32, "big") if v["trackOf"] else bytes(gw)
            ok = track == t and v["releaseOf"] == rid and v["active"] == aid
            if ok or rounds >= 4:
                break
            guess = {"track": track, "id": v["releaseOf"], "aid": v["active"]}
        if not ok:
            raise ReadError("PROOF_INVALID", "inconsistent proof rounds")
        self.cache[key] = guess if guess else {"track": t, "id": rid, "aid": aid}
        self.cache[key] = {"track": track, "id": rid, "aid": aid}
        out = {"track": track, "id": rid, "active_id": aid, "epoch": L.epoch_of(v["word0"]), "block": T.number,
               "block_ts": T.ts, "version": 0, "expires_at": 0, "suspect_until": 0, "active_manifest": b"\0" * 32,
               "active_version": 0, "auth": {"rounds": rounds, "signer": T.signer, "confirmations": self.c}}
        if aid:
            out["active_manifest"] = v["a_mh"].to_bytes(32, "big")
            out["active_version"] = L.unpack(v["a_ver"], "version")
        if rid:
            out["version"] = L.unpack(v["r_ver"], "version")
            out["expires_at"] = L.unpack(v["r_ver"], "expiresAt")
            out["suspect_until"] = v["susp"]
        tnow = max(int(now_ts), T.ts)
        if v["revoked"]:
            out["code"] = 4
        elif rid == 0:
            out["code"] = 1 if aid == 0 else 2
        elif rid != aid:
            out["code"] = 5
        elif tnow >= out["expires_at"]:
            out["code"] = 3
        else:
            out["code"] = 8 if out["suspect_until"] > tnow else 0
        return out

    def bandwidth(self):
        return {"calls": self.rpc.calls, "bytes_out": self.rpc.bytes_out, "bytes_in": self.rpc.bytes_in,
                "lag_retries": self.lag_retries}


def pinned_purechain(path=None):
    p = Path(path or HERE / "runs" / "v3" / "purechain_pin.json")
    return json.loads(p.read_text())
