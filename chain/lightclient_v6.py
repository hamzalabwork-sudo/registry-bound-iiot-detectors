"""Authenticated registry reads for ModelRegistryV6 - the SIMPLIFIED reader (round-5 R2 M1/M2/M4, R6 M1/M2/M5/M6,
R8 M2).

ProofReaderV6.verify(gateway, manifest) recomputes ModelRegistryV6.verify() at block T = head - c from checked data
(header hashes, parent links, clique seals of the anchored sealers, in-turn difficulty, recency, epoch signer lists,
header times, eth_getProof Merkle proofs of the account, its code hash and the storage slots). Acceptance predicate:

  A1  trust anchor: sealers, epoch-0 approvers (2 <= k, n >= k + 1), registry address, runtime-code hash, chain id
      and checkpoint come from a provisioned anchor carrying k epoch-0 approver signatures. A SIGNED RE-ANCHOR (k of the
      reader's CURRENT verified approver set) may replace sealers and checkpoint (recovery after a sealer-set change or
      a reorganisation deeper than c); floors and approver sets are kept.
  A2  signatures: a record counts if at least k DISTINCT members of the approver set of its signing epoch ep signed its
      digest (other words are ignored); ep is a verified epoch <= the current verified epoch E. A relayed record is
      valid on its own terms: withdrawals are NEVER re-checked (removed in v6).
  A3  epoch currency: if ep < E the record's signed counter must be <= the high-water mark that the k-signed set record
      of epoch ep+1 fixed for ep, and its digest must be the one at that counter in the closed epoch's signed digest
      chain (rotated-out sets cannot authorise anything after their epoch closed, not even at a re-used counter).
  A4  relay time: deadline >= recordedAt, recordedAt <= ts(T); a record that newly became active in a slot must be
      recorded after the last view in which that slot held another value (v5.1 rule). A FRESH reader has no prior
      view, so it trusts the sealer-reported recordedAt (stated residual).
  A5  approver sets: set e is adopted iff k-signed by set e-1 at counter hwA + 1 of epoch e-1, n >= k + 1, k >= 2.
      There are no pending rotations, cancellations or suspensions: no unsigned state changes the adopted set.
  A6  track mode is PROVISIONED (group_mode): an own-mode reader reads only ownTrack(gw) and ignores assignments; a
      group-mode reader reads only its assignment (group track = groupTrack(signed group name), the gateway listed,
      k-signed, (epoch, counter) floor) and never falls back to an own track (trackOf == 0 -> NO_ACTIVE, or ROLLBACK
      after an accepted assignment). Version floors are PER TRACK.
  A7  equivocation: two digests under one (epoch, class, counter) -> SIGNATURE_INVALID (EQUIVOCATION), evidence kept.
  A8  revocations: acted on only with k valid signatures (A2, A3); also accepted from any channel
      (accept_external: size / count / format checks BEFORE signature recovery; recovery outside the reader lock).
Secure time (R6 M2, R8 M2): after construction the reader is COLD; a view is time_fresh only once a confirmed header
with ts > (persisted maximum header time + persist_min_s) has been accepted (the persisted value can lag the newest
header seen by at most persist_min_s). Then now() = max(wall, max_ts + monotonic elapsed). A frozen endpoint plus a
rolled-back wall clock after a reboot therefore never yields a fresh view.
Header following (E1): headers above the checkpoint are CACHED (never re-fetched); gaps <= tip_threshold are hash-linked
and seal-checked header by header; longer gaps are TIP-SYNCED: only the last c + floor(N/2) + 1 headers (+ every epoch
header in the gap) are fetched and seal-checked. Soundness: under clique recency those headers carry >= floor(N/2) + 1
distinct anchored sealers, the same majority that confirming any block at depth c already requires (N = 4, c = 2:
3 of 4 sealers); rollback is stopped by the MAC-protected floors and staleness by max_block_age. What is lost: linkage
of the head to the gateway's own checkpoint (a sealer majority can show a different history; with full following it
could too, by forking before the checkpoint is confirmed). follow="full" keeps v5-style full linking.
Proof economy: no proof when the confirmed header's stateRoot equals the last verified one; otherwise an account-only
proof first, full proofs only when the registry's storage root changed.
"""
import hashlib
import json
import threading
import time
from pathlib import Path

import rlp
from eth_abi import encode as abi_encode
from eth_keys import keys as ek
from eth_utils import keccak, to_checksum_address

from lightclient_v4 import EMPTY_TRIE, STATS, Header, ReadError, Rpc, _b, addr_key, mpt_get, recover_words  # noqa
from lightclient_v5 import MacStateV5

import lightclient_v4 as _L4

HERE = Path(__file__).resolve().parent
ART = HERE / "ModelRegistryV6.json"
K_RELEASE, K_REVOKE, K_ASSIGN, K_ROTATE = 1, 2, 3, 4
ZERO_ADDR = "0x" + "00" * 20
ANCHOR_TAG = b"\x19P4-TRUST-ANCHOR-v6\x00"
REANCHOR_TAG = b"\x19P4-RE-ANCHOR-v6\x00"
DOMAIN_TH = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
ACTION_TH = keccak(text="Action(uint8 kind,bytes32 payloadHash,uint64 epoch,uint64 deadline,uint256 nonce)")
OWN_TAG = b"p4-own-track".ljust(32, b"\0")
GROUP_TAG = b"p4-group-track".ljust(32, b"\0")
MAX_SIGS = 32                          # = the contract's maximum set size
MAX_EXT_BYTES = 16384
MacStateV6 = MacStateV5


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def own_track(gw):
    return keccak(OWN_TAG + bytes(gw))


def group_track(name32):
    return keccak(GROUP_TAG + bytes(name32))


def epoch_len():
    return _L4.EPOCH_LEN


def action_digest(chain_id, address, kind, payload_hash, epoch, deadline, nonce):
    dom = keccak(abi_encode(["bytes32", "bytes32", "bytes32", "uint256", "address"],
                            [DOMAIN_TH, keccak(text="ModelRegistry"), keccak(text="6"), int(chain_id), address]))
    s = keccak(abi_encode(["bytes32", "uint8", "bytes32", "uint64", "uint64", "uint256"],
                          [ACTION_TH, kind, payload_hash, epoch, deadline, nonce]))
    return keccak(b"\x19\x01" + dom + s)


def recover65(digest, sig_hex):
    try:
        sig = bytes.fromhex(sig_hex[2:] if sig_hex.startswith("0x") else sig_hex)
    except (ValueError, AttributeError):
        return None
    if len(sig) != 65:
        return None
    v = sig[64] - 27 if sig[64] >= 27 else sig[64]
    try:
        return ek.Signature(sig[:64] + bytes([v])).recover_public_key_from_msg_hash(digest).to_checksum_address()
    except Exception:  # noqa: BLE001
        return None


# ============================================================================ anchors (A1)
def anchor_digest(body, tag=ANCHOR_TAG):
    return keccak(tag + canon(body))


def make_anchor(body, signers, tag=ANCHOR_TAG):
    d = anchor_digest(body, tag)
    return {"body": body, "sigs": [bytes(a.unsafe_sign_hash(d).signature).hex() for a in signers]}


def check_anchor(doc):
    try:
        body = doc["body"]
        appr = [to_checksum_address(a) for a in body["approvers"]]
        k = int(body["k"])
    except Exception as ex:  # noqa: BLE001
        raise ReadError("ANCHOR_INVALID", f"malformed: {type(ex).__name__}") from None
    if k < 2 or len(set(appr)) != len(appr) or len(appr) < k + 1:
        raise ReadError("ANCHOR_INVALID", f"k={k} n={len(appr)} (need 2 <= k, n >= k + 1)")
    d = anchor_digest(body)
    good = {s for s in (recover65(d, x) for x in doc.get("sigs", [])[:MAX_SIGS]) if s in appr}
    if len(good) < k:
        raise ReadError("ANCHOR_INVALID", f"{len(good)} valid approver signatures, {k} needed")
    return body


class LayoutV6:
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

    def word(self, label, w):
        _, off, t = self.base[label]
        return self.field(w, off, int(self.types[t]["numberOfBytes"]))


def words_from_sigs(sigs):
    words = []
    for sx in sigs:
        s = bytes.fromhex(sx[2:] if sx.startswith("0x") else sx)
        v = s[64] - 27 if s[64] >= 27 else s[64]
        words += [s[:32], ((v << 255) | int.from_bytes(s[32:64], "big")).to_bytes(32, "big")]
    return words


def check_sig_format(sigs, limit=MAX_SIGS):
    """Count / format check BEFORE any signature recovery (R3 M5)."""
    if not isinstance(sigs, list) or not 1 <= len(sigs) <= limit:
        raise ReadError("SIGNATURE_INVALID", "signature count out of range")
    for sx in sigs:
        if not isinstance(sx, str):
            raise ReadError("SIGNATURE_INVALID", "signature format")
        h = sx[2:] if sx.startswith("0x") else sx
        if len(h) != 130:
            raise ReadError("SIGNATURE_INVALID", "signature length")
        try:
            bytes.fromhex(h)
        except ValueError:
            raise ReadError("SIGNATURE_INVALID", "signature hex") from None


# ============================================================================ the reader
class ProofReaderV6:
    backend = "evm-proof-v6"

    def __init__(self, anchor_doc, url, mode="clique", confirmations=2, state=None, timeout=10.0, art=None,
                 future_tolerance_s=15.0, proxy=None, link_batch=200, group_mode=False, wall=None, persist_min_s=30.0,
                 follow="auto", tip_threshold=16):
        a = check_anchor(anchor_doc)
        self.anchor = a
        self.anchor_sha256 = hashlib.sha256(canon(anchor_doc)).hexdigest()
        self.address = to_checksum_address(a["registry"])
        self.rpc = Rpc(url, timeout, proxy)
        self.chain_id, self.mode, self.c = int(a["chain_id"]), mode, confirmations
        self.group_mode = bool(group_mode)
        self.wall = wall or time.time
        self.persist_min_s = float(persist_min_s)
        self.follow, self.tip_threshold = follow, int(tip_threshold)
        self.signers = sorted((to_checksum_address(s) for s in a.get("sealers", [])), key=addr_key)
        if mode == "clique" and not self.signers:
            raise ReadError("ANCHOR_INVALID", "clique mode needs the provisioned sealer set")
        self.L = LayoutV6(art)
        if bytes.fromhex(a["code_keccak"][2:]) != self.L.code_keccak:
            raise ReadError("ANCHOR_INVALID", "anchor code hash differs from the reader's registry artefact")
        self.state = state
        self.future_tol, self.link_batch = future_tolerance_s, link_batch
        self._lock = threading.Lock()
        self.reads = self.proof_rounds = self.cached_answers = self.account_only = self.stateroot_reuse = 0
        self.lag_retries = self.resyncs = self.reorgs = self.headers_linked = self.headers_fetched = 0
        self.headers_reused = self.reanchors = 0
        self.events, self.evidence = [], []
        self.ckpt = (int(a["checkpoint"]["number"]), bytes.fromhex(a["checkpoint"]["hash"][2:])) \
            if a.get("checkpoint") else None
        self.ckpt_ts = int(a["checkpoint"].get("timestamp", 0)) if a.get("checkpoint") else 0
        self.recent, self.pending, self.pending_recent = [], [], []
        self.max_block, self.max_block_ts = (self.ckpt[0] if self.ckpt else 0), int(a.get("issued_at", 0))
        self._mono_at_max = None
        self.sets = {0: {"k": int(a["k"]), "approvers": sorted(to_checksum_address(x) for x in a["approvers"]),
                         "hwA": None, "hwR": None}}
        self.floors, self.floor_assign, self.floor_epoch = {}, [0, 0], 0
        self.revoked_ext, self.seen, self.accepted = {}, {}, {}
        self.verified = {}
        self.last = None
        self.acct_root = self.last_state_root = None
        self._sroot = None
        self.state_status = "none"
        persisted_ts = None
        if state is not None:
            self.state_status = state.status
            d = state.data
            if state.status == "ok" and d.get("anchor") == self.anchor_sha256:
                if d.get("ckpt_number") is not None:
                    self.ckpt = (d["ckpt_number"], bytes.fromhex(d["ckpt_hash"]))
                    self.ckpt_ts = d.get("ckpt_ts", 0)
                if d.get("sealers"):
                    self.signers = sorted(d["sealers"], key=addr_key)
                self.recent = d.get("recent", [])
                self.max_block = max(self.max_block, d.get("max_block", 0))
                if d.get("max_block_ts") is not None:
                    persisted_ts = int(d["max_block_ts"])
                    self.max_block_ts = max(self.max_block_ts, persisted_ts)
                for e, v in d.get("sets", {}).items():
                    self.sets[int(e)] = v
                self.floors = d.get("floors", {})
                self.floor_assign = d.get("floor_assign", [0, 0])
                self.floor_epoch = d.get("floor_epoch", 0)
                self.revoked_ext = d.get("revoked_ext", {})
                self.seen = d.get("seen", {})
                self.accepted = d.get("accepted", {})
                self.reanchors = d.get("reanchors", 0)
        # secure time: cold until a header newer than anything the gateway may have seen before this start
        self.cold = True
        self.cold_floor = max(self.ckpt_ts, (persisted_ts + self.persist_min_s) if persisted_ts is not None else 0)
        self._chain_checked = False

    # ------------------------------------------------------------------ clock
    def now(self):
        wall = self.wall()
        if self._mono_at_max is None:
            return max(wall, float(self.max_block_ts))
        return max(wall, self.max_block_ts + (time.monotonic() - self._mono_at_max))

    # ------------------------------------------------------------------ persistence
    def _persist(self, important=True):
        if self.state is None:
            return
        self.state.save({"anchor": self.anchor_sha256, "address": self.address,
                         "ckpt_number": self.ckpt[0] if self.ckpt else None,
                         "ckpt_hash": self.ckpt[1].hex() if self.ckpt else None, "ckpt_ts": self.ckpt_ts,
                         "sealers": self.signers, "recent": self.recent, "max_block": self.max_block,
                         "max_block_ts": self.max_block_ts, "sets": {str(e): v for e, v in self.sets.items()},
                         "floors": self.floors, "floor_assign": self.floor_assign, "floor_epoch": self.floor_epoch,
                         "revoked_ext": self.revoked_ext, "seen": self.seen, "accepted": self.accepted,
                         "reanchors": self.reanchors}, important=important)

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
        if lim and h.signer in recent[-lim:]:
            raise ReadError("RECENCY", f"block {h.number}: {h.signer} sealed again within {lim + 1} blocks")
        if h.number % epoch_len() == 0 and h.signer_list() != self.signers:
            raise ReadError("SIGNER_SET_CHANGED", f"epoch block {h.number} lists another signer set")
        return (recent + [h.signer])[-max(lim, 1):]

    def _fetch(self, numbers):
        out = []
        numbers = list(numbers)
        for i in range(0, len(numbers), self.link_batch):
            chunk = numbers[i:i + self.link_batch]
            for attempt in range(7):
                blks = self.rpc.batch([("eth_getBlockByNumber", [hex(n), False]) for n in chunk])
                if all(blk is not None for blk in blks):
                    break
                self.lag_retries += 1
                time.sleep(0.5)
            else:
                raise ReadError("UNREACHABLE", "header missing on the serving node (lagging node)")
            out += [Header(blk, self.mode == "clique") for blk in blks]
        self.headers_fetched += len(out)
        return out

    def _time_ok(self, h, prev_ts):
        if h.ts < prev_ts:
            raise ReadError("HEADER_TIME", f"block {h.number}: timestamp {h.ts} < parent {prev_ts}")
        if h.ts > self.now() + self.future_tol:
            raise ReadError("HEADER_TIME", f"block {h.number}: timestamp {h.ts} more than {self.future_tol:.0f} s "
                                            "in the future")

    def _link_full(self, n0, h0, ts0, head):
        """Extend the cached, already-checked unconfirmed headers to head (fetch only new ones)."""
        have = self.pending if self.pending and self.pending[0].number == n0 + 1 else []
        have = [h for h in have if h.number <= head]
        self.headers_reused += len(have)
        prev, prev_ts, prev_n = (have[-1].hash, have[-1].ts, have[-1].number) if have else (h0, ts0, n0)
        recent = list(self.pending_recent if have else self.recent)
        new = self._fetch(range(prev_n + 1, head + 1)) if head > prev_n else []
        if new and new[0].parent != prev and have:           # reorg among unconfirmed headers: refetch from ckpt
            self.reorgs += 1
            have, prev, prev_ts, prev_n, recent = [], h0, ts0, n0, list(self.recent)
            new = self._fetch(range(n0 + 1, head + 1))
        for h in new:
            if h.parent != prev or h.number != prev_n + 1:
                self.reorgs += 1
                raise ReadError("FORK", f"block {h.number} does not extend the confirmed chain")
            self._time_ok(h, prev_ts)
            recent = self._check_signer(h, recent)
            prev, prev_ts, prev_n = h.hash, h.ts, h.number
        self.headers_linked += len(new)
        return have + new

    def _tip_sync(self, n0, ts0, head):
        """Long gap: seal-check only the tip window (+ epoch headers in the gap). See module docstring."""
        win = self.c + max(1, len(self.signers) // 2) + 1
        lo = max(n0 + 1, head - win + 1)
        ep = [x for x in range(n0 + 1, lo) if x % epoch_len() == 0]
        for h in (self._fetch(ep) if ep else []):
            if self.mode == "clique" and (h.signer not in self.signers or h.signer_list() != self.signers):
                raise ReadError("SIGNER_SET_CHANGED", f"epoch block {h.number} lists another signer set")
            if h.ts < ts0:
                raise ReadError("HEADER_TIME", f"epoch block {h.number} older than the checkpoint")
        hs = self._fetch(range(lo, head + 1))
        recent, prev, prev_ts = [], None, ts0
        for h in hs:
            if prev is not None and h.parent != prev:
                raise ReadError("FORK", f"tip window not linked at block {h.number}")
            self._time_ok(h, prev_ts)
            recent = self._check_signer(h, recent)
            prev, prev_ts = h.hash, h.ts
        if self.mode == "clique" and len({h.signer for h in hs}) < max(1, len(self.signers) // 2) + 1:
            raise ReadError("SEAL_INVALID", "tip window sealed by too few distinct sealers")
        self.resyncs += 1
        self.headers_linked += len(hs)
        self.events.append(("TIP_SYNC", f"gap {head - n0}: {len(hs)} tip headers + {len(ep)} epoch headers",
                            time.time()))
        return hs

    def sync(self):
        if not self._chain_checked:
            cid = int(self.rpc.call("eth_chainId", []), 16)
            if cid != self.chain_id:
                raise ReadError("CHAIN_ID", f"{cid} != {self.chain_id}")
            self._chain_checked = True
        head = int(self.rpc.call("eth_blockNumber", []), 16)
        if self.ckpt is None:
            if self.mode == "clique":
                raise ReadError("ANCHOR_INVALID", "no checkpoint: a clique gateway needs the anchor's checkpoint")
            g = Header(self.rpc.call("eth_getBlockByNumber", ["0x0", False]), False)
            self.ckpt, self.ckpt_ts = (0, g.hash), g.ts
        n0, h0 = self.ckpt
        if head < n0:
            raise ReadError("FORK", f"head {head} below the confirmed checkpoint {n0} (frozen or rolled-back node)")
        if head - self.c <= n0:
            T0 = self.last[2] if self.last and self.last[0] == n0 else None
            return T0 if T0 is not None else self._header_at(n0, h0)
        lim = max(1, len(self.signers) // 2)
        if self.follow == "full" or head - n0 <= self.tip_threshold:
            hs = self._link_full(n0, h0, self.ckpt_ts, head)
            conf = [h for h in hs if h.number <= head - self.c]
            T = conf[-1]
            self.recent = (self.recent + [h.signer for h in conf if h.signer])[-lim:] if self.mode == "clique" else []
            self.pending = [h for h in hs if h.number > T.number]
            self.pending_recent = (self.recent + [h.signer for h in self.pending if h.signer])[-lim:] \
                if self.mode == "clique" else []
        else:
            hs = self._tip_sync(n0, self.ckpt_ts, head)
            T = [h for h in hs if h.number <= head - self.c][-1]
            self.recent = [h.signer for h in hs if h.number <= T.number and h.signer][-lim:] \
                if self.mode == "clique" else []
            self.pending = [h for h in hs if h.number > T.number]
            self.pending_recent = (self.recent + [h.signer for h in self.pending if h.signer])[-lim:] \
                if self.mode == "clique" else []
        self.ckpt, self.ckpt_ts = (T.number, T.hash), T.ts
        self._accept(T)
        return T

    def _header_at(self, n, h):
        blk = self.rpc.call("eth_getBlockByNumber", [hex(n), False])
        self.headers_fetched += 1
        H = Header(blk, self.mode == "clique")
        if H.hash != h:
            raise ReadError("FORK", f"checkpoint {n} changed")
        return H

    def _accept(self, T):
        if T.number >= self.max_block:
            self.max_block, self.max_block_ts = T.number, max(self.max_block_ts, T.ts)
            self._mono_at_max = time.monotonic()
        if self.cold and T.ts > self.cold_floor:
            self.cold = False
            self.events.append(("TIME_FRESH", f"block {T.number} ts {T.ts} > cold floor {self.cold_floor}",
                                time.time()))
        self._persist(important=False)

    # ------------------------------------------------------------------ signed re-anchor (A1)
    def reanchor(self, doc):
        """doc = {"body": {"schema": "p4-reanchor/6", "registry", "chain_id", "epoch", "sealers", "checkpoint":
        {number, hash, timestamp}, "issued_at"}, "sigs": [...]}: k signatures of the reader's CURRENT verified set."""
        with self._lock:
            try:
                b = doc["body"]
                E = int(b["epoch"])
                sealers = sorted((to_checksum_address(s) for s in b["sealers"]), key=addr_key)
                cp = b["checkpoint"]
                ck = (int(cp["number"]), bytes.fromhex(cp["hash"][2:]), int(cp["timestamp"]))
                sigs = doc["sigs"]
            except Exception as ex:  # noqa: BLE001
                raise ReadError("ANCHOR_INVALID", f"re-anchor malformed: {type(ex).__name__}") from None
            check_sig_format(sigs)
            if b.get("schema") != "p4-reanchor/6" or to_checksum_address(b["registry"]) != self.address or \
                    int(b["chain_id"]) != self.chain_id:
                raise ReadError("ANCHOR_INVALID", "re-anchor for another registry / chain")
            if E != max(self.sets):
                raise ReadError("ANCHOR_INVALID", f"re-anchor signed for epoch {E}, current verified epoch "
                                                  f"{max(self.sets)}")
            if self.mode == "clique" and len(sealers) < 1:
                raise ReadError("ANCHOR_INVALID", "re-anchor without sealers")
            if ck[2] < self.max_block_ts - 7 * 86400:
                raise ReadError("ANCHOR_INVALID", "re-anchor checkpoint far older than the reader's view")
            d = anchor_digest(b, REANCHOR_TAG)
            k, appr = self._set(E)
            good = {s for s in (recover65(d, x) for x in sigs) if s in appr}
            if len(good) < k:
                raise ReadError("ANCHOR_INVALID", f"re-anchor: {len(good)} valid signatures of epoch-{E} approvers, "
                                                  f"{k} needed")
            self.signers, self.ckpt, self.ckpt_ts = sealers, (ck[0], ck[1]), ck[2]
            self.recent, self.pending, self.pending_recent, self.last = [], [], [], None
            self.reanchors += 1
            self.events.append(("REANCHOR", f"checkpoint {ck[0]}, {len(sealers)} sealers, epoch {E}", time.time()))
            self._persist()
            return "reanchor", ck[0]

    # ------------------------------------------------------------------ proofs
    def _proof(self, T, slots):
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
            raise ReadError("CODE_MISMATCH", "account code is not ModelRegistryV6")
        return r, sroot

    def _prove(self, T, slots):
        slots = list(dict.fromkeys(slots))
        if not slots:
            return {}
        r, sroot = self._proof(T, slots)
        got = {}
        sp = {int(x["key"], 16): x for x in r["storageProof"]}
        for s in slots:
            x = sp.get(s)
            if x is None:
                raise ReadError("PROOF_INVALID", f"slot {s:#x} missing")
            v = mpt_get(sroot, s.to_bytes(32, "big"), [_b(p) for p in x["proof"]])
            got[s] = int.from_bytes(rlp.decode(v), "big") if v is not None else 0
        self._sroot = sroot
        return got

    def _auth_at(self, T, base):
        A = self.L.auth
        s0, s_n, s_sig = base + A["epoch"][0], base + A["nonce"][0], base + A["sigs"][0]
        v = self._prove(T, [s0, s_n, s_sig])
        nw = v[s_sig]
        if nw > 2 * MAX_SIGS or nw % 2:
            raise ReadError("SIGNATURE_INVALID", f"{nw} signature words")
        ws = self._prove(T, [self.L.arr(s_sig, i) for i in range(nw)]) if nw else {}
        words = [ws[self.L.arr(s_sig, i)].to_bytes(32, "big") for i in range(nw)]
        f = self.L.field
        return {"epoch": f(v[s0], A["epoch"][1], 8), "deadline": f(v[s0], A["deadline"][1], 8),
                "recorded": f(v[s0], A["recordedAt"][1], 8), "nonce": v[s_n], "words": words}

    # ------------------------------------------------------------------ approval checks (A2-A4, A7)
    def _set(self, e):
        if e not in self.sets:
            raise ReadError("SIGNATURE_INVALID", f"approver set of epoch {e} not verified (wrong epoch)")
        s = self.sets[e]
        return s["k"], set(s["approvers"])

    def _epoch_rule(self, T, ep, nonce, cls, d, what):
        E = max(self.sets)
        if ep > E:
            raise ReadError("SIGNATURE_INVALID", f"{what}: signed in unverified epoch {ep} > {E}")
        if ep < E:
            hw = self.sets[ep]["hwR" if cls == "R" else "hwA"]
            if hw is None or nonce < 1 or nonce > hw:
                raise ReadError("SIGNATURE_INVALID", f"{what}: epoch {ep} counter {nonce} beyond that epoch's "
                                                     f"signed high-water mark {hw} (rotated-out set)")
            ds = self._epoch_digests(T, ep, cls)
            if ds[nonce - 1] != d.hex():
                raise ReadError("SIGNATURE_INVALID", f"{what}: digest not in epoch {ep}'s signed digest chain")

    def _epoch_digests(self, T, ep, cls):
        st = self.sets[ep]
        key = "digests" + cls
        if st.get(key) is not None:
            return st[key]
        if T is None:
            T = self.last[2] if self.last else None
        if T is None:
            raise ReadError("SIGNATURE_INVALID", f"epoch {ep} digest chain not verified yet (needs a registry read)")
        hw, want = st["hwR" if cls == "R" else "hwA"], st["chainR" if cls == "R" else "chainA"]
        slots = [self.L.mslot("digestAt", ep, 1 if cls == "R" else 0, i) for i in range(1, hw + 1)]
        v = self._prove(T, slots) if slots else {}
        ds = [v[x].to_bytes(32, "big") for x in slots]
        c = b"\0" * 32
        for x in ds:
            c = keccak(c + x)
        if c.hex() != want:
            raise ReadError("SIGNATURE_INVALID", f"epoch {ep} digest list does not hash to its signed chain")
        st[key] = [x.hex() for x in ds]
        self._persist()
        return st[key]

    def _quorum(self, d, words, ep, what, signers=None):
        """A2: >= k distinct members of set ep among the signers (no withdrawal re-check, by design)."""
        k, appr = self._set(ep)
        if signers is None:
            if len(words) > 2 * MAX_SIGS or len(words) % 2:
                raise ReadError("SIGNATURE_INVALID", f"{what}: {len(words)} signature words")
            signers = recover_words(d, words)
        good = {s for s in signers if s is not None and s in appr}
        if len(good) < k:
            raise ReadError("SIGNATURE_INVALID", f"{what}: {len(good)} valid signature(s) of epoch-{ep} approvers, "
                                                 f"{k} needed")
        return sorted(good)

    def _note_seen(self, ep, cls, nonce, d):
        key = f"{ep}:{cls}:{nonce}"
        old = self.seen.get(key)
        if old is not None and old != d.hex():
            self.evidence.append({"key": key, "digests": [old, d.hex()], "t": time.time()})
            raise ReadError("SIGNATURE_INVALID", f"EQUIVOCATION: two signed actions under counter {key}")
        if old is None:
            self.seen[key] = d.hex()
            return True
        return False

    def _check_auth(self, T, base, kind, ph, what, new_since=None):
        au = self._auth_at(T, base)
        ep, nonce, cls = au["epoch"], au["nonce"], ("R" if kind == K_REVOKE else "A")
        d = action_digest(self.chain_id, self.address, kind, ph, ep, au["deadline"], nonce)
        self._epoch_rule(T, ep, nonce, cls, d, what)
        if au["deadline"] < au["recorded"]:
            raise ReadError("SIGNATURE_INVALID", f"{what}: recorded at {au['recorded']} after its deadline "
                                                 f"{au['deadline']} (expired signature)")
        if au["recorded"] > T.ts:
            raise ReadError("SIGNATURE_INVALID", f"{what}: recordedAt in the future of block {T.number}")
        if new_since and au["recorded"] < new_since:
            raise ReadError("SIGNATURE_INVALID", f"{what}: new record claims recordedAt {au['recorded']} before the "
                                                 f"gateway's last view of that slot ({new_since})")
        self._quorum(d, au["words"], ep, what)
        if self._note_seen(ep, cls, nonce, d):
            self._persist()
        return au

    # ------------------------------------------------------------------ approver sets (A5)
    def _follow_sets(self, T, epoch):
        if epoch < self.floor_epoch:
            raise ReadError("ROLLBACK", f"registry epoch {epoch} < {self.floor_epoch} already seen")
        S, f = self.L.set, self.L.field
        changed = False
        for e in range(max(self.sets) + 1, epoch + 1):
            base = self.L.mslot("approverSets", e)
            s0, s2, s3 = base + S["k"][0], base + S["approvers"][0], base + S["hwAction"][0]
            s4, s5 = base + S["chainA"][0], base + S["chainR"][0]
            v = self._prove(T, [s0, s2, s3, s4, s5])
            ca, cr = v[s4].to_bytes(32, "big"), v[s5].to_bytes(32, "big")
            k = f(v[s0], S["k"][1], 1)
            hwa, hwr = f(v[s3], S["hwAction"][1], 8), f(v[s3], S["hwRev"][1], 8)
            na = v[s2]
            if na > MAX_SIGS or k < 2 or na < k + 1:
                raise ReadError("SIGNATURE_INVALID", f"approver set {e}: k={k} n={na} (need 2 <= k, n >= k + 1)")
            av = self._prove(T, [self.L.arr(s2, i) for i in range(na)])
            appr = [to_checksum_address(av[self.L.arr(s2, i)].to_bytes(32, "big")[-20:]) for i in range(na)]
            if len(set(appr)) != na or ZERO_ADDR in appr:
                raise ReadError("SIGNATURE_INVALID", f"approver set {e}: duplicate or zero approver")
            ph = keccak(abi_encode(["address[]", "uint8", "uint64", "uint64", "bytes32", "bytes32"],
                                   [appr, k, hwa, hwr, ca, cr]))
            au = self._auth_at(T, base + S["auth"][0])
            if au["epoch"] != e - 1 or au["nonce"] != hwa + 1 or au["deadline"] < au["recorded"]:
                raise ReadError("SIGNATURE_INVALID", f"approver set {e}: signed in epoch {au['epoch']} with counter "
                                                     f"{au['nonce']} (high-water {hwa})")
            d = action_digest(self.chain_id, self.address, K_ROTATE, ph, au["epoch"], au["deadline"], au["nonce"])
            self._quorum(d, au["words"], e - 1, f"approver set {e}")
            self._note_seen(e - 1, "A", au["nonce"], d)
            self.sets[e - 1].update(hwA=hwa, hwR=hwr, chainA=ca.hex(), chainR=cr.hex(), digestsA=None, digestsR=None)
            self.sets[e] = {"k": k, "approvers": sorted(appr), "hwA": None, "hwR": None}
            changed = True
        if epoch > self.floor_epoch:
            self.floor_epoch, changed = epoch, True
        if changed:
            self._persist()

    # ------------------------------------------------------------------ external channel (A8)
    def accept_external(self, msg):
        """Self-authenticating k-signed REVOCATIONS (and signed re-anchors) from any channel. Format and count checks
        come first; signature recovery runs outside the reader lock. -> (kind, detail) or raise ReadError."""
        if not isinstance(msg, dict):
            raise ReadError("SIGNATURE_INVALID", "external message is not an object")
        t = msg.get("type")
        if t == "reanchor":
            return self.reanchor(msg.get("doc") or {})
        if t != "revocation":
            raise ReadError("SIGNATURE_INVALID", f"unknown external message type {str(t)[:20]}")
        try:
            mh = bytes.fromhex(msg["mh"][2:] if msg["mh"].startswith("0x") else msg["mh"])
            reason = bytes.fromhex(msg["reason"][2:] if msg["reason"].startswith("0x") else msg["reason"])
            ep, dl, nonce = int(msg["epoch"]), int(msg["deadline"]), int(msg["nonce"])
        except Exception as ex:  # noqa: BLE001
            raise ReadError("SIGNATURE_INVALID", f"external revocation malformed: {type(ex).__name__}") from None
        if len(mh) != 32 or len(reason) != 32 or not (0 <= ep < 2 ** 64 and 0 <= dl < 2 ** 64 and 0 < nonce < 2 ** 64):
            raise ReadError("SIGNATURE_INVALID", "external revocation field ranges")
        check_sig_format(msg.get("sigs"), limit=MAX_SIGS)
        ph = keccak(abi_encode(["bytes32", "bytes32"], [mh, reason]))
        d = action_digest(self.chain_id, self.address, K_REVOKE, ph, ep, dl, nonce)
        signers = [recover65(d, s) for s in msg["sigs"]]                   # outside the lock
        with self._lock:
            self._epoch_rule(None, ep, nonce, "R", d, "external revocation")
            self._quorum(d, None, ep, "external revocation", signers=signers)
            self._note_seen(ep, "R", nonce, d)
            self.revoked_ext[mh.hex()] = {"via": str(msg.get("via", "external"))[:16], "epoch": ep, "nonce": nonce,
                                          "t": time.time()}
            self._persist()
            return "revocation", mh.hex()

    def is_revoked_ext(self, mh):
        return bytes(mh).hex() in self.revoked_ext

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
                elif self.last and self.last[1] == key and self.last_state_root == T.state_root:
                    self.stateroot_reuse += 1                  # empty block: state unchanged, no proof at all
                    out = dict(self.last[3])
                else:
                    out = None
                    if self.last and self.last[1] == key and self.acct_root is not None:
                        _r, sroot = self._proof(T, [])              # account only: registry storage changed?
                        if sroot == self.acct_root:
                            self.account_only += 1
                            out = dict(self.last[3])
                    if out is None:
                        out = self._verify_at(T, gateway, manifest_hash)
                self.last = (T.number, key, T, dict(out))
                self.last_state_root = T.state_root
                self._persist(important=False)
                out["now_eff"] = self.now()
                out["block"], out["block_ts"] = T.number, T.ts
                out["time_fresh"] = not self.cold
                tnow = max(int(out["now_eff"]), T.ts)
                c = out["code_static"]
                if bytes(manifest_hash).hex() in self.revoked_ext:
                    c = 4
                elif c == 0 and tnow >= out["expires_at"]:
                    c = 3
                out["code"] = c
                return out
            except ReadError as ex:
                self.events.append((ex.code, ex.detail[:160], time.time()))
                raise

    def _slot_seen(self, gk, key, val, ts):
        acc0 = self.accepted.setdefault(gk, {})
        if acc0.get(key + "_v") != val:
            acc0[key + "_other_ts"] = acc0.get(key + "_ts", 0)
            acc0[key + "_v"] = val
        acc0[key + "_ts"] = ts

    def _verify_at(self, T, gw, mh):
        L, R = self.L, self.L.rel
        gw, mh = bytes(gw), bytes(mh)
        gk = gw.hex()
        s_ep, s_rev = L.base["epoch"][0], L.mslot("revokedManifest", mh)
        slots = [s_ep, s_rev]
        if self.group_mode:
            s_track, s_asg = L.mslot("trackOf", gw), L.mslot("assignmentOf", gw)
            slots += [s_track, s_asg]
        v = self._prove(T, slots)
        epoch = L.word("epoch", v[s_ep])
        self._follow_sets(T, epoch)
        acc = self.accepted.setdefault(gk, {})
        out = {"track": b"\0" * 32, "active_id": 0, "epoch": epoch, "block": T.number, "block_ts": T.ts, "id": 0,
               "version": 0, "expires_at": 0, "active_manifest": b"\0" * 32, "active_version": 0,
               "auth": {"signer": T.signer, "confirmations": self.c, "signatures_checked": True}}
        if self.group_mode:
            aid_x = v[s_asg]
            self._slot_seen(gk, "asg", aid_x, T.ts)
            if v[s_track] == 0:
                if acc.get("assign"):
                    raise ReadError("ROLLBACK", "trackOf reset to 0 after the gateway accepted a signed assignment")
                out["code_static"] = 4 if v[s_rev] else 1
                if v[s_rev]:
                    self._check_revocation(T, mh)
                self.acct_root = self._sroot
                return out
            track = v[s_track].to_bytes(32, "big")
        else:
            track = own_track(gw)
        out["track"] = track
        s_act, s_rof = L.mslot("activeRelease", track), L.mslot("releaseOf", track, mh)
        v2 = self._prove(T, [s_act, s_rof])
        aid = v2[s_act]
        self._slot_seen(gk, f"aid:{track.hex()}", aid, T.ts)
        rec = None
        if aid:
            rec = self._release_at(T, aid)
            out["active_id"], out["active_manifest"], out["active_version"] = aid, rec["mh"], rec["version"]
        rid = aid if (rec is not None and rec["mh"] == mh) else v2[s_rof]
        out["id"] = rid
        if rid and rid == aid:
            out["version"], out["expires_at"] = rec["version"], rec["expires"]
        elif rid:
            r2 = self._release_at(T, rid)
            out["version"], out["expires_at"] = r2["version"], r2["expires"]
        if v[s_rev]:
            code = 4
        elif rid == 0:
            code = 1 if aid == 0 else 2
        elif rid != aid:
            code = 5
        else:
            code = 0
        out["code_static"] = code
        if code == 4:
            self._check_revocation(T, mh)
        if code == 0:
            if rec["track"] != track or rec["status"] != 1:
                raise ReadError("SIGNATURE_INVALID", "active record inconsistent with its track / status")
            if self.group_mode:
                self._check_assignment(T, gw, track, v[s_asg], acc)
            self._check_release(T, aid, rec, acc, acc.get(f"aid:{track.hex()}_other_ts", 0))
            fl = self.floors.get(track.hex(), 0)
            if rec["version"] < fl:
                raise ReadError("ROLLBACK", f"track version {rec['version']} < {fl} accepted before on this track")
            if rec["version"] > fl:
                self.floors[track.hex()] = rec["version"]
                self._persist()
        self.acct_root = self._sroot
        return out

    def _release_at(self, T, rid):
        L, R = self.L, self.L.rel
        rb = L.mslot("releases", rid)
        slots = [rb + R["track"][0], rb + R["manifestHash"][0], rb + R["version"][0], rb + R["status"][0]]
        rv = self._prove(T, slots)
        return {"track": rv[slots[0]].to_bytes(32, "big"), "mh": rv[slots[1]].to_bytes(32, "big"),
                "version": L.field(rv[slots[2]], R["version"][1], 8),
                "expires": L.field(rv[slots[2]], R["expiresAt"][1], 8),
                "status": L.field(rv[slots[3]], R["status"][1], 1), "base": rb}

    def _check_release(self, T, rid, rec, acc, other_ts=0):
        fp = f"rel:{rid}:{rec['track'].hex()}:{rec['mh'].hex()}:{rec['version']}:{rec['expires']}"
        if fp in self.verified:
            return
        # A4 also for the FIRST record of a slot this reader saw empty (pre-freeze fix of a finding of the v6
        # mutation / guard work: v5.1 applied A4 only after a record had been accepted in that slot)
        is_new = acc.get("active") != fp and other_ts
        ph = keccak(abi_encode(["bytes32", "uint64", "bytes32", "uint64"],
                               [rec["track"], rec["version"], rec["mh"], rec["expires"]]))
        self._check_auth(T, rec["base"] + self.L.rel["auth"][0], K_RELEASE, ph, f"release {rid}",
                         new_since=other_ts if is_new else None)
        self.verified[fp] = True
        if acc.get("active") != fp:
            acc["active"] = fp
            self._persist()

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

    def _check_assignment(self, T, gw, track, aid_x, acc):
        A = self.L.asg
        base = self.L.mslot("assignments", aid_x)
        s_g, s_gw = base + A["group"][0], base + A["gateways"][0]
        v = self._prove(T, [s_g, s_gw])
        name = v[s_g].to_bytes(32, "big")
        if aid_x == 0 or group_track(name) != track or v[s_gw] > 256:
            raise ReadError("SIGNATURE_INVALID", "assignment record does not match trackOf (group namespace)")
        gv = self._prove(T, [self.L.arr(s_gw, i) for i in range(v[s_gw])])
        gws = [gv[self.L.arr(s_gw, i)].to_bytes(32, "big") for i in range(v[s_gw])]
        if bytes(gw) not in gws:
            raise ReadError("SIGNATURE_INVALID", "gateway not listed in its signed assignment")
        ph = keccak(abi_encode(["bytes32", "bytes32"], [name, keccak(b"".join(gws))]))
        fp = f"asg:{track.hex()}:{ph.hex()}"
        au = self._auth_at(T, base + A["auth"][0])
        sig_seq = [au["epoch"], au["nonce"]]
        if sig_seq < self.floor_assign:
            raise ReadError("ROLLBACK", f"assignment signed at (epoch, counter) {tuple(sig_seq)} older than "
                                        f"{tuple(self.floor_assign)} accepted before")
        if fp not in self.verified:
            o = acc.get("asg_other_ts", 0)
            new_since = o if (acc.get("assign") != fp and o) else None
            self._check_auth(T, base + A["auth"][0], K_ASSIGN, ph, f"assignment {aid_x}", new_since=new_since)
            self.verified[fp] = True
        if sig_seq > self.floor_assign or acc.get("assign") != fp:
            self.floor_assign = max(self.floor_assign, sig_seq)
            acc["assign"] = fp
            self._persist()

    def floors_view(self):
        return {"tracks": dict(self.floors), "assign": list(self.floor_assign), "epoch": self.floor_epoch}

    def bandwidth(self):
        return {"calls": self.rpc.calls, "bytes_out": self.rpc.bytes_out, "bytes_in": self.rpc.bytes_in,
                "connects": self.rpc.connects, "lag_retries": self.lag_retries, "proof_rounds": self.proof_rounds,
                "cached_answers": self.cached_answers, "account_only_answers": self.account_only,
                "stateroot_reuse": self.stateroot_reuse, "headers_linked": self.headers_linked,
                "headers_fetched": self.headers_fetched, "headers_reused": self.headers_reused,
                "resyncs": self.resyncs, "reorgs": self.reorgs, **STATS}
