"""Authenticated registry reads for ModelRegistryV5 (round-4 R2 M1/M2/M5/M6, R6 M4/M5, R10 M4): the reader is the
trust boundary under colluding sealers, so it re-implements every contract rule that matters to a gateway.

ProofReaderV5.verify(gateway, manifest) recomputes ModelRegistryV5.verify() at block T = head - c from checked data
(header hashes, parent links, clique seals of the PINNED sealers, in-turn difficulty, recency, epoch signer lists,
header times, eth_getProof Merkle proofs of the account, its code hash and the storage slots) and accepts an
enabling record only if all of these hold (acceptance predicate, also in RESULTS_V5.md):

  A1  trust anchor: the sealer set, the epoch-0 approver set (k, n >= k + 1), the registry address, its runtime-code
      hash, the chain id and an optional checkpoint come from a PROVISIONED anchor file carrying k signatures of the
      epoch-0 approvers (checked at install and at every start; nothing is trusted on first use).
  A2  signatures: the record's Auth recovers to k distinct members of the approver set of its signing epoch ep, ep is
      a VERIFIED epoch <= the current verified epoch E; no counted signer has withdrawn its signature of that digest
      (proven `withdrawn[signer][digest]` slot, or a signed withdrawal received over any channel).
  A3  epoch currency: if ep < E, the record's signed counter (nonce) must be <= the high-water mark that the k-signed
      set record of epoch ep+1 fixed for ep (separate marks for enabling actions and revocations) AND its digest must
      be the one at that counter in the epoch's digest list, which must hash to the chain value the set record signed
      (digestAt[ep][class][1..hw], proven once per closed epoch and cached). A rotated-out set therefore cannot
      authorise anything after it was closed, not even under a re-used counter.
  A4  expiry: deadline >= recordedAt, recordedAt <= ts(T), and a record that is NEW to this gateway (an active release /
      assignment it had not accepted) must have recordedAt >= ts of the gateway's last verified view.
  A5  approver sets: set record e is adopted only if it is k-signed by set e-1 (a suspension: by keys other than the
      suspended one), its counter equals hw+1, n >= k+1 and 2 <= k, a rotation only when ts(T) >= its SIGNED
      executableAt, and never a rotation with a valid k-signed cancellation (proven slot or any channel; terminal).
  A6  assignments: the floor is the SIGNED (epoch, counter) of the assignment record, not the unsigned id; once a
      gateway has accepted an assignment, trackOf == 0 is refused (ROLLBACK).
  A7  equivocation: two different digests under the same (epoch, counter class, counter) -> SIGNATURE_INVALID
      (EQUIVOCATION) and the evidence is kept.
  A8  revocations: acted on only with k valid signatures (A2, A3); also accepted from ANY channel (ledger, TUF, local
      push, gossip) as self-authenticating messages (accept_external) and stored as terminal.
Chain following: a gap is closed by hash-linking every header from the last checkpoint to the head (no unlinked
"bootstrap" window any more): parent links and header times for all headers, seals + in-turn + recency for the last
c + floor(N/2) + 1 headers and for every epoch header (whose signer list must equal the pinned set); seal recovery is
skipped for the interior of long gaps (they are ancestors of sealed headers by hash).
Bandwidth: proofs only on a NEW confirmed block; on a new block the reader first proves the ACCOUNT only and reuses
its verified answer when the registry's storage root is unchanged (V5 has no heartbeat storage write).
Persistence: MAC-protected state (HMAC-SHA256, not sealed), written with fsync + atomic replace, at most every
persist_min_s unless a security-relevant field (floors, sets, revocations, withdrawals, evidence) changed.
"""
import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path

import rlp
from eth_abi import encode as abi_encode
from eth_keys import keys as ek
from eth_utils import keccak, to_checksum_address

from lightclient_v4 import (EMPTY_TRIE, EPOCH_LEN, STATS, Header, LayoutV4, ReadError, Rpc, _b, addr_key,  # noqa
                            mpt_get, recover_words)

HERE = Path(__file__).resolve().parent
ART = HERE / "ModelRegistryV5.json"
K_RELEASE, K_ACTIVATE, K_REVOKE, K_ROTATE, K_CANCEL_ROTATION, K_SUSPEND, K_ASSIGN = 1, 2, 3, 5, 6, 7, 8
ZERO_ADDR = "0x" + "00" * 20
ANCHOR_TAG = b"\x19P4-TRUST-ANCHOR-v5\x00"
WITHDRAW_TAG = b"\x19P4-WITHDRAW-v5\x00"
DOMAIN_TH = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
ACTION_TH = keccak(text="Action(uint8 kind,bytes32 payloadHash,uint64 epoch,uint64 deadline,uint256 nonce)")


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def action_digest(chain_id, address, kind, payload_hash, epoch, deadline, nonce):
    dom = keccak(abi_encode(["bytes32", "bytes32", "bytes32", "uint256", "address"],
                            [DOMAIN_TH, keccak(text="ModelRegistry"), keccak(text="5"), int(chain_id), address]))
    s = keccak(abi_encode(["bytes32", "uint8", "bytes32", "uint64", "uint64", "uint256"],
                          [ACTION_TH, kind, payload_hash, epoch, deadline, nonce]))
    return keccak(b"\x19\x01" + dom + s)


def recover65(digest, sig_hex):
    sig = bytes.fromhex(sig_hex[2:] if sig_hex.startswith("0x") else sig_hex)
    if len(sig) != 65:
        return None
    v = sig[64] - 27 if sig[64] >= 27 else sig[64]
    try:
        return ek.Signature(sig[:64] + bytes([v])).recover_public_key_from_msg_hash(digest).to_checksum_address()
    except Exception:  # noqa: BLE001
        return None


# ============================================================================ trust anchor (A1)
def anchor_digest(body):
    return keccak(ANCHOR_TAG + canon(body))


def make_anchor(body, signers):
    """body: {schema, backend, chain_id, registry, code_keccak, sealers, approvers, k, checkpoint, issued_at, ...};
    signed by k epoch-0 approvers (the out-of-band provisioning ceremony)."""
    d = anchor_digest(body)
    return {"body": body, "sigs": [bytes(a.unsafe_sign_hash(d).signature).hex() for a in signers]}


def check_anchor(doc):
    """-> body, or raise ReadError(ANCHOR_INVALID). k distinct epoch-0 approvers must sign the canonical body."""
    try:
        body = doc["body"]
        appr = [to_checksum_address(a) for a in body["approvers"]]
        k = int(body["k"])
    except Exception as ex:  # noqa: BLE001
        raise ReadError("ANCHOR_INVALID", f"malformed: {type(ex).__name__}") from None
    if k < 2 or len(set(appr)) != len(appr) or len(appr) < k + 1:
        raise ReadError("ANCHOR_INVALID", f"k={k} n={len(appr)} (need 2 <= k, n >= k + 1)")
    d = anchor_digest(body)
    good = {s for s in (recover65(d, x) for x in doc.get("sigs", [])) if s in appr}
    if len(good) < k:
        raise ReadError("ANCHOR_INVALID", f"{len(good)} valid approver signatures, {k} needed")
    return body


# ============================================================================ MAC-protected state, fsync + atomic
class MacStateV5:
    def __init__(self, path, key: bytes, label, persist_min_s=30.0):
        self.path, self.key, self.label, self.persist_min_s = Path(path), key, label, persist_min_s
        self.status, self.data = "missing", {}
        self._lock = threading.Lock()
        self.writes, self._last_write = 0, 0.0
        if self.path.exists():
            try:
                doc = json.loads(self.path.read_text())
                ok = hmac.compare_digest(doc["mac"], hmac.new(key, label.encode() + b"\0" + canon(doc["body"]),
                                                              "sha256").hexdigest())
                self.status = "ok" if ok else "forged"
                if ok:
                    self.data = doc["body"]
            except Exception:  # noqa: BLE001
                self.status = "forged"

    def save(self, data, important=True):
        with self._lock:
            self.data = dict(data)
            if not important and time.monotonic() - self._last_write < self.persist_min_s:
                return False
            body = canon(self.data)
            mac = hmac.new(self.key, self.label.encode() + b"\0" + body, "sha256").hexdigest()
            tmp = self.path.with_name(self.path.name + ".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(json.dumps({"body": self.data, "mac": mac}))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
            if hasattr(os, "O_DIRECTORY"):
                try:
                    fd = os.open(str(self.path.parent), os.O_RDONLY | os.O_DIRECTORY)
                    os.fsync(fd)
                    os.close(fd)
                except OSError:
                    pass
            self.writes += 1
            self._last_write = time.monotonic()
            self.status = "ok"
            return True


# ============================================================================ the reader
class LayoutV5(LayoutV4):
    def __init__(self, art=None):
        super().__init__(art or ART)


class ProofReaderV5:
    backend = "evm-proof-v5"

    def __init__(self, anchor_doc, url, mode="clique", confirmations=2, state=None, timeout=10.0, max_catchup=5000,
                 art=None, future_tolerance_s=15.0, proxy=None, link_batch=200):
        a = check_anchor(anchor_doc)
        self.anchor = a
        self.anchor_sha256 = hashlib.sha256(canon(anchor_doc)).hexdigest()
        self.address = to_checksum_address(a["registry"])
        self.rpc = Rpc(url, timeout, proxy)
        self.chain_id, self.mode, self.c = int(a["chain_id"]), mode, confirmations
        self.signers = sorted((to_checksum_address(s) for s in a.get("sealers", [])), key=addr_key)
        if mode == "clique" and not self.signers:
            raise ReadError("ANCHOR_INVALID", "clique mode needs the provisioned sealer set")
        self.L = LayoutV5(art)
        if bytes.fromhex(a["code_keccak"][2:]) != self.L.code_keccak:
            raise ReadError("ANCHOR_INVALID", "anchor code hash differs from the reader's registry artefact")
        self.state = state
        self.max_catchup, self.future_tol, self.link_batch = max_catchup, future_tolerance_s, link_batch
        self._lock = threading.Lock()
        self.reads = self.proof_rounds = self.cached_answers = self.account_only = self.lag_retries = 0
        self.resyncs = self.reorgs = self.headers_linked = 0
        self.events, self.evidence = [], []
        self.ckpt = (int(a["checkpoint"]["number"]), bytes.fromhex(a["checkpoint"]["hash"][2:])) \
            if a.get("checkpoint") else None
        self.ckpt_ts = int(a["checkpoint"].get("timestamp", 0)) if a.get("checkpoint") else 0
        self.recent = []
        self.max_block, self.max_block_ts = (self.ckpt[0] if self.ckpt else 0), int(a.get("issued_at", 0))
        self._mono_at_max = None
        # epoch -> {"k", "approvers", "hwA", "hwR"} (hw of THIS epoch, filled when epoch+1 is adopted)
        self.sets = {0: {"k": int(a["k"]), "approvers": sorted(to_checksum_address(x) for x in a["approvers"]),
                         "hwA": None, "hwR": None}}
        self.floor_version, self.floor_assign, self.floor_epoch = 0, [0, 0], 0
        self.revoked_ext, self.withdrawn_ext, self.cancelled_rot = {}, set(), set()
        self.seen = {}                          # "ep:cls:nonce" -> digest hex (A7)
        self.last_view_ts = 0                   # ts(T) of the last verified answer (A4)
        self.accepted = {}                      # gateway hex -> {"active": fp, "assign": fp}
        self.verified = {}
        self.last = None
        self.acct_root = None                   # storage root of the last full verification
        self._sroot = None
        self.state_status = "none"
        if state is not None:
            self.state_status = state.status
            d = state.data
            if state.status == "ok" and d.get("anchor") == self.anchor_sha256:
                if d.get("ckpt_number") is not None:
                    self.ckpt = (d["ckpt_number"], bytes.fromhex(d["ckpt_hash"]))
                    self.ckpt_ts = d.get("ckpt_ts", 0)
                self.recent = d.get("recent", [])
                self.max_block = max(self.max_block, d.get("max_block", 0))
                self.max_block_ts = max(self.max_block_ts, d.get("max_block_ts", 0))
                for e, v in d.get("sets", {}).items():
                    self.sets[int(e)] = v
                self.floor_version = d.get("floor_version", 0)
                self.floor_assign = d.get("floor_assign", [0, 0])
                self.floor_epoch = d.get("floor_epoch", 0)
                self.revoked_ext = d.get("revoked_ext", {})
                self.withdrawn_ext = {tuple(x) for x in d.get("withdrawn_ext", [])}
                self.cancelled_rot = set(d.get("cancelled_rot", []))
                self.seen = d.get("seen", {})
                self.last_view_ts = d.get("last_view_ts", 0)
                self.accepted = d.get("accepted", {})
        self._chain_checked = False

    # ------------------------------------------------------------------ clock
    def now(self):
        wall = time.time()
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
                         "recent": self.recent, "max_block": self.max_block, "max_block_ts": self.max_block_ts,
                         "sets": {str(e): v for e, v in self.sets.items()}, "floor_version": self.floor_version,
                         "floor_assign": self.floor_assign, "floor_epoch": self.floor_epoch,
                         "revoked_ext": self.revoked_ext, "withdrawn_ext": sorted(list(x) for x in self.withdrawn_ext),
                         "cancelled_rot": sorted(self.cancelled_rot), "seen": self.seen,
                         "last_view_ts": self.last_view_ts, "accepted": self.accepted}, important=important)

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

    def _fetch(self, lo, hi, sealed):
        out = []
        for a in range(lo, hi + 1, self.link_batch):
            b = min(hi, a + self.link_batch - 1)
            for attempt in range(7):
                blks = self.rpc.batch([("eth_getBlockByNumber", [hex(n), False]) for n in range(a, b + 1)])
                if all(blk is not None for blk in blks):
                    break
                self.lag_retries += 1
                time.sleep(0.5)
            else:
                raise ReadError("UNREACHABLE", "header missing on the serving node (lagging node)")
            for blk in blks:
                n = int(blk["number"], 16)
                out.append(Header(blk, self.mode == "clique" and (sealed(n) or n % EPOCH_LEN == 0)))
        return out

    def _link(self, n0, h0, head, ts0):
        """Hash-link headers n0+1..head to the checkpoint (n0, h0); seals on the last window and epoch headers."""
        win = self.c + max(1, len(self.signers) // 2) + 1
        full_from = max(n0 + 1, head - win + 1) if head - n0 > self.max_catchup else n0 + 1
        hs = self._fetch(n0 + 1, head, lambda n: n >= full_from)
        self.headers_linked += len(hs)
        prev, prev_n = h0, n0
        lim = self.now() + self.future_tol
        prev_ts = ts0
        recent = list(self.recent) if full_from == n0 + 1 else []
        for h in hs:
            if h.parent != prev or h.number != prev_n + 1:
                self.reorgs += 1
                raise ReadError("FORK", f"block {h.number} does not extend the confirmed chain")
            if h.ts < prev_ts:
                raise ReadError("HEADER_TIME", f"block {h.number}: timestamp {h.ts} < parent {prev_ts}")
            if h.ts > lim:
                raise ReadError("HEADER_TIME", f"block {h.number}: timestamp {h.ts} more than "
                                                f"{self.future_tol:.0f} s in the future")
            if h.number >= full_from:
                recent = self._check_signer(h, recent)
            elif self.mode == "clique" and h.number % EPOCH_LEN == 0:
                if h.signer not in self.signers or h.signer_list() != self.signers:
                    raise ReadError("SIGNER_SET_CHANGED", f"epoch block {h.number} lists another signer set")
            prev, prev_ts, prev_n = h.hash, h.ts, h.number
        if full_from > n0 + 1:
            self.resyncs += 1
            self.events.append(("RESYNC", f"gap {head - n0} > {self.max_catchup}: linked {len(hs)} headers by hash",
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
        T0 = self.last[2] if self.last and self.last[0] == n0 else None
        if head - self.c <= n0:
            return T0 if T0 is not None else self._header_at(n0, h0)
        hs = self._link(n0, h0, head, self.ckpt_ts)
        conf = [h for h in hs if h.number <= head - self.c]
        T = conf[-1]
        lim = max(1, len(self.signers) // 2)
        self.recent = [h.signer for h in hs if h.number <= T.number and h.signer][-lim:] \
            if self.mode == "clique" else []
        self.ckpt, self.ckpt_ts = (T.number, T.hash), T.ts
        self._accept(T)
        return T

    def _header_at(self, n, h):
        blk = self.rpc.call("eth_getBlockByNumber", [hex(n), False])
        H = Header(blk, self.mode == "clique")
        if H.hash != h:
            raise ReadError("FORK", f"checkpoint {n} changed")
        return H

    def _accept(self, T):
        if T.number >= self.max_block:
            self.max_block, self.max_block_ts = T.number, max(self.max_block_ts, T.ts)
            self._mono_at_max = time.monotonic()
        self._persist(important=False)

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
            raise ReadError("CODE_MISMATCH", "account code is not ModelRegistryV5")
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
        if nw > 64:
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

    def _current_epoch(self):
        return max(self.sets)

    def _epoch_rule(self, T, ep, nonce, cls, d, what):
        E = self._current_epoch()
        if ep > E:
            raise ReadError("SIGNATURE_INVALID", f"{what}: signed in unverified epoch {ep} > {E}")
        if ep < E:
            hw = self.sets[ep]["hwR" if cls == "R" else "hwA"]
            if hw is None or nonce < 1 or nonce > hw:
                raise ReadError("SIGNATURE_INVALID", f"{what}: epoch {ep} counter {nonce} beyond that epoch's "
                                                     f"signed high-water mark {hw} (rotated-out set)")
            ds = self._epoch_digests(T, ep, cls)
            if ds[nonce - 1] != d.hex():
                raise ReadError("SIGNATURE_INVALID", f"{what}: digest not in epoch {ep}'s signed digest chain "
                                                     f"(rotated-out set re-using counter {nonce})")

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
        ci = 1 if cls == "R" else 0
        slots = [self.L.mslot("digestAt", ep, ci, i) for i in range(1, hw + 1)]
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

    def _withdrawn_onchain(self, T, signers, d):
        slots = [self.L.mslot("withdrawn", bytes.fromhex(s[2:]), d) for s in signers]
        v = self._prove(T, slots)
        return {s for s, sl in zip(signers, slots) if v[sl]}

    def _quorum(self, T, d, words, ep, what, excluded=None):
        k, appr = self._set(ep)
        signers = recover_words(d, words)
        if None in signers or len(set(signers)) != len(signers):
            raise ReadError("SIGNATURE_INVALID", f"{what}: invalid or duplicate signature")
        good = [s for s in signers if s in appr and s != excluded]
        wd = {s for s in good if (s, d.hex()) in self.withdrawn_ext}
        if T is not None and good:
            wd |= self._withdrawn_onchain(T, good, d)
        good = [s for s in good if s not in wd]
        if len(good) < k or len(good) != len(signers):
            raise ReadError("SIGNATURE_INVALID", f"{what}: {len(good)} valid signature(s) of epoch-{ep} approvers, "
                                                 f"{k} needed" + (f" ({len(wd)} withdrawn)" if wd else ""))
        return signers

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
                                                 f"gateway's last verified view ({new_since})")
        self._quorum(T, d, au["words"], ep, what)
        if self._note_seen(ep, cls, nonce, d):
            self._persist()
        return au

    # ------------------------------------------------------------------ approver sets (A5)
    def _follow_sets(self, T, epoch):
        if epoch < self.floor_epoch:
            raise ReadError("ROLLBACK", f"registry epoch {epoch} < {self.floor_epoch} already seen")
        S, f = self.L.set, self.L.field
        e0 = max(self.sets)
        changed = False
        for e in range(e0 + 1, epoch + 1):
            base = self.L.mslot("approverSets", e)
            s0, s1, s2, s3 = (base + S["k"][0], base + S["replacement"][0], base + S["approvers"][0],
                              base + S["executableAt"][0])
            s4, s5 = base + S["chainA"][0], base + S["chainR"][0]
            v = self._prove(T, [s0, s1, s2, s3, s4, s5])
            ca, cr = v[s4].to_bytes(32, "big"), v[s5].to_bytes(32, "big")
            k, kind = f(v[s0], S["k"][1], 1), f(v[s0], S["kind"][1], 1)
            susp = to_checksum_address(f(v[s0], S["suspended"][1], 20).to_bytes(20, "big"))
            repl = to_checksum_address(v[s1].to_bytes(32, "big")[-20:])
            exe, hwa, hwr = f(v[s3], S["executableAt"][1], 8), f(v[s3], S["hwAction"][1], 8), f(v[s3], S["hwRev"][1], 8)
            na = v[s2]
            if na > 32 or k < 2 or na < k + 1:
                raise ReadError("SIGNATURE_INVALID", f"approver set {e}: k={k} n={na} (need 2 <= k, n >= k + 1)")
            av = self._prove(T, [self.L.arr(s2, i) for i in range(na)])
            appr = [to_checksum_address(av[self.L.arr(s2, i)].to_bytes(32, "big")[-20:]) for i in range(na)]
            if len(set(appr)) != na or ZERO_ADDR in appr:
                raise ReadError("SIGNATURE_INVALID", f"approver set {e}: duplicate or zero approver")
            pk, prev = self._set(e - 1)
            if kind == 1:
                ph = keccak(abi_encode(["address[]", "uint8", "uint64", "uint64", "uint64", "bytes32", "bytes32"],
                                       [appr, k, exe, hwa, hwr, ca, cr]))
                kk, excl = K_ROTATE, None
                if T.ts < exe:
                    raise ReadError("SIGNATURE_INVALID", f"rotation {e} adopted before its signed executableAt {exe}")
                if ph.hex() in self.cancelled_rot or self._cancelled_onchain(T, ph, e - 1):
                    raise ReadError("SIGNATURE_INVALID", f"rotation {e} was cancelled by k approvers")
            elif kind == 2:
                want = (prev - {susp}) | ({repl} if repl != to_checksum_address(ZERO_ADDR) else set())
                if set(appr) != want or k != pk:
                    raise ReadError("SIGNATURE_INVALID", f"suspension record {e} does not match the previous set")
                ph = keccak(abi_encode(["address", "address", "uint64", "uint64", "bytes32", "bytes32"],
                                       [susp, repl, hwa, hwr, ca, cr]))
                kk, excl = K_SUSPEND, susp
            else:
                raise ReadError("SIGNATURE_INVALID", f"approver set {e}: kind {kind}")
            au = self._auth_at(T, base + S["auth"][0])
            if au["epoch"] != e - 1 or au["nonce"] != hwa + 1 or au["deadline"] < au["recorded"]:
                raise ReadError("SIGNATURE_INVALID", f"approver set {e}: signed in epoch {au['epoch']} with counter "
                                                     f"{au['nonce']} (high-water {hwa})")
            d = action_digest(self.chain_id, self.address, kk, ph, au["epoch"], au["deadline"], au["nonce"])
            sg = self._quorum(T, d, au["words"], e - 1, f"approver set {e}", excluded=excl)
            if kind == 2 and susp in sg:
                raise ReadError("SIGNATURE_INVALID", "suspended key signed its own suspension")
            self._note_seen(e - 1, "A", au["nonce"], d)
            self.sets[e - 1].update(hwA=hwa, hwR=hwr, chainA=ca.hex(), chainR=cr.hex(), digestsA=None,
                                    digestsR=None)
            self.sets[e] = {"k": k, "approvers": sorted(appr), "hwA": None, "hwR": None}
            changed = True
        if epoch > self.floor_epoch:
            self.floor_epoch, changed = epoch, True
        if changed:
            self._persist()

    def _cancelled_onchain(self, T, rp, ep):
        base = self.L.mslot("rotationCancel", rp)
        s_sig = base + self.L.auth["sigs"][0]
        if self._prove(T, [s_sig])[s_sig] == 0:
            return False
        au = self._auth_at(T, base)
        d = action_digest(self.chain_id, self.address, K_CANCEL_ROTATION, keccak(abi_encode(["bytes32"], [rp])),
                          au["epoch"], au["deadline"], au["nonce"])
        try:
            if au["epoch"] != ep:
                return False
            self._quorum(T, d, au["words"], ep, "rotation cancellation")
        except ReadError:
            return False                     # a forged cancellation can only delay a rotation (not adopt anything)
        self.cancelled_rot.add(rp.hex())
        self._persist()
        return True

    # ------------------------------------------------------------------ external channel (A8)
    def accept_external(self, msg):
        """Self-authenticating messages from ANY channel. -> (kind, detail); raises ReadError if invalid."""
        with self._lock:
            t = msg.get("type")
            if t == "revocation":
                mh = bytes.fromhex(msg["mh"][2:] if msg["mh"].startswith("0x") else msg["mh"])
                reason = bytes.fromhex(msg["reason"][2:] if msg["reason"].startswith("0x") else msg["reason"])
                ep, dl, nonce = int(msg["epoch"]), int(msg["deadline"]), int(msg["nonce"])
                ph = keccak(abi_encode(["bytes32", "bytes32"], [mh, reason]))
                d = action_digest(self.chain_id, self.address, K_REVOKE, ph, ep, dl, nonce)
                self._epoch_rule(None, ep, nonce, "R", d, "external revocation")
                words = []
                for sx in msg["sigs"]:
                    s = bytes.fromhex(sx[2:] if sx.startswith("0x") else sx)
                    if len(s) != 65:
                        raise ReadError("SIGNATURE_INVALID", "external revocation: signature length")
                    v = s[64] - 27 if s[64] >= 27 else s[64]
                    words += [s[:32], ((v << 255) | int.from_bytes(s[32:64], "big")).to_bytes(32, "big")]
                self._quorum(None, d, words, ep, "external revocation")
                self._note_seen(ep, "R", nonce, d)
                self.revoked_ext[mh.hex()] = {"via": msg.get("via", "external"), "epoch": ep, "nonce": nonce,
                                              "t": time.time()}
                self._persist()
                return "revocation", mh.hex()
            if t == "withdrawal":
                d = bytes.fromhex(msg["digest"][2:] if msg["digest"].startswith("0x") else msg["digest"])
                signer = to_checksum_address(msg["signer"])
                if recover65(keccak(WITHDRAW_TAG + self.chain_id.to_bytes(32, "big") + bytes.fromhex(
                        self.address[2:]) + d), msg["sig"]) != signer:
                    raise ReadError("SIGNATURE_INVALID", "withdrawal not signed by its signer")
                if not any(signer in s["approvers"] for s in self.sets.values()):
                    raise ReadError("SIGNATURE_INVALID", "withdrawal by a non-approver")
                self.withdrawn_ext.add((signer, d.hex()))
                self._persist()
                return "withdrawal", d.hex()
            if t == "rotation_cancel":
                rp = bytes.fromhex(msg["rotation_payload"][2:])
                ep, dl, nonce = int(msg["epoch"]), int(msg["deadline"]), int(msg["nonce"])
                d = action_digest(self.chain_id, self.address, K_CANCEL_ROTATION,
                                  keccak(abi_encode(["bytes32"], [rp])), ep, dl, nonce)
                words = []
                for sx in msg["sigs"]:
                    s = bytes.fromhex(sx[2:] if sx.startswith("0x") else sx)
                    v = s[64] - 27 if s[64] >= 27 else s[64]
                    words += [s[:32], ((v << 255) | int.from_bytes(s[32:64], "big")).to_bytes(32, "big")]
                self._quorum(None, d, words, ep, "external rotation cancellation")
                self.cancelled_rot.add(rp.hex())
                self._persist()
                return "rotation_cancel", rp.hex()
            raise ReadError("SIGNATURE_INVALID", f"unknown external message type {t}")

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
                else:
                    out = None
                    if self.last and self.last[1] == key and self.acct_root is not None:
                        _r, sroot = self._proof(T, [])            # account only: has the registry changed?
                        if sroot == self.acct_root:
                            self.account_only += 1
                            out = dict(self.last[3], block=T.number, block_ts=T.ts)
                    if out is None:
                        out = self._verify_at(T, gateway, manifest_hash)
                    self.last = (T.number, key, T, dict(out))
                    self.last_view_ts = T.ts
                    self._persist(important=False)
                out["now_eff"] = self.now()
                out["block"], out["block_ts"] = T.number, T.ts
                tnow = max(int(out["now_eff"]), T.ts)
                c = out["code_static"]
                if bytes(manifest_hash).hex() in self.revoked_ext:
                    c = 4                                   # revoked over another channel (terminal)
                elif c == 0 and tnow >= out["expires_at"]:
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
        gk = gw.hex()
        s_track, s_asg, s_floor = L.mslot("trackOf", gw), L.mslot("assignmentOf", gw), L.mslot("gwFloor", gw)
        s_rev = L.mslot("revokedManifest", mh)
        v = self._prove(T, [0, s_track, s_asg, s_floor, s_rev])
        epoch = L.word0("epoch", v[0])
        self._follow_sets(T, epoch)
        if v[s_track] == 0 and self.floor_assign != [0, 0] and self.accepted.get(gk, {}).get("assign"):
            raise ReadError("ROLLBACK", "trackOf reset to 0 after the gateway accepted a signed assignment")
        track = v[s_track].to_bytes(32, "big") if v[s_track] else gw
        aid_x = v[s_asg]
        s_act, s_rof = L.mslot("activeRelease", track), L.mslot("releaseOf", track, mh)
        v2 = self._prove(T, [s_act, s_rof])
        aid = v2[s_act]
        out = {"track": track, "active_id": aid, "epoch": epoch, "block": T.number, "block_ts": T.ts, "id": 0,
               "version": 0, "expires_at": 0, "suspect_until": 0, "active_manifest": b"\0" * 32, "active_version": 0,
               "auth": {"signer": T.signer, "confirmations": self.c, "signatures_checked": True}}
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
        # v5.1 (A4 fix): remember, per track and for the assignment slot, the time of the LAST view in which the slot
        # held a DIFFERENT value; a record that newly became active (or a new assignment) must be recorded after that
        # view - not after the gateway's last view of ANY manifest (v5: false rejections of honest releases that had
        # become active while the gateway was asking about its revoked manifest)
        acc0 = self.accepted.setdefault(gw.hex(), {})
        for key, val in ((f"aid:{track.hex()}", aid), ("asg", aid_x)):
            if acc0.get(key + "_v") != val:
                acc0[key + "_other_ts"] = acc0.get(key + "_ts", 0)
                acc0[key + "_v"] = val
            acc0[key + "_ts"] = T.ts
        if rid and rid == aid:
            out["version"], out["expires_at"], out["suspect_until"] = rec["version"], rec["expires"], rec["suspect"]
        elif rid:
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
            code = 0
        out["code_static"] = code
        acc = self.accepted.setdefault(gk, {})
        if code == 4:
            self._check_revocation(T, mh)
        if code == 0:
            if rec["track"] != track or rec["status"] != 2:
                raise ReadError("SIGNATURE_INVALID", "active record inconsistent with its track / status")
            if v[s_track]:
                self._check_assignment(T, gw, track, aid_x, acc)
            same_track = acc.get("track") in (None, track.hex())
            self._check_release(T, aid, rec, acc, same_track, acc.get(f"aid:{track.hex()}_other_ts", 0))
            acc["track"] = track.hex()
            if rec["version"] < self.floor_version:
                raise ReadError("ROLLBACK", f"version {rec['version']} < {self.floor_version} accepted before")
            if rec["version"] > self.floor_version:
                self.floor_version = rec["version"]
                self._persist()
        self.acct_root = self._sroot
        return out

    def _check_release(self, T, rid, rec, acc, same_track=True, other_ts=0):
        fp = f"rel:{rid}:{rec['track'].hex()}:{rec['mh'].hex()}:{rec['version']}:{rec['expires']}:{rec['activate_now']}"
        if fp in self.verified:
            return
        # A4 applies to a release that became active on the SAME track since the last view; after a (signed, itself
        # A4-checked) track change the new track's release may legitimately be older than the last view
        is_new = same_track and acc.get("active") not in (None, fp) and other_ts
        new_since = other_ts if is_new else None
        R = self.L.rel
        ph = keccak(abi_encode(["bytes32", "uint64", "bytes32", "uint64", "bool"],
                               [rec["track"], rec["version"], rec["mh"], rec["expires"], bool(rec["activate_now"])]))
        self._check_auth(T, rec["base"] + R["rel"][0], K_RELEASE, ph, f"release {rid}",
                         new_since=new_since if rec["activate_now"] else None)
        if not rec["activate_now"]:
            pa = keccak(abi_encode(["bytes32", "bytes32", "uint64"], [rec["track"], rec["mh"], rec["version"]]))
            self._check_auth(T, rec["base"] + R["act"][0], K_ACTIVATE, pa, f"activation of release {rid}",
                             new_since=new_since)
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
        s_t, s_g = base + A["track"][0], base + A["gateways"][0]
        v = self._prove(T, [s_t, s_g])
        if v[s_t].to_bytes(32, "big") != track or v[s_g] > 256 or aid_x == 0:
            raise ReadError("SIGNATURE_INVALID", "assignment record does not match trackOf")
        gv = self._prove(T, [self.L.arr(s_g, i) for i in range(v[s_g])])
        gws = [gv[self.L.arr(s_g, i)].to_bytes(32, "big") for i in range(v[s_g])]
        if bytes(gw) not in gws:
            raise ReadError("SIGNATURE_INVALID", "gateway not listed in its signed assignment")
        ph = keccak(abi_encode(["bytes32", "bytes32"], [track, keccak(b"".join(gws))]))
        fp = f"asg:{track.hex()}:{ph.hex()}"
        known = fp in self.verified
        au = self._auth_at(T, base + A["auth"][0])
        sig_seq = [au["epoch"], au["nonce"]]
        if sig_seq < self.floor_assign:
            raise ReadError("ROLLBACK", f"assignment signed at (epoch, counter) {tuple(sig_seq)} older than "
                                        f"{tuple(self.floor_assign)} accepted before")
        if not known:
            o = acc.get("asg_other_ts", 0)
            new_since = o if (acc.get("assign") not in (None, fp) and o) else None
            self._check_auth(T, base + A["auth"][0], K_ASSIGN, ph, f"assignment {aid_x}", new_since=new_since)
            self.verified[fp] = True
        if sig_seq > self.floor_assign or acc.get("assign") != fp:
            self.floor_assign = max(self.floor_assign, sig_seq)
            acc["assign"] = fp
            self._persist()

    def bandwidth(self):
        try:
            from eth_keys.backends import get_backend
            be = type(get_backend()).__name__
        except Exception:  # noqa: BLE001
            be = "?"
        return {"calls": self.rpc.calls, "bytes_out": self.rpc.bytes_out, "bytes_in": self.rpc.bytes_in,
                "connects": self.rpc.connects, "lag_retries": self.lag_retries, "proof_rounds": self.proof_rounds,
                "cached_answers": self.cached_answers, "account_only_answers": self.account_only,
                "headers_linked": self.headers_linked, "resyncs": self.resyncs, "ecc_backend": be, **STATS}
