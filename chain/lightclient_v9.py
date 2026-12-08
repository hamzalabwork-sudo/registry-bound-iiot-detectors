"""Ledger reader v9 = the v8 reader (lightclient_v8.ProofReaderV8) with the round-8 TARGETED fixes only.

  A1  (R6 M1) FORGING BOUND. v8 counted distinct sealers over the whole tip window (c + floor(N/2) + 1 headers),
      which may begin with honest pre-fork blocks, so colluders needed only min(c, floor(N/2)) + 1 keys (N = 6, c = 2:
      3 of 6). v9 rule, for every N:
        * c_eff = max(c configured, c signed in the anchor / re-anchor body ("confirmations", optional),
          floor(N/2)); an anchor or re-anchor whose SIGNED confirmations field is below floor(N/2) for the sealer set
          it names is refused (ANCHOR_INVALID) - enforced at construction and at every re-anchor;
        * the confirmed block T and its c_eff confirmations (the c_eff + 1 consecutive headers T..head that a fork
          must contain to place a forged state root at T) must be sealed by >= floor(N/2) + 1 DISTINCT sealers of
          the anchored set (SEAL_INVALID otherwise), in full-link mode and in tip mode.
      Hence forging the confirmed state needs floor(N/2) + 1 sealer keys (with recency, c_eff >= floor(N/2) makes
      the c_eff + 1 headers carry >= floor(N/2) + 1 distinct sealers; the explicit count is defence in depth).
  A2  (R6 M2) FORK DETECTION THAT DOES NOT LAPSE.
        * DESCENT: a tip sync links the whole gap from the confirmed checkpoint (n0, h0) to the tip window by
          parent hashes (headers hash-checked, seals not recovered) when the gap is <= descent_link_max headers
          (default 4096); above that the node's header n0 is re-fetched and must equal h0 (descent then unproven -
          event DESCENT_UNPROVEN; stated limit).
        * EVIDENCE + LATCH: when the node's chain conflicts with the confirmed checkpoint (its header at n0 differs
          and is itself c_eff-confirmed by validly sealed, linked, recency-correct headers of the anchored set), the
          reader keeps both sealed branches (its own confirmed header n0 + its c_eff confirmations, and the node's)
          as portable evidence and LATCHES: every later read fails FORK_LATCHED until a k-signed re-anchor. A
          conflict without such evidence (fewer than c_eff sealed confirmations on the other branch) is refused
          FORK as in v8 (not latched: no keyless node can latch a gateway). Evidence can be pushed / gossiped
          (type "fork-evidence"); a receiving reader verifies both branches against ITS anchored sealer set and
          latches too.
  A3  (R6 M3) MONOTONE SECURE CLOCK. now() = max(wall, clock_base + monotonic time since the last accept); at every
      accept clock_base = max(now(), T.ts) - an accept never moves now() backwards and never discards elapsed
      monotonic time (v8 reset the base to the header time, so a slow drip of genuine headers kept the visible age at
      0-2 s while the real lag grew). max_block_ts keeps its v8 meaning (newest header time seen).
  A4  (R2 M1) PUSHED REVOCATIONS EXPIRE. A pushed revocation is accepted only if its signed deadline >= secure now()
      (the contract's relay rule block.timestamp <= deadline, with the gateway's secure time in place of the block
      time). A carried rotation record must have deadline >= the signed time of the reader's last confirmed block
      (a rotation relayed after the reader's last verified view must have been relayable then). Withdrawals are a
      relay stop on chain only: the push path (no network) does not see them; a withdrawn but unexpired revocation is
      still accepted when pushed (stated rule: the deadline is the bound; approvers use short deadlines).
Everything else is unchanged from v8.
"""
import time

import rlp
from eth_utils import keccak

import lightclient_v8 as L8
from lightclient_v4 import OPTIONAL, Header, ReadError, header_fields
from lightclient_v6 import epoch_len, to_checksum_address
from lightclient_v4 import EMPTY_TRIE, Rpc, _b, mpt_get, recover_words  # noqa: F401  (re-exported as in v8)
from lightclient_v6 import (K_REVOKE, K_ROTATE, MAX_SIGS, ZERO_ADDR, action_digest, check_sig_format,  # noqa: F401
                            recover65)
from lightclient_v7 import (K_RELEASE, REANCHOR_SCHEMA_V7, REANCHOR_TAG, MacStateV6, addr_key, anchor_digest,  # noqa
                            canon, check_anchor, group_track, own_track)
from lightclient_v8 import (DEFAULT_HEAD_SLACK, DEFAULT_MAX_BLOCKS_PER_S, DEFAULT_MAX_RESPONSE,  # noqa: F401
                            DEFAULT_READ_DEADLINE_S, RpcV8, make_anchor, make_reanchor_v7)

DEFAULT_DESCENT_LINK_MAX = 4096
_FIXED = ["parentHash", "sha3Uncles", "miner", "stateRoot", "transactionsRoot", "receiptsRoot", "logsBloom",
          "difficulty", "number", "gasLimit", "gasUsed", "timestamp", "extraData", "mixHash", "nonce"]
_INTS = {"difficulty", "number", "gasLimit", "gasUsed", "timestamp"}


def hdr_rlp(blk):
    """Compact, portable form of a header: hex of rlp(header fields)."""
    return rlp.encode(header_fields(blk)).hex()


def hdr_from_rlp(hx):
    """Inverse of hdr_rlp -> a block dict that lightclient_v4.Header accepts (hash recomputed from the fields)."""
    raw = bytes.fromhex(hx)
    fields = rlp.decode(raw)
    names = _FIXED + [k for k, _ in OPTIONAL]
    kinds = {k: ("i" if k in _INTS else "b") for k in _FIXED}
    kinds.update(dict(OPTIONAL))
    if not isinstance(fields, list) or not 15 <= len(fields) <= len(names):
        raise ValueError("header rlp: field count")
    blk = {}
    for name, v in zip(names, fields):
        if not isinstance(v, bytes):
            raise ValueError("header rlp: nested field")
        blk[name] = hex(int.from_bytes(v, "big")) if kinds[name] == "i" else "0x" + v.hex()
    blk["hash"] = "0x" + keccak(raw).hex()
    return blk


class ProofReaderV9(L8.ProofReaderV8):
    backend = "evm-proof-v9"

    def __init__(self, anchor_doc, url, descent_link_max=DEFAULT_DESCENT_LINK_MAX, **kw):
        super().__init__(anchor_doc, url, **kw)
        self.descent_link_max = int(descent_link_max)
        self.c_configured = int(self.c)
        self.c_signed = None
        self.fork_latch = None                  # {"t", "height", "evidence"} once latched (persisted)
        self.ckpt_chain = None                  # rlp hex of the confirmed header + its c confirmations (persisted)
        self.descent_linked = self.descent_unproven = self.fork_refusals = self.evidence_accepted = 0
        self.seal_count_refusals = 0
        self._cur_head = None
        a = self.anchor
        signed_c = a.get("confirmations")
        st = self.state
        restored = st is not None and st.status == "ok" and st.data.get("anchor") == self.anchor_sha256
        if restored:
            d = st.data
            self.fork_latch = d.get("fork_latch")
            self.ckpt_chain = d.get("ckpt_chain")
            if "c_signed" in d:
                signed_c = d.get("c_signed")
        self._apply_c(signed_c, len(self.signers))
        self._clock_base = float(self.max_block_ts)          # A3: monotone clock base (see now())

    # ------------------------------------------------------------------ A1 confirmations from N
    def _need_c(self, n):
        return n // 2 if self.mode == "clique" else 0

    def _apply_c(self, signed_c, n):
        need = self._need_c(n)
        if signed_c is not None:
            try:
                signed_c = int(signed_c)
            except (TypeError, ValueError):
                raise ReadError("ANCHOR_INVALID", "confirmations field malformed") from None
            if signed_c < need or signed_c > 1024:
                raise ReadError("ANCHOR_INVALID", f"signed confirmations {signed_c} < floor(N/2) = {need} for "
                                                  f"N = {n} sealers (forging would need fewer than a majority)")
        self.c_signed = signed_c
        self.c = max(self.c_configured, signed_c or 0, need)

    # ------------------------------------------------------------------ persistence (v8 fields + v9 fields)
    def _persist(self, important=True):
        if self.state is None or getattr(self, "retired", False):
            return
        with self._ext_lock:
            rev = dict(self.revoked_ext)
            latch = getattr(self, "fork_latch", None)
            self._ext_dirty = False
        self.state.save({"anchor": self.anchor_sha256, "address": self.address,
                         "ckpt_number": self.ckpt[0] if self.ckpt else None,
                         "ckpt_hash": self.ckpt[1].hex() if self.ckpt else None, "ckpt_ts": self.ckpt_ts,
                         "sealers": self.signers, "recent": self.recent, "max_block": self.max_block,
                         "max_block_ts": self.max_block_ts, "sets": {str(e): v for e, v in self.sets.items()},
                         "floors": self.floors, "floor_assign": self.floor_assign, "floor_epoch": self.floor_epoch,
                         "revoked_ext": rev, "seen": self.seen, "accepted": self.accepted,
                         "reanchors": self.reanchors, "reanchor_seq": getattr(self, "reanchor_seq", 0),
                         "reanchor_ckpt_n": getattr(self, "reanchor_ckpt_n", -1),
                         "reanchor_issued": getattr(self, "reanchor_issued", 0),
                         "trust_issued": getattr(self, "trust_issued", 0),
                         "superseded": getattr(self, "superseded", {}),
                         "track_active": getattr(self, "track_active", {}),
                         "fork_latch": latch, "ckpt_chain": getattr(self, "ckpt_chain", None),
                         "c_signed": getattr(self, "c_signed", None)}, important=important)

    # ------------------------------------------------------------------ A3 monotone secure clock
    def now(self):
        wall = float(self.wall())
        base = getattr(self, "_clock_base", None)
        if base is None:                                      # during the v6 constructor
            base = float(self.max_block_ts)
        if self._mono_at_max is None:
            return max(wall, base)
        return max(wall, base + (time.monotonic() - self._mono_at_max))

    def _accept(self, T):
        base = max(self.now(), float(T.ts))                   # never backwards, elapsed time kept
        if T.number >= self.max_block:
            self.max_block, self.max_block_ts = T.number, max(self.max_block_ts, T.ts)
        self._clock_base, self._mono_at_max = base, time.monotonic()
        if self.cold and T.ts > self.cold_floor:
            self.cold = False
            self.events.append(("TIME_FRESH", f"block {T.number} ts {T.ts} > cold floor {self.cold_floor}",
                                time.time()))
        self._persist(important=False)

    # ------------------------------------------------------------------ A2 evidence, latch
    def _chain_ok(self, hs):
        """hs: consecutive sealed headers -> None if linked, seal / difficulty / recency correct for the anchored set
        and time-ordered; else the reason."""
        recent, prev = [], None
        for h in hs:
            if prev is not None and (h.parent != prev.hash or h.number != prev.number + 1 or h.ts < prev.ts):
                return f"not linked at {h.number}"
            try:
                recent = self._check_signer(h, recent)
            except ReadError as ex:
                return f"{ex.code} at {h.number}"
            prev = h
        return None

    def _latch(self, height, theirs, why):
        ev = {"type": "fork-evidence", "chain_id": self.chain_id, "registry": self.address, "height": int(height),
              "ours": list(self.ckpt_chain) if self.ckpt_chain else None,
              "ours_hash": "0x" + self.ckpt[1].hex() if self.ckpt else None,
              "theirs": [hdr_rlp(h.raw) for h in theirs], "why": why[:120]}
        with self._ext_lock:
            if self.fork_latch is None:
                self.fork_latch = {"t": time.time(), "height": int(height), "evidence": ev}
                self._ext_dirty = True
        self.evidence.append({"kind": "fork", "t": time.time(), "evidence": ev})
        self.events.append(("FORK_LATCHED", f"height {height}: {why[:100]}", time.time()))
        try:
            self._persist()
        except Exception:  # noqa: BLE001
            pass

    def _conflict(self, n0, h0, why):
        """The node's chain conflicts with the confirmed checkpoint (n0, h0). Latch only with evidence: the node's
        header n0 differs from h0 and carries c sealed, linked, recency-correct confirmations. Always raises."""
        self.fork_refusals += 1
        head = self._cur_head
        if self.mode != "clique" or head is None or head < n0 + self.c:
            raise ReadError("FORK", f"{why} (other branch below {self.c} confirmations: not latched)")
        try:
            hs = self._fetch(range(n0, n0 + self.c + 1))
        except ReadError as ex:
            raise ReadError("FORK", f"{why} (evidence unavailable: {ex.code})") from None
        bad = self._chain_ok(hs)
        if hs[0].hash == h0 or bad:
            raise ReadError("FORK", f"{why} (no sealed conflicting branch: {bad or 'same header'})")
        self._latch(n0, hs, why)
        raise ReadError("FORK", f"{why}; conflicting c-confirmed sealed header at {n0}: LATCHED until a k-signed "
                                "re-anchor (evidence kept)")

    def evidence_out(self):
        """The latched evidence (for the supervisor's alert and gossip) or None."""
        la = self.fork_latch
        return None if la is None else la.get("evidence")

    def accept_fork_evidence(self, ev):
        """Verify pushed / gossiped evidence against THIS reader's anchored sealer set; latch if it shows two
        conflicting c-confirmed sealed branches at the same height."""
        if self.mode != "clique":
            raise ReadError("EVIDENCE_INVALID", "fork evidence needs a clique reader")
        try:
            if int(ev["chain_id"]) != self.chain_id or to_checksum_address(ev["registry"]) != self.address:
                raise ReadError("EVIDENCE_INVALID", "evidence for another chain / registry")
            ours, theirs = ev["ours"], ev["theirs"]
            if not (isinstance(ours, list) and isinstance(theirs, list)) or not (
                    self.c + 1 <= len(ours) <= 64 and self.c + 1 <= len(theirs) <= 64):
                raise ReadError("EVIDENCE_INVALID", f"each branch needs {self.c + 1}..64 headers")
            a = [Header(hdr_from_rlp(x), True) for x in ours]
            b = [Header(hdr_from_rlp(x), True) for x in theirs]
        except ReadError:
            raise
        except Exception as ex:  # noqa: BLE001
            raise ReadError("EVIDENCE_INVALID", f"malformed: {type(ex).__name__}") from None
        if a[0].number != b[0].number or a[0].hash == b[0].hash:
            raise ReadError("EVIDENCE_INVALID", "branches do not conflict at one height")
        for name, br in (("ours", a), ("theirs", b)):
            bad = self._chain_ok(br)
            if bad:
                raise ReadError("EVIDENCE_INVALID", f"{name} branch: {bad}")
        if self.fork_latch is None:
            with self._ext_lock:
                if self.fork_latch is None:
                    self.fork_latch = {"t": time.time(), "height": a[0].number, "evidence": dict(ev),
                                       "via": str(ev.get("via", "external"))[:16]}
                    self._ext_dirty = True
            self.evidence_accepted += 1
            self.events.append(("FORK_LATCHED", f"height {a[0].number}: pushed evidence", time.time()))
            if self._lock.acquire(blocking=False):
                try:
                    self._persist()
                finally:
                    self._lock.release()
        return "fork-evidence", a[0].number

    # ------------------------------------------------------------------ headers: conflict detection
    def _header_at(self, n, h):
        blk = self.rpc.call("eth_getBlockByNumber", [hex(n), False])
        self.headers_fetched += 1
        H = Header(blk, self.mode == "clique")
        if H.hash != h:
            if self.ckpt and n == self.ckpt[0]:
                self._conflict(n, h, f"checkpoint {n} changed")
            raise ReadError("FORK", f"checkpoint {n} changed")
        return H

    def _link_full(self, n0, h0, ts0, head):
        """lightclient_v6 _link_full; a first new header that does not extend the CONFIRMED checkpoint goes to the
        A2 conflict path (evidence + latch when the other branch is c-confirmed)."""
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
                if h.number == n0 + 1 and prev == h0:
                    self._conflict(n0, h0, f"block {h.number} does not extend the confirmed checkpoint {n0}")
                raise ReadError("FORK", f"block {h.number} does not extend the confirmed chain")
            self._time_ok(h, prev_ts)
            recent = self._check_signer(h, recent)
            prev, prev_ts, prev_n = h.hash, h.ts, h.number
        self.headers_linked += len(new)
        return have + new

    def _fetch_plain(self, numbers):
        """Headers with the hash check only (no seal recovery): used to LINK a tip-sync gap to the checkpoint."""
        numbers = list(numbers)
        out = []
        for i in range(0, len(numbers), self.link_batch):
            chunk = numbers[i:i + self.link_batch]
            for attempt in range(7):
                self._check_deadline()
                blks = self.rpc.batch([("eth_getBlockByNumber", [hex(n), False]) for n in chunk])
                if all(blk is not None for blk in blks):
                    break
                self.lag_retries += 1
                self._sleep(0.5)
            else:
                raise ReadError("UNREACHABLE", "header missing on the serving node (lagging node)")
            out += [Header(blk, False) for blk in blks]
        self.headers_fetched += len(out)
        if [h.number for h in out] != numbers:
            raise ReadError("HEADER_BATCH_INCOMPLETE", f"asked {len(numbers)} headers, got {len(out)}")
        return out

    def _tip_sync(self, n0, ts0, head):
        """v8 tip sync + A2 descent from the confirmed checkpoint (linked gap) + A1 confirmed-tail sealer count."""
        lim = max(1, len(self.signers) // 2)
        win = self.c + lim + 1
        lo = max(n0 + 1, head - win + 1)
        h0 = self.ckpt[1]
        E = epoch_len()
        gap = lo - 1 - n0
        linked = gap <= self.descent_link_max
        if linked:
            gh = self._fetch_plain(range(n0 + 1, lo)) if gap > 0 else []
            prev = h0
            for h in gh:
                if h.parent != prev:
                    if h.number == n0 + 1:
                        self._conflict(n0, h0, f"tip-sync gap: block {h.number} does not extend the confirmed "
                                                f"checkpoint {n0}")
                    raise ReadError("FORK", f"tip-sync gap not linked at block {h.number} (inconsistent answers)")
                prev = h.hash
            ep = [h for h in gh if h.number % E == 0]
            for hp in ep:
                h = Header(hp.raw, self.mode == "clique")
                if self.mode == "clique" and (h.signer not in self.signers or h.signer_list() != self.signers):
                    raise ReadError("SIGNER_SET_CHANGED", f"epoch block {h.number} lists another signer set")
                if h.ts < ts0:
                    raise ReadError("HEADER_TIME", f"epoch block {h.number} older than the checkpoint")
            link_to = prev
            n_ep = len(ep)
        else:
            H0 = self._fetch_plain([n0])[0]
            if H0.hash != h0:
                self._conflict(n0, h0, f"checkpoint {n0} differs on the serving node (gap {gap} > descent bound)")
            first = ((n0 + 1 + E - 1) // E) * E
            epn = list(range(first, lo, E))
            for h in (self._fetch(epn) if epn else []):
                if self.mode == "clique" and (h.signer not in self.signers or h.signer_list() != self.signers):
                    raise ReadError("SIGNER_SET_CHANGED", f"epoch block {h.number} lists another signer set")
                if h.ts < ts0:
                    raise ReadError("HEADER_TIME", f"epoch block {h.number} older than the checkpoint")
            link_to = None
            n_ep = len(epn)
        hs = self._fetch(range(lo, head + 1))
        recent, prev, prev_ts = [], link_to, ts0
        for h in hs:
            if prev is not None and h.parent != prev:
                if link_to is not None and h is hs[0] and h.number == n0 + 1:
                    self._conflict(n0, h0, f"tip window block {h.number} does not extend the confirmed "
                                            f"checkpoint {n0}")
                raise ReadError("FORK", f"tip window not linked at block {h.number}")
            self._time_ok(h, prev_ts)
            recent = self._check_signer(h, recent)
            prev, prev_ts = h.hash, h.ts
        if self.mode == "clique" and len({h.signer for h in hs}) < lim + 1:
            raise ReadError("SEAL_INVALID", "tip window sealed by too few distinct sealers")
        if linked:
            self.descent_linked += 1
        else:
            self.descent_unproven += 1
            self.events.append(("DESCENT_UNPROVEN", f"gap {gap} > {self.descent_link_max}: checkpoint {n0} "
                                                    "re-checked on the node only", time.time()))
        self.resyncs += 1
        self.headers_linked += len(hs)
        self.events.append(("TIP_SYNC", f"gap {head - n0}: {len(hs)} tip headers + {n_ep} epoch headers; "
                                        f"descent {'linked over ' + str(gap) + ' headers' if linked else 'unproven'}",
                            time.time()))
        return hs

    def _check_confirmed_tail(self, hs, T):
        """A1: T and its c confirmations must be sealed by >= floor(N/2) + 1 distinct sealers."""
        if self.mode != "clique":
            return
        tail = [h for h in hs if h.number >= T.number]
        need = len(self.signers) // 2 + 1
        got = len({h.signer for h in tail})
        if got < need:
            self.seal_count_refusals += 1
            raise ReadError("SEAL_INVALID", f"confirmed block {T.number} and its {len(tail) - 1} confirmations "
                                            f"sealed by {got} distinct sealers < {need} = floor(N/2) + 1")

    def _sync_v8(self):
        """lightclient_v8._sync_v8 with the v9 rules (latch, descent, confirmed-tail sealer count, evidence)."""
        if self.fork_latch is not None:
            raise ReadError("FORK_LATCHED", f"fork evidence at height {self.fork_latch.get('height')} latched; a "
                                            "k-signed re-anchor is needed")
        if not self._chain_checked:
            cid = int(self.rpc.call("eth_chainId", []), 16)
            if cid != self.chain_id:
                raise ReadError("CHAIN_ID", f"{cid} != {self.chain_id}")
            self._chain_checked = True
        raw = self.rpc.call("eth_blockNumber", [])
        if not isinstance(raw, str) or not raw.startswith("0x") or len(raw) > 20:
            raise ReadError("MALFORMED_RESPONSE", f"eth_blockNumber answer {str(raw)[:40]!r}")
        head = int(raw, 16)
        if self.ckpt is None:
            if self.mode == "clique":
                raise ReadError("ANCHOR_INVALID", "no checkpoint: a clique gateway needs the anchor's checkpoint")
            g = Header(self.rpc.call("eth_getBlockByNumber", ["0x0", False]), False)
            self.ckpt, self.ckpt_ts = (0, g.hash), g.ts
        bound = self.head_bound()
        if head > bound:
            self.head_refused += 1
            raise ReadError("HEAD_IMPLAUSIBLE", f"node head {head} > {bound} = last trusted block {self.ckpt[0]} + "
                                                f"{self.max_blocks_per_s:g} blocks/s x elapsed + {self.head_slack}")
        n0, h0 = self.ckpt
        self._cur_head = head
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
            self._check_confirmed_tail(hs, T)
            self.recent = (self.recent + [h.signer for h in conf if h.signer])[-lim:] if self.mode == "clique" else []
        else:
            hs = self._tip_sync(n0, self.ckpt_ts, head)
            T = [h for h in hs if h.number <= head - self.c][-1]
            self._check_confirmed_tail(hs, T)
            self.recent = [h.signer for h in hs if h.number <= T.number and h.signer][-lim:] \
                if self.mode == "clique" else []
        self.pending = [h for h in hs if h.number > T.number]
        self.pending_recent = (self.recent + [h.signer for h in self.pending if h.signer])[-lim:] \
            if self.mode == "clique" else []
        if self.mode == "clique":
            self.ckpt_chain = [hdr_rlp(T.raw)] + [hdr_rlp(h.raw) for h in self.pending[:self.c]]
        self.ckpt, self.ckpt_ts = (T.number, T.hash), T.ts
        self._accept(T)
        return T

    def sync(self):
        """v8 sync (A10 anchor-age wrapper, one deadline per call) with the v9 clock base in the snapshot."""
        opened = self._begin()
        try:
            if self.max_anchor_age_s is None:
                return self._sync_v8()
            t_trust = max(self.trust_issued, int(self.ckpt_ts or 0))
            saved = (self.ckpt, self.ckpt_ts, list(self.recent), list(self.pending), list(self.pending_recent),
                     self.max_block, self.max_block_ts, self._mono_at_max, self.cold, self._clock_base,
                     self.ckpt_chain)
            T = self._sync_v8()
            age = max(float(self.wall()), float(T.ts)) - t_trust
            if age > self.max_anchor_age_s:
                (self.ckpt, self.ckpt_ts, self.recent, self.pending, self.pending_recent, self.max_block,
                 self.max_block_ts, self._mono_at_max, self.cold, self._clock_base, self.ckpt_chain) = saved
                self.last = None
                self._persist()
                raise ReadError("ANCHOR_STALE", f"trust {age:.0f} s old > max_anchor_age "
                                                f"{self.max_anchor_age_s:.0f} s: a fresh signed re-anchor is needed")
            return T
        finally:
            self._end(opened)

    # ------------------------------------------------------------------ A1 / A2 re-anchor
    def reanchor(self, doc):
        """v7 monotonic re-anchor + A1 (signed confirmations >= floor(N/2) of the NEW sealer set, c_eff derived) +
        A2 (a successful re-anchor clears the fork latch)."""
        try:
            b = doc["body"]
            n_new = len(b["sealers"])
            signed_c = b.get("confirmations")
        except Exception as ex:  # noqa: BLE001
            raise ReadError("ANCHOR_INVALID", f"re-anchor malformed: {type(ex).__name__}") from None
        need = self._need_c(n_new)
        if signed_c is not None:
            try:
                if int(signed_c) < need:
                    raise ReadError("ANCHOR_INVALID", f"re-anchor: signed confirmations {signed_c} < floor(N/2) = "
                                                      f"{need} for N = {n_new} sealers")
            except (TypeError, ValueError):
                raise ReadError("ANCHOR_INVALID", "re-anchor: confirmations field malformed") from None
        out = super().reanchor(doc)                  # signature / schema / monotonicity checks; sets the sealers
        with self._lock:
            self._apply_c(signed_c, len(self.signers))
            with self._ext_lock:
                cleared = self.fork_latch is not None
                self.fork_latch = None
            self.ckpt_chain = None
            if cleared:
                self.events.append(("FORK_LATCH_CLEARED", f"re-anchor seq {self.reanchor_seq}", time.time()))
            self._persist()
        return out

    # ------------------------------------------------------------------ A4 push channel: deadlines
    def accept_external(self, msg):
        if isinstance(msg, dict) and msg.get("type") == "fork-evidence":
            return self.accept_fork_evidence(msg)
        if isinstance(msg, dict) and msg.get("type") == "revocation":
            try:
                dl = int(msg["deadline"])
            except Exception:  # noqa: BLE001
                dl = None                             # malformed: the v8 path refuses it
            if dl is not None:
                now = self.now()
                if dl < now:
                    raise ReadError("SIGNATURE_EXPIRED", f"pushed revocation deadline {dl} < secure now {now:.0f}")
            rots = msg.get("rotations")
            if isinstance(rots, list):
                floor_ts = int(self.ckpt_ts or 0)
                for i, r in enumerate(rots):
                    try:
                        rdl = int(r["auth"]["deadline"])
                    except Exception:  # noqa: BLE001
                        continue                      # malformed: the v8 path refuses it
                    if rdl < floor_ts:
                        raise ReadError("SIGNATURE_EXPIRED", f"carried rotation {i}: deadline {rdl} < the signed time "
                                                             f"{floor_ts} of the last confirmed block (could not have "
                                                             "been relayed after the reader's last verified view)")
        return super().accept_external(msg)

    def bandwidth(self):
        b = super().bandwidth()
        b.update(c_eff=self.c, descent_linked=self.descent_linked, descent_unproven=self.descent_unproven,
                 fork_refusals=self.fork_refusals, fork_latched=self.fork_latch is not None,
                 seal_count_refusals=self.seal_count_refusals)
        return b
