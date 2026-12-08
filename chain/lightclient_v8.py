"""Ledger reader v8 = the v7 reader (lightclient_v7.ProofReaderV7) with the round-7 TARGETED fixes only.

  A1  (R2 M2, R6 M3) head inflation and RPC robustness:
      * HEAD BOUND: the node-reported head must satisfy head <= n0 + ceil(max_blocks_per_s * elapsed) + head_slack, where
        n0 / ts0 are the last TRUSTED (confirmed) block and its signed time and elapsed = secure now() - ts0. A larger
        head is refused (ReadError HEAD_IMPLAUSIBLE) before anything is fetched or iterated; nothing is advanced.
      * the epoch headers inside a tip-sync gap are computed ARITHMETICALLY (range with step EPOCH_LEN); no Python loop
        over the integers of a gap remains.
      * RESPONSE CAP: every RPC answer is read in chunks and refused above max_response_bytes (RESPONSE_TOO_LARGE),
        also when it announces a larger Content-Length.
      * OVERALL DEADLINE: every registry read (verify / sync) has ONE wall-clock deadline (read_deadline_s, monotonic):
        a timer shuts the socket down when it passes (a drip-feeding node cannot hold a read open by sending one byte
        per socket timeout), every retry loop checks it, and the read fails READ_DEADLINE. A read that cannot get the
        reader lock within the deadline fails READ_BUSY.
      * pushed revocations NEVER wait for the reader lock (see A3): they use a separate small lock and need no network.
      (The supervisor's watchdog that restarts a stuck reader is in gateway_v8.)
  A3  (R2 M3, M4) revocation suppression:
      * REVOCATIONS ARE MONOTONE: any valid k-signed revocation of a manifest revokes it, whatever its counter. Two
        revocation digests under one (epoch, R, counter) are both valid (concurrent signing is the expected case in this
        contract); the collision is recorded as an event / evidence but NEVER raises. Pushed revocations do not enter
        the `seen` map at all. Equivocation detection is kept for the A class (releases, assignments, rotations), where
        it cannot suppress a revocation: in _verify_at a revocation of the queried manifest is checked FIRST, before
        the approver-set following and the release checks, and a verified revocation is recorded as terminal
        (revoked_ext, persisted) - a later read error, a hidden flag or a rollback cannot un-revoke it.
      * ROTATION CHAIN ON THE PUSH CHANNEL: a pushed revocation may carry the k-signed rotation records ("rotations")
        from the reader's newest verified set E to E' (record e signed by k of set e-1 at counter hwA + 1, exactly the
        registry's rule A5). The revocation is then accepted iff k members of set E' signed it. The push rule stays
        "current set only": current = the newest set the reader can verify (registry read or carried chain). Carried
        sets are used ONLY for that pushed revocation (never adopted, never used for releases).
Everything else (A3/A4/A9/A10/A11 of v7, secure time, tip sync rule, proof economy) is unchanged.
"""
import json
import math
import socket
import threading
import time

from eth_abi import encode as abi_encode
from eth_utils import keccak

import lightclient_v6 as L6
import lightclient_v7 as L7
from lightclient_v4 import EMPTY_TRIE, Header, ReadError, Rpc, _b, mpt_get, recover_words  # noqa: F401
from lightclient_v6 import (K_REVOKE, K_ROTATE, MAX_SIGS, ZERO_ADDR, action_digest, check_sig_format,  # noqa: F401
                            epoch_len, recover65, to_checksum_address)
from lightclient_v7 import (K_RELEASE, REANCHOR_SCHEMA_V7, REANCHOR_TAG, MacStateV6, addr_key, anchor_digest,  # noqa: F401
                            canon, check_anchor, group_track, make_anchor, make_reanchor_v7, own_track)

DEFAULT_READ_DEADLINE_S = 30.0
DEFAULT_MAX_RESPONSE = 8 << 20
DEFAULT_MAX_BLOCKS_PER_S = 10.0
DEFAULT_HEAD_SLACK = 1024
MAX_PUSH_ROTATIONS = 8
NO_RETRY = ("READ_DEADLINE", "RESPONSE_TOO_LARGE", "HEAD_IMPLAUSIBLE")


class _TooLarge(Exception):
    pass


class RpcV8(Rpc):
    """lightclient_v4.Rpc with a response-size cap and an overall (not per-socket) deadline."""

    def __init__(self, url, timeout=10.0, proxy=None, max_response_bytes=DEFAULT_MAX_RESPONSE):
        super().__init__(url, timeout, proxy)
        self.max_response_bytes = int(max_response_bytes)
        self.deadline = None                         # absolute time.monotonic() of the current read, or None
        self.deadline_hits = self.oversize = 0

    def remaining(self):
        return None if self.deadline is None else self.deadline - time.monotonic()

    def check_deadline(self):
        r = self.remaining()
        if r is not None and r <= 0:
            self.deadline_hits += 1
            raise ReadError("READ_DEADLINE", "registry read exceeded its overall wall-clock deadline")

    def _close(self):
        try:
            self._conn.close()
        except Exception:  # noqa: BLE001
            pass
        self._conn = None

    def _post(self, body):
        data = json.dumps(body).encode()
        cap = self.max_response_bytes
        with self._lock:
            for attempt in range(2):
                self.check_deadline()
                rem = self.remaining()
                fired = [False]
                timer = None
                try:
                    if self._conn is None:
                        self._conn = self._connect()
                    conn = self._conn
                    if rem is not None:
                        conn.timeout = max(0.05, min(self.timeout, rem))

                        def _kill(c=conn):
                            fired[0] = True
                            try:
                                s = c.sock
                                if s is not None:
                                    s.shutdown(socket.SHUT_RDWR)
                            except Exception:  # noqa: BLE001
                                pass
                        timer = threading.Timer(max(0.0, rem), _kill)
                        timer.daemon = True
                        timer.start()
                    conn.request("POST", self.path, body=data, headers={"Content-Type": "application/json"})
                    resp = conn.getresponse()
                    cl = resp.getheader("Content-Length")
                    if cl is not None and cl.strip().isdigit() and int(cl) > cap:
                        raise _TooLarge(int(cl))
                    buf = bytearray()
                    while True:
                        chunk = resp.read1(65536)
                        if not chunk:
                            break
                        buf += chunk
                        if len(buf) > cap:
                            raise _TooLarge(len(buf))
                    if fired[0]:
                        raise OSError("deadline")
                    if resp.status != 200:
                        raise OSError(f"HTTP {resp.status}")
                    out = bytes(buf)
                    break
                except _TooLarge as ex:
                    self._close()
                    self.oversize += 1
                    raise ReadError("RESPONSE_TOO_LARGE", f"RPC answer larger than {cap} bytes ({ex.args[0]}+)") \
                        from None
                except Exception as ex:  # noqa: BLE001
                    self._close()
                    if fired[0] or (self.remaining() is not None and self.remaining() <= 0):
                        self.deadline_hits += 1
                        raise ReadError("READ_DEADLINE", "registry read exceeded its overall wall-clock deadline "
                                                         f"({type(ex).__name__})") from None
                    if attempt == 1:
                        raise ReadError("UNREACHABLE", f"{type(ex).__name__}: {str(ex)[:80]}") from None
                finally:
                    if timer is not None:
                        timer.cancel()
            self.bytes_out += len(data)
            self.bytes_in += len(out)
            self.calls += 1
        try:
            return json.loads(out)
        except ValueError:
            raise ReadError("MALFORMED_RESPONSE", "RPC answer is not JSON") from None


class ProofReaderV8(L7.ProofReaderV7):
    backend = "evm-proof-v8"

    def __init__(self, anchor_doc, url, read_deadline_s=DEFAULT_READ_DEADLINE_S,
                 max_response_bytes=DEFAULT_MAX_RESPONSE, max_blocks_per_s=DEFAULT_MAX_BLOCKS_PER_S,
                 head_slack=DEFAULT_HEAD_SLACK, **kw):
        self._ext_lock = threading.Lock()
        self.retired = False
        self._ext_dirty = False
        super().__init__(anchor_doc, url, **kw)
        old = self.rpc
        self.rpc = RpcV8(old.url, old.timeout, old.proxy, max_response_bytes)
        self.read_deadline_s = float(read_deadline_s)
        self.max_blocks_per_s = float(max_blocks_per_s)
        self.head_slack = int(head_slack)
        self.head_refused = self.revocation_collisions = 0

    # ------------------------------------------------------------------ persistence (v7 fields; ext-safe snapshot)
    def _persist(self, important=True):
        if self.state is None or getattr(self, "retired", False):
            return
        with self._ext_lock:
            rev = dict(self.revoked_ext)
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
                         "track_active": getattr(self, "track_active", {})}, important=important)

    # ------------------------------------------------------------------ A1 deadline bookkeeping
    def _begin(self):
        """-> True if this call opened the deadline (and must close it)."""
        if getattr(self.rpc, "deadline", None) is None:
            self.rpc.deadline = time.monotonic() + self.read_deadline_s
            return True
        return False

    def _end(self, opened):
        if opened:
            self.rpc.deadline = None

    def _remaining(self):
        dl = getattr(self.rpc, "deadline", None)
        return None if dl is None else dl - time.monotonic()

    def _check_deadline(self):
        """Also for test RPC doubles without RpcV8's own check."""
        r = self._remaining()
        if r is not None and r <= 0:
            if hasattr(self.rpc, "deadline_hits"):
                self.rpc.deadline_hits += 1
            raise ReadError("READ_DEADLINE", "registry read exceeded its overall wall-clock deadline")

    def _sleep(self, s):
        self._check_deadline()
        r = self._remaining()
        if r is not None:
            s = min(s, max(0.0, r))
        time.sleep(s)

    # ------------------------------------------------------------------ A1 retry loops honour the deadline
    def _fetch(self, numbers):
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
            out += [Header(blk, self.mode == "clique") for blk in blks]
        self.headers_fetched += len(out)
        if [h.number for h in out] != numbers:                    # v7 A11 finding: exact batches only
            raise ReadError("HEADER_BATCH_INCOMPLETE", f"asked {len(numbers)} headers "
                                                       f"({numbers[0] if numbers else '-'}..), got {len(out)}")
        return out

    def _proof(self, T, slots):
        for attempt in range(7):
            try:
                self._check_deadline()
                r = self.rpc.call("eth_getProof", [self.address, ["0x" + s.to_bytes(32, "big").hex() for s in slots],
                                                   hex(T.number)])
                break
            except ReadError as ex:
                if ex.code in NO_RETRY or attempt == 6:
                    raise
                self.lag_retries += 1
                self._sleep(0.5)
        self.proof_rounds += 1
        acc = mpt_get(T.state_root, bytes.fromhex(self.address[2:]), [_b(x) for x in r["accountProof"]])
        if acc is None:
            raise ReadError("CODE_MISMATCH", "no account at the registry address")
        import rlp
        _nonce, _bal, sroot, chash = rlp.decode(acc)
        if chash != self.L.code_keccak:
            raise ReadError("CODE_MISMATCH", "account code is not ModelRegistryV6")
        return r, sroot

    # ------------------------------------------------------------------ A1 head bound + arithmetic epoch headers
    def head_bound(self):
        n0 = self.ckpt[0] if self.ckpt else 0
        ts0 = int(self.ckpt_ts or 0)
        elapsed = max(0.0, float(self.now()) - ts0)
        return n0 + int(math.ceil(self.max_blocks_per_s * elapsed)) + self.head_slack

    def _tip_sync(self, n0, ts0, head):
        win = self.c + max(1, len(self.signers) // 2) + 1
        lo = max(n0 + 1, head - win + 1)
        E = epoch_len()
        first = ((n0 + 1 + E - 1) // E) * E
        ep = list(range(first, lo, E))                       # arithmetic: no loop over the integers of the gap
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

    def _sync_v8(self):
        """lightclient_v6.ProofReaderV6.sync with the A1 head bound (checked before any fetch or iteration)."""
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

    def sync(self):
        """v7 A10 wrapper (anchor age bound) around the v8 sync; one overall deadline per call."""
        opened = self._begin()
        try:
            if self.max_anchor_age_s is None:
                return self._sync_v8()
            t_trust = max(self.trust_issued, int(self.ckpt_ts or 0))
            saved = (self.ckpt, self.ckpt_ts, list(self.recent), list(self.pending), list(self.pending_recent),
                     self.max_block, self.max_block_ts, self._mono_at_max, self.cold)
            T = self._sync_v8()
            age = max(float(self.wall()), float(T.ts)) - t_trust
            if age > self.max_anchor_age_s:
                (self.ckpt, self.ckpt_ts, self.recent, self.pending, self.pending_recent, self.max_block,
                 self.max_block_ts, self._mono_at_max, self.cold) = saved
                self.last = None
                self._persist()
                raise ReadError("ANCHOR_STALE", f"trust {age:.0f} s old > max_anchor_age "
                                                f"{self.max_anchor_age_s:.0f} s: a fresh signed re-anchor is needed")
            return T
        finally:
            self._end(opened)

    # ------------------------------------------------------------------ verify: bounded lock wait + overall deadline
    def verify(self, gateway, manifest_hash, now_ts=None):
        t0 = time.monotonic()
        if not self._lock.acquire(timeout=self.read_deadline_s):
            raise ReadError("READ_BUSY", "another registry read holds the reader longer than the read deadline")
        opened = False
        try:
            if getattr(self.rpc, "deadline", None) is None:
                self.rpc.deadline = t0 + self.read_deadline_s
                opened = True
            return self._verify_locked(gateway, manifest_hash)
        except ReadError:
            raise
        except Exception as ex:  # noqa: BLE001 - lying node: malformed proof / header / storage (v7 A11)
            self.events.append(("MALFORMED_RESPONSE", f"{type(ex).__name__}: {str(ex)[:120]}", time.time()))
            raise ReadError("MALFORMED_RESPONSE", f"{type(ex).__name__}: {str(ex)[:120]}") from None
        finally:
            self._end(opened)
            if self._ext_dirty:
                try:
                    self._persist()
                except Exception:  # noqa: BLE001
                    pass
            self._lock.release()

    def _verify_locked(self, gateway, manifest_hash):
        """lightclient_v6.ProofReaderV6.verify body (the caller holds the lock)."""
        self.reads += 1
        try:
            T = self.sync()
            key = (bytes(gateway), bytes(manifest_hash))
            if self.last and self.last[0] == T.number and self.last[1] == key:
                self.cached_answers += 1
                out = dict(self.last[3])
            elif self.last and self.last[1] == key and self.last_state_root == T.state_root:
                self.stateroot_reuse += 1
                out = dict(self.last[3])
            else:
                out = None
                if self.last and self.last[1] == key and self.acct_root is not None:
                    _r, sroot = self._proof(T, [])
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

    # ------------------------------------------------------------------ A3 monotone revocations
    def _note_seen(self, ep, cls, nonce, d):
        if cls != "R":
            return super()._note_seen(ep, cls, nonce, d)
        key = f"{ep}:{cls}:{nonce}"
        old = self.seen.get(key)
        if old is not None and old != d.hex():
            self.revocation_collisions += 1
            self.evidence.append({"key": key, "digests": [old, d.hex()], "t": time.time(),
                                  "kind": "revocation_counter_collision (both valid; revocations are monotone)"})
            self.events.append(("REVOCATION_COUNTER_COLLISION", key, time.time()))
            return False
        if old is None:
            self.seen[key] = d.hex()
            return True
        return False

    def _record_revoked(self, mh, via, ep=None):
        with self._ext_lock:
            if mh.hex() not in self.revoked_ext:
                self.revoked_ext[mh.hex()] = {"via": via, "epoch": ep, "t": time.time()}
                self._ext_dirty = True

    def _verify_at(self, T, gw, mh):
        """A3: a revocation of the queried manifest is checked FIRST (before set following and release checks); once
        verified it is terminal for this reader (recorded in revoked_ext)."""
        L = self.L
        gw, mh = bytes(gw), bytes(mh)
        gk = gw.hex()
        s_ep, s_rev = L.base["epoch"][0], L.mslot("revokedManifest", mh)
        slots = [s_ep, s_rev]
        if self.group_mode:
            s_track, s_asg = L.mslot("trackOf", gw), L.mslot("assignmentOf", gw)
            slots += [s_track, s_asg]
        v = self._prove(T, slots)
        epoch = L.word("epoch", v[s_ep])
        out = {"track": b"\0" * 32, "active_id": 0, "epoch": epoch, "block": T.number, "block_ts": T.ts, "id": 0,
               "version": 0, "expires_at": 0, "active_manifest": b"\0" * 32, "active_version": 0,
               "auth": {"signer": T.signer, "confirmations": self.c, "signatures_checked": True}}
        if v[s_rev]:                                     # v8 A3: revocation FIRST
            try:
                self._follow_sets(T, epoch)
            except ReadError as ex:                      # an A-class failure must not hide a verifiable revocation
                self.events.append(("SET_FOLLOW_FAILED_BEFORE_REVOCATION", f"{ex.code}: {ex.detail[:100]}",
                                    time.time()))
            self._check_revocation(T, mh)
            self._record_revoked(mh, "registry")
            out["code_static"] = 4
            # freeze 2 (SYSTEM fix found by the registered differential V8_diff_*): fill the informational fields as
            # the contract's verify() does for a REVOKED manifest (track, release id / version / expiry, active
            # release) - the supervisor's auto-reload uses active_manifest after a revocation. Read AFTER the
            # revocation is recorded; any failure here leaves the (terminal) revocation answer with zero fields.
            try:
                if self.group_mode:
                    track = v[s_track].to_bytes(32, "big")
                else:
                    track = L6.own_track(gw)
                out["track"] = track
                if track != b"\0" * 32:
                    s_act, s_rof = L.mslot("activeRelease", track), L.mslot("releaseOf", track, mh)
                    v2 = self._prove(T, [s_act, s_rof])
                    aid = v2[s_act]
                    rec = self._release_at(T, aid) if aid else None
                    if rec is not None:
                        out["active_id"], out["active_manifest"], out["active_version"] = aid, rec["mh"], \
                            rec["version"]
                    rid = aid if (rec is not None and rec["mh"] == mh) else v2[s_rof]
                    out["id"] = rid
                    if rid:
                        r2 = rec if rid == aid else self._release_at(T, rid)
                        out["version"], out["expires_at"] = r2["version"], r2["expires"]
            except ReadError as ex:
                self.events.append(("REVOKED_FIELDS_UNREAD", f"{ex.code}: {ex.detail[:100]}", time.time()))
            self.acct_root = self._sroot
            return out
        # ---- unchanged v7 path (lightclient_v7.ProofReaderV7._verify_at) for a manifest without a revocation flag
        self._follow_sets(T, epoch)
        acc = self.accepted.setdefault(gk, {})
        if self.group_mode:
            aid_x = v[s_asg]
            self._slot_seen(gk, "asg", aid_x, T.ts)
            if v[s_track] == 0:
                if acc.get("assign"):
                    raise ReadError("ROLLBACK", "trackOf reset to 0 after the gateway accepted a signed assignment")
                out["code_static"] = 1
                self.acct_root = self._sroot
                return out
            track = v[s_track].to_bytes(32, "big")
        else:
            track = L6.own_track(gw)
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
        if rid == 0:
            code = 1 if aid == 0 else 2
        elif rid != aid:
            code = 5
        else:
            code = 0
        out["code_static"] = code
        if code == 0 and self.group_mode:
            self._check_assignment(T, gw, track, v[s_asg], acc)
        if rec is not None and code in (0, 2, 5):
            self._observe_active(T, track, aid, rec, acc, acc.get(f"aid:{track.hex()}_other_ts", 0))
        self.acct_root = self._sroot
        return out

    # ------------------------------------------------------------------ A3 push channel: no reader lock, rotation chain
    def _push_rotations(self, rots, sets):
        """Verify carried k-signed rotation records from the newest known set. -> {epoch: {k, approvers}}."""
        if rots is None:
            return {}
        if not isinstance(rots, list) or len(rots) > MAX_PUSH_ROTATIONS:
            raise ReadError("SIGNATURE_INVALID", "pushed rotation chain malformed or too long")
        E = max(sets)
        prev = sets[E]
        out = {}
        for i, r in enumerate(rots):
            e = E + 1 + i
            try:
                appr = [to_checksum_address(a) for a in r["approvers"]]
                k, hwa, hwr = int(r["k"]), int(r["hwA"]), int(r["hwR"])
                ca = bytes.fromhex(r["chainA"][2:] if r["chainA"].startswith("0x") else r["chainA"])
                cr = bytes.fromhex(r["chainR"][2:] if r["chainR"].startswith("0x") else r["chainR"])
                au = r["auth"]
                aep, dl, nonce, sigs = int(au["epoch"]), int(au["deadline"]), int(au["nonce"]), au["sigs"]
            except Exception as ex:  # noqa: BLE001
                raise ReadError("SIGNATURE_INVALID", f"pushed rotation {e} malformed: {type(ex).__name__}") from None
            if len(ca) != 32 or len(cr) != 32 or not (0 <= hwa < 2 ** 64 and 0 <= hwr < 2 ** 64 and 0 <= dl < 2 ** 64):
                raise ReadError("SIGNATURE_INVALID", f"pushed rotation {e}: field ranges")
            if len(appr) > MAX_SIGS or k < 2 or len(appr) < k + 1 or len(set(appr)) != len(appr) or ZERO_ADDR in appr:
                raise ReadError("SIGNATURE_INVALID", f"pushed rotation {e}: k={k} n={len(appr)}")
            if aep != e - 1 or nonce != hwa + 1:
                raise ReadError("SIGNATURE_INVALID", f"pushed rotation {e}: signed in epoch {aep} with counter {nonce} "
                                                     f"(high-water {hwa})")
            check_sig_format(sigs)
            ph = keccak(abi_encode(["address[]", "uint8", "uint64", "uint64", "bytes32", "bytes32"],
                                   [appr, k, hwa, hwr, ca, cr]))
            d = action_digest(self.chain_id, self.address, K_ROTATE, ph, aep, dl, nonce)
            good = {s for s in (recover65(d, x) for x in sigs) if s is not None and s in set(prev["approvers"])}
            if len(good) < int(prev["k"]):
                raise ReadError("SIGNATURE_INVALID", f"pushed rotation {e}: {len(good)} valid signatures of epoch-{e - 1}"
                                                     f" approvers, {prev['k']} needed")
            prev = {"k": k, "approvers": sorted(appr)}
            out[e] = prev
        return out

    def accept_external(self, msg):
        """Pushed k-signed revocations: no reader lock, no network (A1/A3); re-anchors keep the v7 path (they change
        the header-following state and wait for the reader lock)."""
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
        sets = dict(self.sets)                                   # snapshot (entries are only ever added)
        chain = self._push_rotations(msg.get("rotations"), sets)
        cur = max([max(sets)] + list(chain))
        if ep != cur:
            raise ReadError("SIGNATURE_INVALID", f"external revocation signed in epoch {ep}; the push channel accepts "
                                                 f"only the current set (epoch {cur}"
                                                 f"{' after the carried rotation chain' if chain else ''})")
        st = chain.get(ep) or sets[ep]
        ph = keccak(abi_encode(["bytes32", "bytes32"], [mh, reason]))
        d = action_digest(self.chain_id, self.address, K_REVOKE, ph, ep, dl, nonce)
        good = {s for s in (recover65(d, x) for x in msg["sigs"]) if s is not None and s in set(st["approvers"])}
        if len(good) < int(st["k"]):
            raise ReadError("SIGNATURE_INVALID", f"external revocation: {len(good)} valid signature(s) of epoch-{ep} "
                                                 f"approvers, {st['k']} needed")
        self._record_revoked(mh, str(msg.get("via", "external"))[:16], ep)
        if self._lock.acquire(blocking=False):                   # persist now if no read is in flight
            try:
                self._persist()
            finally:
                self._lock.release()
        return "revocation", mh.hex()

    def bandwidth(self):
        b = super().bandwidth()
        b.update(deadline_hits=getattr(self.rpc, "deadline_hits", 0), oversize=getattr(self.rpc, "oversize", 0),
                 head_refused=self.head_refused,
                 revocation_collisions=self.revocation_collisions)
        return b
