"""Ledger reader v7 = the v6 reader (lightclient_v6.ProofReaderV6) with the round-6 TARGETED fixes only.

  A3  (R2 M1) supersession is OBSERVED, not only served: whenever the track's active record is a release other than the
      gateway's own manifest (the NOT_ACTIVE / MISMATCH path included), the reader verifies that record (k signatures,
      epoch rule, relay time) and raises the per-track floor to its version; the previously active release of the track
      is recorded as SUPERSEDED. A superseded release is never accepted again (ROLLBACK), also not from the
      verified-record cache or after a restart (the superseded set and the floors are persisted, MAC'd). The floor is
      checked against EVERY verified active record of the track, so a sealer majority can no longer point the slot back
      to an older release (A -> B -> A) once the gateway has seen B.
  A4  (R2 M3) re-anchors are MONOTONIC: schema "p4-re-anchor/7" carries a signed sequence number; a re-anchor is
      accepted only if seq > the last accepted seq AND its checkpoint number > the last accepted re-anchor's (or the
      anchor's) checkpoint number AND issued_at >= the last accepted issued_at. The sequence is persisted. The rule
      applies to every channel (plant push, gossip, provisioning); an older genuine re-anchor is refused
      (REANCHOR_REPLAY). v6-format re-anchors (no sequence) are refused.
  A9  (R8 M3; rule identical on both backends) a pushed revocation is accepted only if k members of the reader's
      CURRENT verified approver set signed it (ledger: the newest verified epoch; TUF: the trusted top-level targets'
      revocations delegation, or the trusted root's targets keys when no targets metadata is cached). A revocation
      signed by a superseded set takes effect only through the registry read (where v6's epoch-currency rule A3 still
      applies). v6 accepted a genuine old-epoch revocation over the push channel (K6_24); v7 refuses it there.
  A10 (R2 M4, R6, R8) anchor age bound: with max_anchor_age_s set (provisioned), a sync is refused (ANCHOR_STALE) when
      max(wall clock, confirmed head time) - trust_time > max_anchor_age_s, where trust_time = max(anchor issued_at,
      last accepted re-anchor issued_at, the reader's own last verified checkpoint time). A fresh gateway therefore
      refuses an old anchor until a fresh signed re-anchor arrives; a running gateway whose last verified checkpoint is
      older than the bound (e.g. after a long outage) needs a re-anchor too. The checkpoint is NOT advanced by a refused
      sync. LIMIT (stated, not fixed): trust is still rooted in the EPOCH-0 approver set named by the anchor; an anchor
      at a later epoch is not implemented, so "fewer than k keys of every approver set from epoch 0 on" must hold.
  A11 (R2 M2) lying node: any exception raised while parsing an RPC answer (proof nodes, RLP, header fields, storage
      words) is reported as ReadError(MALFORMED_RESPONSE) instead of an untyped exception; the gateway treats it as a
      rejected read (never as an answer).
Everything else (A1-A8 of lightclient_v6, secure time, tip sync, proof economy) is unchanged.
"""
import time

import lightclient_v6 as L6
from lightclient_v6 import (K_RELEASE, K_REVOKE, MAX_SIGS, REANCHOR_TAG, ReadError, addr_key, anchor_digest,  # noqa
                            canon, check_anchor, check_sig_format, make_anchor, own_track, recover65,
                            to_checksum_address)
from lightclient_v6 import action_digest, group_track, MacStateV6  # noqa: F401
from lightclient_v4 import EMPTY_TRIE, Header, mpt_get, recover_words  # noqa: F401

REANCHOR_SCHEMA_V7 = "p4-re-anchor/7"


class ProofReaderV7(L6.ProofReaderV6):
    backend = "evm-proof-v7"

    def __init__(self, anchor_doc, url, max_anchor_age_s=None, **kw):
        super().__init__(anchor_doc, url, **kw)
        a = self.anchor
        self.max_anchor_age_s = None if max_anchor_age_s is None else float(max_anchor_age_s)
        self.reanchor_seq = 0
        self.reanchor_ckpt_n = int(a["checkpoint"]["number"]) if a.get("checkpoint") else -1
        self.reanchor_issued = int(a.get("issued_at", 0))
        self.trust_issued = int(a.get("issued_at", 0))
        self.superseded = {}            # track hex -> {release fingerprint: version}
        self.track_active = {}          # track hex -> fingerprint of the last verified active record
        st = self.state
        if st is not None and st.status == "ok" and st.data.get("anchor") == self.anchor_sha256:
            d = st.data
            self.reanchor_seq = int(d.get("reanchor_seq", 0))
            self.reanchor_ckpt_n = int(d.get("reanchor_ckpt_n", self.reanchor_ckpt_n))
            self.reanchor_issued = int(d.get("reanchor_issued", self.reanchor_issued))
            self.trust_issued = max(self.trust_issued, int(d.get("trust_issued", 0)))
            self.superseded = {k: dict(v) for k, v in d.get("superseded", {}).items()}
            self.track_active = dict(d.get("track_active", {}))

    # ------------------------------------------------------------------ persistence (v6 fields + v7 fields)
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
                         "reanchors": self.reanchors, "reanchor_seq": getattr(self, "reanchor_seq", 0),
                         "reanchor_ckpt_n": getattr(self, "reanchor_ckpt_n", -1),
                         "reanchor_issued": getattr(self, "reanchor_issued", 0),
                         "trust_issued": getattr(self, "trust_issued", 0),
                         "superseded": getattr(self, "superseded", {}),
                         "track_active": getattr(self, "track_active", {})}, important=important)

    # ------------------------------------------------------------------ A11 finding: complete header batches
    def _fetch(self, numbers):
        """v7 (found by the A11 lying-node work, development): a header batch must contain EXACTLY the requested
        numbers in order. v6 accepted a SHORTER answer, so a lying node + ONE sealer could end the batch with a fork
        header at head - c that became the confirmed head with zero confirmations."""
        numbers = list(numbers)
        out = super()._fetch(numbers)
        if [h.number for h in out] != numbers:
            raise ReadError("HEADER_BATCH_INCOMPLETE", f"asked {len(numbers)} headers "
                                                       f"({numbers[0] if numbers else '-'}..), got {len(out)}")
        return out

    # ------------------------------------------------------------------ A10 anchor age bound
    def sync(self):
        if self.max_anchor_age_s is None:
            return super().sync()
        t_trust = max(self.trust_issued, int(self.ckpt_ts or 0))
        saved = (self.ckpt, self.ckpt_ts, list(self.recent), list(self.pending), list(self.pending_recent),
                 self.max_block, self.max_block_ts, self._mono_at_max, self.cold)
        T = super().sync()
        age = max(float(self.wall()), float(T.ts)) - t_trust
        if age > self.max_anchor_age_s:
            (self.ckpt, self.ckpt_ts, self.recent, self.pending, self.pending_recent, self.max_block,
             self.max_block_ts, self._mono_at_max, self.cold) = saved
            self.last = None
            self._persist()
            raise ReadError("ANCHOR_STALE", f"trust {age:.0f} s old > max_anchor_age {self.max_anchor_age_s:.0f} s: "
                                            "a fresh signed re-anchor is needed")
        return T

    # ------------------------------------------------------------------ A4 monotonic re-anchor
    def reanchor(self, doc):
        with self._lock:
            try:
                b = doc["body"]
                E = int(b["epoch"])
                seq = int(b["seq"])
                issued = int(b["issued_at"])
                sealers = sorted((to_checksum_address(s) for s in b["sealers"]), key=addr_key)
                cp = b["checkpoint"]
                ck = (int(cp["number"]), bytes.fromhex(cp["hash"][2:]), int(cp["timestamp"]))
                sigs = doc["sigs"]
            except Exception as ex:  # noqa: BLE001
                raise ReadError("ANCHOR_INVALID", f"re-anchor malformed: {type(ex).__name__}") from None
            check_sig_format(sigs)
            if b.get("schema") != REANCHOR_SCHEMA_V7 or to_checksum_address(b["registry"]) != self.address or \
                    int(b["chain_id"]) != self.chain_id:
                raise ReadError("ANCHOR_INVALID", "re-anchor schema / registry / chain")
            if E != max(self.sets):
                raise ReadError("ANCHOR_INVALID", f"re-anchor signed for epoch {E}, current verified epoch "
                                                  f"{max(self.sets)}")
            if self.mode == "clique" and len(sealers) < 1:
                raise ReadError("ANCHOR_INVALID", "re-anchor without sealers")
            if seq <= self.reanchor_seq or ck[0] <= self.reanchor_ckpt_n or issued < self.reanchor_issued:
                raise ReadError("REANCHOR_REPLAY", f"re-anchor seq {seq} / checkpoint {ck[0]} / issued {issued} not "
                                                   f"newer than the accepted seq {self.reanchor_seq} / checkpoint "
                                                   f"{self.reanchor_ckpt_n} / issued {self.reanchor_issued}")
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
            self.reanchor_seq, self.reanchor_ckpt_n, self.reanchor_issued = seq, ck[0], issued
            self.trust_issued = max(self.trust_issued, issued)
            self.events.append(("REANCHOR", f"seq {seq}, checkpoint {ck[0]}, {len(sealers)} sealers, epoch {E}",
                                time.time()))
            self._persist()
            return "reanchor", ck[0]

    # ------------------------------------------------------------------ A9 push channel: current set only
    def accept_external(self, msg):
        if isinstance(msg, dict) and msg.get("type") == "revocation":
            try:
                ep = int(msg.get("epoch"))
            except Exception:  # noqa: BLE001
                raise ReadError("SIGNATURE_INVALID", "external revocation malformed: epoch") from None
            if ep != max(self.sets):
                raise ReadError("SIGNATURE_INVALID", f"external revocation signed in epoch {ep}; the push channel "
                                                     f"accepts only the current verified epoch {max(self.sets)} "
                                                     "(older revocations act through the registry read)")
        return super().accept_external(msg)

    # ------------------------------------------------------------------ A11 typed errors for malformed answers
    def verify(self, gateway, manifest_hash, now_ts=None):
        try:
            return super().verify(gateway, manifest_hash, now_ts)
        except ReadError:
            raise
        except Exception as ex:  # noqa: BLE001 - lying node: malformed proof / header / storage
            self.events.append(("MALFORMED_RESPONSE", f"{type(ex).__name__}: {str(ex)[:120]}", time.time()))
            raise ReadError("MALFORMED_RESPONSE", f"{type(ex).__name__}: {str(ex)[:120]}") from None

    # ------------------------------------------------------------------ A3 observed supersession
    def _observe_active(self, T, track, aid, rec, acc, other_ts):
        """Verify the track's active record (even when it is not the gateway's manifest), enforce the per-track floor
        and the superseded set, raise the floor. -> fingerprint."""
        th = track.hex()
        if rec["track"] != track or rec["status"] != 1:
            raise ReadError("SIGNATURE_INVALID", "active record inconsistent with its track / status")
        fp = f"rel:{aid}:{rec['track'].hex()}:{rec['mh'].hex()}:{rec['version']}:{rec['expires']}"
        if fp in self.superseded.get(th, {}):
            raise ReadError("ROLLBACK", f"release {aid} (version {rec['version']}) was superseded on this track "
                                        "after the gateway observed a newer one")
        fl = self.floors.get(th, 0)
        if rec["version"] < fl:
            raise ReadError("ROLLBACK", f"track version {rec['version']} < {fl} observed before on this track")
        self._check_release(T, aid, rec, acc, other_ts)
        prev = self.track_active.get(th)
        changed = False
        if prev is not None and prev != fp:
            pv = int(prev.rsplit(":", 2)[-2]) if prev.count(":") >= 5 else 0
            self.superseded.setdefault(th, {})[prev] = pv
            changed = True
        if prev != fp:
            self.track_active[th] = fp
            changed = True
        if rec["version"] > fl:
            self.floors[th] = rec["version"]
            changed = True
        if changed:
            self._persist()
        return fp

    def _verify_at(self, T, gw, mh):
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
        if code == 0 and self.group_mode:
            self._check_assignment(T, gw, track, v[s_asg], acc)
        if rec is not None and code in (0, 2, 5):
            # v7 (A3): the active record of the track is verified and raises the floor whether or not it is ours
            self._observe_active(T, track, aid, rec, acc, acc.get(f"aid:{track.hex()}_other_ts", 0))
        self.acct_root = self._sroot
        return out


def make_reanchor_v7(body, signers):
    """body = {"schema": "p4-re-anchor/7", "registry", "chain_id", "epoch", "seq", "sealers", "checkpoint": {number,
    hash, timestamp}, "issued_at"} signed by k approvers of the current epoch."""
    return make_anchor(body, signers, REANCHOR_TAG)
