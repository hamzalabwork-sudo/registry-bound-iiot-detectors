"""TUF reader v7 = tuf_v6.TufReaderV6 with the round-6 TARGETED fixes only (repository side unchanged: AdminV6,
RepoServerV6, fetchers, CLI stay in tuf_v6.py).

  A2  (R8 M1) trusted root: the Updater is ALWAYS bootstrapped from the provisioned ANCHOR root and updates forward
      (python-tuf 7 verifies every newer root version - from state_dir/root_history if a valid one is cached, else from
      the repository - against the threshold of the previous trusted root and its own). A root.json (or root_history
      entry) planted in the writable state directory is therefore never trusted unless it descends from the anchor.
      v6 passed bootstrap=None, i.e. trusted whatever root.json the state directory held.
  A9  (R8 M3) pushed revocations: verified against the trusted top-level targets' revocations delegation, where the
      cached targets.json is itself first verified against the anchor-chained trusted root; with NO (or no valid)
      cached targets metadata, against the trusted root's targets role (the approver keys and threshold k). Rule shared
      with the ledger reader (lightclient_v7): only the CURRENT approver set is accepted over the push channel; a
      revocation signed by a superseded set acts only through the registry read.
  A10 anchor age bound: make_anchor_v7 records issued_at; with max_anchor_age_s set, a read is refused (ANCHOR_STALE)
      when max(wall clock, signed issued time) - trust_time > max_anchor_age_s, trust_time = max(anchor issued_at,
      persisted max signed issued time). (A fresh gateway provisioned with an old anchor refuses until re-provisioned;
      TUF's own root rotation does not refresh this bound - stated.)
"""
import base64
import hashlib
import json
import time

import tuf_v6 as T6
from tuf_v6 import (EXT_MAX_BYTES, AdminV6, HttpsFetcherV6, MemFetcher, ReadErrorT, RepoServerV6,  # noqa: F401
                    group_track_id, make_anchor, own_track_id)
from tuf.api.metadata import Metadata, Root, Targets
from tuf.ngclient import Updater

MAX_ROOT_CHAIN = 64


def make_anchor_v7(root_bytes, repo_url, ca_pem=b"", min_versions=None, min_issued=0, issued_at=None):
    a = make_anchor(root_bytes, repo_url, ca_pem, min_versions, min_issued)
    a["schema"] = "p4-trust-anchor/7"
    a["issued_at"] = int(time.time() if issued_at is None else issued_at)
    return a


class TufReaderV7(T6.TufReaderV6):
    backend = "tuf-v7"

    def __init__(self, anchor, base_url, metadata_dir, max_anchor_age_s=None, **kw):
        super().__init__(anchor, base_url, metadata_dir, **kw)
        self.anchor_root = base64.b64decode(anchor["root_b64"])
        self.max_anchor_age_s = None if max_anchor_age_s is None else float(max_anchor_age_s)
        self.trust_issued = int(anchor.get("issued_at", 0))

    # ---------------------------------------------------------------- A2: bootstrap from the anchor, every time
    def _updater(self):
        u = Updater(str(self.dir), self.base, fetcher=self.fetcher, config=self.cfg, bootstrap=self.anchor_root)
        from datetime import datetime, timezone
        u._trusted_set.reference_time = datetime.fromtimestamp(self.now(), timezone.utc)
        return u

    def trusted_root_offline(self):
        """The newest root that descends from the anchor using only cached root_history entries (no network)."""
        r = Metadata[Root].from_bytes(self.anchor_root)
        hist = self.dir / "root_history"
        for _ in range(MAX_ROOT_CHAIN):
            p = hist / f"{r.signed.version + 1}.root.json"
            try:
                raw = p.read_bytes()
            except OSError:
                break
            try:
                new = Metadata[Root].from_bytes(raw)
                if new.signed.version != r.signed.version + 1:
                    break
                r.signed.verify_delegate(Root.type, new.signed_bytes, new.signatures)
                new.signed.verify_delegate(Root.type, new.signed_bytes, new.signatures)
            except Exception:  # noqa: BLE001 - not a descendant of the anchor: ignored
                break
            r = new
        return r

    # ---------------------------------------------------------------- A10
    def verify(self, gw32, mh32):
        if self.max_anchor_age_s is None:
            return super().verify(gw32, mh32)
        t_trust = max(self.trust_issued, int(self.max_issued))
        if float(self.wall()) - t_trust > self.max_anchor_age_s:
            self._stale(float(self.wall()) - t_trust)
        snap = (self.max_issued, self._mono_at, self.cold, self._persisted_issued, dict(self.track_floors),
                list(self.assign_floor), self.assign_track)
        out = super().verify(gw32, mh32)
        age = max(float(self.wall()), float(out["block_ts"])) - t_trust
        if age > self.max_anchor_age_s:
            (self.max_issued, self._mono_at, self.cold, self._persisted_issued, self.track_floors,
             self.assign_floor, self.assign_track) = snap
            self._persist()
            self._stale(age)
        return out

    def _stale(self, age):
        self.events.append(("ANCHOR_STALE", f"{age:.0f} s", self.wall()))
        raise ReadErrorT("ANCHOR_STALE", f"trust {age:.0f} s old > max_anchor_age {self.max_anchor_age_s:.0f} s: "
                                         "re-provision a fresh anchor")

    # ---------------------------------------------------------------- A9
    def accept_external(self, msg):
        self.ext_msgs += 1
        try:
            raw, kids, paths = self._precheck(msg)
            with self._lock:
                root = self.trusted_root_offline()
                tb = (self.dir / "targets.json").read_bytes() if (self.dir / "targets.json").exists() else None
            trusted = role = None
            if tb is not None:
                try:
                    tmd = Metadata[Targets].from_bytes(tb)
                    root.signed.verify_delegate(Targets.type, tmd.signed_bytes, tmd.signatures)
                    d = tmd.signed.delegations
                    role = d.roles.get("revocations") if d is not None and d.roles else None
                    trusted = tmd if role is not None else None
                except Exception:  # noqa: BLE001 - cached targets not signed by the trusted root: not used
                    trusted = role = None
            if trusted is None:
                rr = root.signed.roles[Targets.type]
                if len(kids) > len(rr.keyids) or any(k not in rr.keyids for k in kids):
                    raise ReadErrorT("REJECTED", "signature by a key the trusted root's targets role does not list")
            else:
                if len(kids) > len(role.keyids):
                    raise ReadErrorT("REJECTED", "more signatures than delegated keys")
                if any(k not in role.keyids for k in kids):
                    raise ReadErrorT("REJECTED", "signature by a key the delegation does not list")
                if not all(role.is_delegated_path(p) for p in paths):
                    raise ReadErrorT("REJECTED", "path outside the revocations delegation")
        except ReadErrorT as ex:
            self.ext_refused_precheck += 1
            self.events.append(("EXT_" + ex.code, ex.detail[:160], self.wall()))
            raise
        try:
            md = Metadata[Targets].from_bytes(raw)
            self.ext_sig_checks += 1
            if trusted is not None:
                trusted.signed.verify_delegate("revocations", md.signed_bytes, md.signatures)
            else:
                root.signed.verify_delegate(Targets.type, md.signed_bytes, md.signatures)
        except Exception as ex:  # noqa: BLE001
            self.events.append(("EXT_REJECTED", f"{type(ex).__name__}", self.wall()))
            raise ReadErrorT("REJECTED", f"revocations metadata: {type(ex).__name__}: {str(ex)[:100]}") from None
        added = []
        with self._lock:
            for p in paths:
                m = p.split("/", 1)[1]
                if m not in self.revoked_ext:
                    self.revoked_ext[m] = {"via": msg.get("via", "external"), "t": self.wall(),
                                           "verified_by": "targets" if trusted is not None else "root"}
                    added.append(m)
            if added:
                self._persist()
        return "revocation", added


def anchor_sha(a):
    return hashlib.sha256(json.dumps(a, sort_keys=True).encode()).hexdigest()
