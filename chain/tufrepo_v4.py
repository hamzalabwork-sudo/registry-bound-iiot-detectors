"""TUF baseline WITH DELEGATIONS for group revocation (round-3 triage B5; R2 M6, R3 M7, R6 M3, R10 M6).

Layout (python-tuf 7 reference client, unchanged):
  root            k-of-n approver keys (root, targets), 2-of-3 online timestamp / snapshot services (as tufrepo_v3)
  targets         signed by k approvers; DELEGATES one role per gateway group: "group-<G>" (same approver keys,
                  threshold k, paths ["groups/<G>/*"]); also lists the assignment of every gateway to its group:
                  target "assign/<gw>" with custom {"group": G}
  group-<G>       delegated targets metadata (k approver signatures): target "groups/<G>/release" with custom
                  {version, expires_at, active, revoked[], history[]} and hashes.sha256 = the active manifest
A GROUP REVOCATION is one k-signed update of group-<G> (+ snapshot + timestamp by the online services): every gateway
of the group sees it at its next refresh, whatever the group size N - the TUF counterpart of the ledger's group
track. Gateways (TufGroupReader) fetch through an HTTP CONNECT tunnel (netsim_v4.CountingProxy) with one keep-alive
connection, so socket-level bytes are counted like the ledger reader's.
"""
import http.client
import shutil
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from securesystemslib.signer import CryptoSigner
from tuf.api import exceptions as tex
from tuf.api.metadata import (DelegatedRole, Delegations, Metadata, MetaFile, Root, Snapshot, TargetFile, Targets,
                              Timestamp)
from tuf.api.serialization.json import JSONSerializer
from tuf.ngclient import Updater, UpdaterConfig
from tuf.ngclient.fetcher import FetcherInterface

from tufrepo import _w
from tufrepo_v3 import RepositoryRefused, TimestampService

SER = JSONSerializer(compact=True)


def _exp(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).replace(microsecond=0)


class TufRepoDelegated:
    def __init__(self, root_dir, k=2, n=3, online_k=2, online_n=3, ts_expiry_s=10, meta_expiry_s=7 * 86400):
        self.dir = Path(root_dir)
        if self.dir.exists():
            shutil.rmtree(self.dir)
        self.meta.mkdir(parents=True)
        self.k, self.online_k, self.ts_expiry_s, self.meta_expiry_s = k, online_k, ts_expiry_s, meta_expiry_s
        self.approvers = [CryptoSigner.generate_ed25519() for _ in range(n)]
        self.services = [TimestampService(f"ts{i}") for i in range(online_n)]
        root = Metadata(Root(expires=_exp(365 * 86400)))
        for s in self.approvers:
            root.signed.add_key(s.public_key, Root.type)
            root.signed.add_key(s.public_key, Targets.type)
        for svc in self.services:
            root.signed.add_key(svc.signer.public_key, Snapshot.type)
            root.signed.add_key(svc.signer.public_key, Timestamp.type)
        for r in (Root.type, Targets.type):
            root.signed.roles[r].threshold = k
        for r in (Snapshot.type, Timestamp.type):
            root.signed.roles[r].threshold = online_k
        root.signed.consistent_snapshot = False
        for s in self.approvers[:k]:
            root.sign(s, append=True)
        self.root = root
        t = Targets(expires=_exp(meta_expiry_s))
        t.delegations = Delegations(keys={s.public_key.keyid: s.public_key for s in self.approvers}, roles={})
        self.targets = self._signed(t, self.approvers[:k])
        self.groups = {}                                   # G -> Metadata[Targets]
        self.snapshot = Metadata(Snapshot(expires=_exp(meta_expiry_s)))
        self.timestamp = Metadata(Timestamp(expires=_exp(ts_expiry_s)))
        self.refused = 0
        self._publish()

    @property
    def meta(self):
        return self.dir / "live" / "metadata"

    def root_bytes(self):
        return self.root.to_bytes(SER)

    @staticmethod
    def _signed(t, signers):
        md = Metadata(t)
        for s in signers:
            md.sign(s, append=True)
        return md

    def _countersign(self, md):
        md.signatures.clear()
        for svc in self.services[:self.online_k]:
            md.sign(svc.signer, append=True)
            svc.signed += 1

    def _publish(self):
        self.snapshot.signed.meta["targets.json"] = MetaFile(version=self.targets.signed.version)
        for g, md in self.groups.items():
            self.snapshot.signed.meta[f"group-{g}.json"] = MetaFile(version=md.signed.version)
        self.snapshot.signed.version += 1
        self.snapshot.signed.expires = _exp(self.meta_expiry_s)
        self._countersign(self.snapshot)
        self.heartbeat()
        _w(self.meta / "1.root.json", self.root.to_bytes(SER))
        _w(self.meta / "root.json", self.root.to_bytes(SER))
        _w(self.meta / "targets.json", self.targets.to_bytes(SER))
        for g, md in self.groups.items():
            _w(self.meta / f"group-{g}.json", md.to_bytes(SER))
        _w(self.meta / "snapshot.json", self.snapshot.to_bytes(SER))

    def heartbeat(self):
        self.timestamp.signed.snapshot_meta = MetaFile(version=self.snapshot.signed.version)
        self.timestamp.signed.version += 1
        self.timestamp.signed.expires = _exp(self.ts_expiry_s)
        self._countersign(self.timestamp)
        _w(self.meta / "timestamp.json", self.timestamp.to_bytes(SER))

    def _check(self, md, role_parent, name):
        try:
            role_parent.signed.verify_delegate(name, md.signed_bytes, md.signatures)
        except tex.UnsignedMetadataError as ex:
            self.refused += 1
            raise RepositoryRefused(str(ex)[:120]) from None

    # ------------------------------------------------------------------ approver actions (k signatures)
    def add_group(self, g, gws_hex, signers):
        """Top-level targets update: delegate group-<g> and assign the gateways to it."""
        t = Targets(version=self.targets.signed.version + 1, expires=_exp(self.meta_expiry_s),
                    targets=dict(self.targets.signed.targets))
        t.delegations = Delegations(keys=dict(self.targets.signed.delegations.keys),
                                    roles=dict(self.targets.signed.delegations.roles))
        t.delegations.roles[f"group-{g}"] = DelegatedRole(f"group-{g}", [s.public_key.keyid for s in self.approvers],
                                                          self.k, True, paths=[f"groups/{g}/*"])
        for gw in gws_hex:
            t.targets[f"assign/{gw}"] = TargetFile(length=0, hashes={"sha256": "00" * 32}, path=f"assign/{gw}",
                                                   unrecognized_fields={"custom": {"group": g}})
        md = self._signed(t, signers)
        self._check(md, self.root, Targets.type)
        self.targets = md
        if g not in self.groups:
            self.groups[g] = self._signed(Targets(expires=_exp(self.meta_expiry_s)), self.approvers[:self.k])
        self._publish()

    def _group_update(self, g, custom, mh_hex, signers):
        old = self.groups[g]
        t = Targets(version=old.signed.version + 1, expires=_exp(self.meta_expiry_s), targets=dict(old.signed.targets))
        t.targets[f"groups/{g}/release"] = TargetFile(length=0, hashes={"sha256": mh_hex}, path=f"groups/{g}/release",
                                                      unrecognized_fields={"custom": custom})
        md = self._signed(t, signers)
        self._check(md, self.targets, f"group-{g}")
        self.groups[g] = md
        self._publish()

    def _custom(self, g):
        tf = self.groups[g].signed.targets.get(f"groups/{g}/release")
        return (dict(tf.unrecognized_fields.get("custom", {})) if tf else {"history": [], "revoked": []}), tf

    def group_release(self, g, version, mh_hex, expires_at, signers):
        c, tf = self._custom(g)
        if tf is not None and c.get("active"):
            c["history"] = sorted(set(c.get("history", [])) | {tf.hashes["sha256"]})
        c.update({"version": int(version), "expires_at": int(expires_at), "active": True})
        self._group_update(g, c, mh_hex, signers)

    def group_revoke(self, g, mh_hex, signers):
        """ONE k-signed update of the group's delegated metadata revokes the release for every member."""
        c, tf = self._custom(g)
        c["revoked"] = sorted(set(c.get("revoked", [])) | {mh_hex})
        if tf is not None and tf.hashes["sha256"] == mh_hex:
            c["active"] = False
        self._group_update(g, c, tf.hashes["sha256"] if tf else mh_hex, signers)


# ============================================================================ client side
class TunnelFetcher(FetcherInterface):
    """Keep-alive HTTP/1.1 through an optional CONNECT proxy (socket-level counting in netsim_v4.CountingProxy)."""

    def __init__(self, proxy=None, timeout=10.0):
        self.proxy, self.timeout, self.conn, self.key = proxy, timeout, None, None
        self.requests = self.bytes_body = 0

    def _fetch(self, url):
        u = urllib.parse.urlsplit(url)
        key = (u.hostname, u.port or 80)
        for attempt in range(2):
            try:
                if self.conn is None or self.key != key:
                    if self.proxy:
                        ph, pp = self.proxy.split(":")
                        self.conn = http.client.HTTPConnection(ph, int(pp), timeout=self.timeout)
                        self.conn.set_tunnel(*key)
                    else:
                        self.conn = http.client.HTTPConnection(*key, timeout=self.timeout)
                    self.key = key
                self.conn.request("GET", u.path)
                r = self.conn.getresponse()
                body = r.read()
                break
            except (OSError, http.client.HTTPException):
                self.conn = None
                if attempt == 1:
                    raise
        self.requests += 1
        self.bytes_body += len(body)
        if r.status != 200:
            raise tex.DownloadHTTPError(f"HTTP {r.status}", r.status)
        return iter([body])


class TufGroupReader:
    """A gateway of a group: refresh() then the group's release entry (via the delegation)."""

    def __init__(self, metadata_dir, base_url, root_bytes, gw_hex, proxy=None):
        self.dir, self.base, self.gw = Path(metadata_dir), base_url.rstrip("/") + "/", gw_hex
        if self.dir.exists():
            shutil.rmtree(self.dir)
        self.dir.mkdir(parents=True)
        (self.dir / "root.json").write_bytes(root_bytes)
        self.fetcher = TunnelFetcher(proxy)
        self.cfg = UpdaterConfig()

    def verify(self, manifest_hash_hex, now_ts):
        u = Updater(str(self.dir), self.base, fetcher=self.fetcher, config=self.cfg, bootstrap=None)
        try:
            u.refresh()
            a = u.get_targetinfo(f"assign/{self.gw}")
            if a is None:
                return {"code": "NO_ACTIVE"}
            g = a.unrecognized_fields["custom"]["group"]
            tf = u.get_targetinfo(f"groups/{g}/release")
        except tex.ExpiredMetadataError:
            return {"code": "STALE"}
        except tex.DownloadError:
            return {"code": "REGISTRY_UNREACHABLE"}
        except tex.RepositoryError as ex:
            return {"code": "READ_REJECTED", "detail": str(ex)[:80]}
        if tf is None:
            return {"code": "NO_ACTIVE"}
        c = tf.unrecognized_fields.get("custom", {})
        if manifest_hash_hex in c.get("revoked", []):
            return {"code": "REVOKED", "group": g}
        if c.get("active") and tf.hashes["sha256"] == manifest_hash_hex:
            return {"code": "EXPIRED" if now_ts >= c.get("expires_at", 0) else "OK", "group": g}
        return {"code": "MISMATCH", "group": g}
