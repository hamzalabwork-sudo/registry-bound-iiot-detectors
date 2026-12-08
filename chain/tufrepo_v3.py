"""Stronger TUF baseline (round-2 triage C3; R2 M1, R10 M1): python-tuf 7 reference client, unchanged.

Differences from tufrepo.TufRepo (the v2 baseline, kept as the "single online key" row):
  * snapshot and timestamp roles have THRESHOLD online keys: `online_k` of `online_n` keys, each held by an
    independent timestamp service (TimestampService). A service countersigns snapshot / timestamp only after it has
    verified, itself, that the targets metadata it covers is signed by the targets threshold of approver keys.
  * the repository refuses under-signed writes: submit_targets() verifies the targets threshold against the trusted
    root before anything is published (as a validating repository service such as RSTUF would); the v2 baseline's
    forge_targets() published anything and auto-countersigned it.
  * untrusted mirrors: gateways fetch from a mirror (netsim.StaticServer view) that may freeze, roll back or withhold;
    TUF metadata authenticates itself, so a mirror needs no trust.
  * equivocate(keys): what a set of compromised online keys can do (split view for a fresh gateway): with fewer than
    online_k keys the timestamp is under-signed and rejected by clients; with online_k keys it works (collusion).
Same approver trust as the ledger: root and targets threshold k = 2 of the 3 approver keys.
"""
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

from securesystemslib.signer import CryptoSigner
from tuf.api import exceptions as tex
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.api.serialization.json import JSONSerializer

from tufrepo import _w

SER = JSONSerializer(compact=False)


def _exp(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).replace(microsecond=0)


class RepositoryRefused(Exception):
    pass


class TimestampService:
    """One independent online signer. It checks the targets threshold itself before countersigning."""

    def __init__(self, name):
        self.name, self.signer = name, CryptoSigner.generate_ed25519()
        self.compromised = False
        self.signed = 0

    def countersign(self, root, targets_md, md):
        if not self.compromised:
            root.signed.verify_delegate(Targets.type, targets_md.signed_bytes, targets_md.signatures)
        md.sign(self.signer, append=True)
        self.signed += 1


class TufRepoStrong:
    def __init__(self, root_dir, k=2, n=3, online_k=2, online_n=3, ts_expiry_s=10, meta_expiry_s=7 * 86400):
        self.dir = Path(root_dir)
        if self.dir.exists():
            shutil.rmtree(self.dir)
        (self.dir / "live" / "metadata").mkdir(parents=True)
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
        root.signed.roles[Root.type].threshold = k
        root.signed.roles[Targets.type].threshold = k
        root.signed.roles[Snapshot.type].threshold = online_k
        root.signed.roles[Timestamp.type].threshold = online_k
        root.signed.consistent_snapshot = False
        for s in self.approvers[:k]:
            root.sign(s, append=True)
        self.root = root
        self.targets = Metadata(Targets(expires=_exp(meta_expiry_s)))
        for s in self.approvers[:k]:
            self.targets.sign(s, append=True)
        self.snapshot = Metadata(Snapshot(expires=_exp(meta_expiry_s)))
        self.timestamp = Metadata(Timestamp(expires=_exp(ts_expiry_s)))
        self.refused = 0
        self._publish_snapshot()
        self.heartbeat()
        self._write_static()

    @property
    def meta(self):
        return self.dir / "live" / "metadata"

    def root_bytes(self):
        return self.root.to_bytes(SER)

    def _write_static(self, out=None):
        out = Path(out or self.meta)
        out.mkdir(parents=True, exist_ok=True)
        _w(out / f"{self.root.signed.version}.root.json", self.root.to_bytes(SER))
        _w(out / "root.json", self.root.to_bytes(SER))
        _w(out / "targets.json", self.targets.to_bytes(SER))
        _w(out / "snapshot.json", self.snapshot.to_bytes(SER))
        _w(out / "timestamp.json", self.timestamp.to_bytes(SER))

    def _countersign(self, md, services):
        md.signatures.clear()
        for svc in services:
            svc.countersign(self.root, self.targets, md)

    def _publish_snapshot(self):
        self.snapshot.signed.meta["targets.json"] = MetaFile(version=self.targets.signed.version)
        self.snapshot.signed.version += 1
        self.snapshot.signed.expires = _exp(self.meta_expiry_s)
        self._countersign(self.snapshot, self.services[:self.online_k])

    def heartbeat(self, out=None):
        """Timestamp re-signed by online_k of the services (the freshness signal)."""
        self.timestamp.signed.snapshot_meta = MetaFile(version=self.snapshot.signed.version)
        self.timestamp.signed.version += 1
        self.timestamp.signed.expires = _exp(self.ts_expiry_s)
        self._countersign(self.timestamp, self.services[:self.online_k])
        _w(Path(out or self.meta) / "timestamp.json", self.timestamp.to_bytes(SER))

    # ------------------------------------------------------------------ validated writes
    def submit_targets(self, new_targets, signers):
        """Targets metadata signed by `signers`; published only if the targets threshold of the trusted root holds."""
        md = Metadata(new_targets)
        for s in signers:
            md.sign(s, append=True)
        try:
            self.root.signed.verify_delegate(Targets.type, md.signed_bytes, md.signatures)
        except tex.UnsignedMetadataError as ex:
            self.refused += 1
            raise RepositoryRefused(str(ex)[:120]) from None
        self.targets = md
        self._publish_snapshot()
        self.heartbeat()
        self._write_static()

    def _next_targets(self):
        t = Targets(version=self.targets.signed.version + 1, expires=_exp(self.meta_expiry_s),
                    targets=dict(self.targets.signed.targets))
        return t

    def _entry(self, gw_hex):
        return self.targets.signed.targets.get(f"gw/{gw_hex}")

    def release(self, gw_hex, version, mh_hex, expires_at, signers):
        old = self._entry(gw_hex)
        c = dict(old.unrecognized_fields.get("custom", {})) if old else {"history": [], "revoked": []}
        if old and c.get("active"):
            c["history"] = sorted(set(c["history"]) | {old.hashes["sha256"]})
        c.update({"version": int(version), "expires_at": int(expires_at), "active": True})
        c["history"] = [h for h in c["history"] if h != mh_hex]
        t = self._next_targets()
        t.targets[f"gw/{gw_hex}"] = TargetFile(length=0, hashes={"sha256": mh_hex}, path=f"gw/{gw_hex}",
                                               unrecognized_fields={"custom": c})
        self.submit_targets(t, signers)

    def revoke(self, gw_hex, mh_hex, signers):
        old = self._entry(gw_hex)
        c = dict(old.unrecognized_fields.get("custom", {})) if old else {"history": [], "revoked": []}
        c["revoked"] = sorted(set(c.get("revoked", [])) | {mh_hex})
        if old and old.hashes["sha256"] == mh_hex:
            c["active"] = False
        t = self._next_targets()
        t.targets[f"gw/{gw_hex}"] = TargetFile(length=0, hashes={"sha256": old.hashes["sha256"] if old else mh_hex},
                                               path=f"gw/{gw_hex}", unrecognized_fields={"custom": c})
        self.submit_targets(t, signers)

    # ------------------------------------------------------------------ adversaries
    def snapshot_view(self, name):
        d = self.dir / name / "metadata"
        if d.exists():
            shutil.rmtree(d)
        shutil.copytree(self.meta, d)
        return name

    def equivocate(self, old_view, new_view, services):
        """`services` (compromised online keys) sign a FRESH timestamp over the old view's snapshot (split view)."""
        src, dst = self.dir / old_view / "metadata", self.dir / new_view / "metadata"
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst)
        snap = Metadata.from_bytes((src / "snapshot.json").read_bytes())
        ts = Metadata(Timestamp(version=self.timestamp.signed.version + 1, expires=_exp(self.ts_expiry_s),
                                snapshot_meta=MetaFile(version=snap.signed.version)))
        for svc in services:
            ts.sign(svc.signer, append=True)
        self.timestamp.signed.version += 1
        _w(dst / "timestamp.json", ts.to_bytes(SER))
        return new_view
