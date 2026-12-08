"""Fair non-ledger baseline: a TUF / Uptane-style repository (python-tuf 7, reference implementation of the spec).

Same trust assumptions as the ledger registry:
  * root role:      threshold 2 of the 3 approver keys (offline), root rotation by threshold-signed root versions
  * targets role:   threshold 2 of the same 3 approver keys; one target per gateway "gw/<gateway hex>" whose sha256
                    is the active manifest hash; custom fields: version, expires_at, active, history (superseded
                    manifests), revoked (terminal)
  * snapshot, timestamp roles: one ONLINE key held by the repository operator; timestamp expiry `ts_expiry_s`
    (re-signed every heartbeat, like a ledger heartbeat), snapshot/targets expiry days
  * gateway: python-tuf ngclient Updater with the root pinned at provisioning, trusted metadata persisted in its
    own directory (rollback protection across restarts), fetched over HTTP from netsim.StaticServer
verify() returns the ledger's codes: OK / NOT_ACTIVE / MISMATCH / NO_ACTIVE / EXPIRED / REVOKED; a refresh error is
STALE (expired metadata = freeze), METADATA_REJECTED (signature threshold / rollback of versions) or unreachable.
"""
import json
import shutil
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from securesystemslib.signer import CryptoSigner
from tuf.api import exceptions as tex
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.api.serialization.json import JSONSerializer

SER = JSONSerializer(compact=False)


def _w(path, b):
    """Atomic write (the repository is served while it is updated)."""
    import os
    tmp = Path(str(path) + ".tmp")
    tmp.write_bytes(b)
    os.replace(tmp, path)


def _exp(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).replace(microsecond=0)


class TufRepo:
    """Repository writer. approver_signers: 3 CryptoSigners (root + targets, threshold k); online: snapshot+timestamp."""

    def __init__(self, root_dir, k=2, n=3, ts_expiry_s=10, meta_expiry_s=7 * 86400):
        self.dir = Path(root_dir)
        if self.dir.exists():
            shutil.rmtree(self.dir)
        (self.dir / "live" / "metadata").mkdir(parents=True)
        self.k, self.ts_expiry_s, self.meta_expiry_s = k, ts_expiry_s, meta_expiry_s
        self.approvers = [CryptoSigner.generate_ed25519() for _ in range(n)]
        self.online = CryptoSigner.generate_ed25519()
        root = Metadata(Root(expires=_exp(365 * 86400)))
        for s in self.approvers:
            root.signed.add_key(s.public_key, Root.type)
            root.signed.add_key(s.public_key, Targets.type)
        root.signed.roles[Root.type].threshold = k
        root.signed.roles[Targets.type].threshold = k
        for role in (Snapshot.type, Timestamp.type):
            root.signed.add_key(self.online.public_key, role)
        root.signed.consistent_snapshot = False
        self.root = root
        self._sign(root, self.approvers[:k])
        self.targets = Metadata(Targets(expires=_exp(meta_expiry_s)))
        self.snapshot = Metadata(Snapshot(expires=_exp(meta_expiry_s)))
        self.timestamp = Metadata(Timestamp(expires=_exp(ts_expiry_s)))
        self.publish(self.approvers[:k])

    @staticmethod
    def _sign(md, signers):
        md.signatures.clear()
        for s in signers:
            md.sign(s, append=True)

    @property
    def meta(self):
        return self.dir / "live" / "metadata"

    def root_bytes(self):
        return self.root.to_bytes(SER)

    def publish(self, signers, bump_targets=True, out=None):
        """Sign targets with `signers` (the approvers who agreed), then snapshot + timestamp with the online key."""
        out = Path(out or self.meta)
        out.mkdir(parents=True, exist_ok=True)
        if bump_targets:
            self.targets.signed.version += 1 if (out / "targets.json").exists() else 0
            self.targets.signed.expires = _exp(self.meta_expiry_s)
            self._sign(self.targets, signers)
            self.snapshot.signed.meta["targets.json"] = MetaFile(version=self.targets.signed.version)
            self.snapshot.signed.version += 1 if (out / "snapshot.json").exists() else 0
            self.snapshot.signed.expires = _exp(self.meta_expiry_s)
            self._sign(self.snapshot, [self.online])
        self.heartbeat(out)
        _w(out / f"{self.root.signed.version}.root.json", self.root.to_bytes(SER))
        _w(out / "root.json", self.root.to_bytes(SER))
        _w(out / "targets.json", self.targets.to_bytes(SER))
        _w(out / "snapshot.json", self.snapshot.to_bytes(SER))

    def heartbeat(self, out=None):
        """New timestamp (online key): the freshness signal, like a ledger heartbeat transaction."""
        out = Path(out or self.meta)
        self.timestamp.signed.snapshot_meta = MetaFile(version=self.snapshot.signed.version)
        self.timestamp.signed.version += 1
        self.timestamp.signed.expires = _exp(self.ts_expiry_s)
        self._sign(self.timestamp, [self.online])
        _w(out / "timestamp.json", self.timestamp.to_bytes(SER))

    # ------------------------------------------------------------------ release operations (k approver signatures)
    def _entry(self, gw_hex):
        return self.targets.signed.targets.get(f"gw/{gw_hex}")

    def release(self, gw_hex, version, mh_hex, expires_at, signers):
        old = self._entry(gw_hex)
        c = dict(old.unrecognized_fields.get("custom", {})) if old else {"history": [], "revoked": []}
        if old and c.get("active"):
            c["history"] = sorted(set(c["history"]) | {old.hashes["sha256"]})
        c.update({"version": int(version), "expires_at": int(expires_at), "active": True})
        c["history"] = [h for h in c["history"] if h != mh_hex]
        self.targets.signed.targets[f"gw/{gw_hex}"] = TargetFile(length=0, hashes={"sha256": mh_hex},
                                                                  path=f"gw/{gw_hex}",
                                                                  unrecognized_fields={"custom": c})
        self.publish(signers)

    def revoke(self, gw_hex, mh_hex, signers):
        old = self._entry(gw_hex)
        c = dict(old.unrecognized_fields.get("custom", {})) if old else {"history": [], "revoked": []}
        c["revoked"] = sorted(set(c.get("revoked", [])) | {mh_hex})
        if old and old.hashes["sha256"] == mh_hex:
            c["active"] = False
        self.targets.signed.targets[f"gw/{gw_hex}"] = TargetFile(
            length=0, hashes={"sha256": old.hashes["sha256"] if old else mh_hex}, path=f"gw/{gw_hex}",
            unrecognized_fields={"custom": c})
        self.publish(signers)

    def snapshot_view(self, name):
        """Copy of the current published metadata (what an attacker may later re-serve)."""
        d = self.dir / name / "metadata"
        if d.exists():
            shutil.rmtree(d)
        shutil.copytree(self.meta, d)
        return name

    def equivocate(self, old_view, new_view):
        """Repository operator (holds the ONLINE snapshot/timestamp keys): serve `old_view`'s targets + snapshot with
        a FRESH, higher-version timestamp -> a split view in which a revocation is withheld from some gateways."""
        src, dst = self.dir / old_view / "metadata", self.dir / new_view / "metadata"
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst)
        snap = Metadata.from_bytes((src / "snapshot.json").read_bytes())
        ts = Metadata(Timestamp(version=self.timestamp.signed.version + 1, expires=_exp(self.ts_expiry_s),
                                snapshot_meta=MetaFile(version=snap.signed.version)))
        self._sign(ts, [self.online])
        self.timestamp.signed.version += 1
        _w(dst / "timestamp.json", ts.to_bytes(SER))
        return new_view

    def rotate(self, remove_index, new_signer=None):
        """Threshold-signed root rotation: approver `remove_index` is replaced (root v+1 signed by k old + k new)."""
        new_signer = new_signer or CryptoSigner.generate_ed25519()
        old_set = list(self.approvers)
        gone = old_set[remove_index]
        r = self.root.signed
        for role in (Root.type, Targets.type):
            r.revoke_key(gone.public_key.keyid, role)
            r.add_key(new_signer.public_key, role)
        r.version += 1
        new_set = [s for i, s in enumerate(old_set) if i != remove_index] + [new_signer]
        self.root.signatures.clear()
        for s in {id(x): x for x in old_set[:self.k] + new_set[:self.k]}.values():
            self.root.sign(s, append=True)
        self.approvers = new_set
        self.publish(new_set[:self.k])
        return gone

    def forge_targets(self, signers, gw_hex, mh_hex, version, expires_at):
        """Targets signed by fewer than k keys (one stolen approver key / outsider) published as the live metadata."""
        c = {"version": version, "expires_at": expires_at, "active": True, "history": [], "revoked": []}
        self.targets.signed.targets[f"gw/{gw_hex}"] = TargetFile(length=0, hashes={"sha256": mh_hex},
                                                                  path=f"gw/{gw_hex}",
                                                                  unrecognized_fields={"custom": c})
        self.publish(signers)


class TufReader:
    """Gateway side. metadata_dir persists trusted metadata (pinned root at provisioning)."""
    backend = "tuf"

    def __init__(self, metadata_dir, base_url, root_bytes_hex=None, timeout=10.0):
        from tuf.ngclient import UpdaterConfig
        self.dir, self.base = Path(metadata_dir), base_url.rstrip("/") + "/"
        self.dir.mkdir(parents=True, exist_ok=True)
        if root_bytes_hex and not (self.dir / "root.json").exists():
            (self.dir / "root.json").write_bytes(bytes.fromhex(root_bytes_hex))
        self.reads = 0
        self.cfg = UpdaterConfig()

    def verify(self, gateway: bytes, manifest_hash: bytes, now_ts: int):
        from chain_v2 import StaleRead
        from tuf.ngclient import Updater
        self.reads += 1
        u = Updater(str(self.dir), self.base, config=self.cfg, bootstrap=None)
        try:
            u.refresh()
        except tex.ExpiredMetadataError as ex:
            raise StaleRead(f"expired metadata: {ex}") from None
        except tex.DownloadError as ex:
            raise ConnectionError(str(ex)[:80]) from None
        except tex.RepositoryError as ex:
            return {"code": 9, "detail": f"{type(ex).__name__}: {str(ex)[:80]}", "block": None, "block_ts": None}
        tm = u._trusted_set.targets
        tm = getattr(tm, "signed", tm)
        tf = tm.targets.get(f"gw/{gateway.hex()}")
        mh = manifest_hash.hex()
        out = {"block": tm.version, "block_ts": None, "id": 0, "version": 0, "expires_at": 0,
               "active_manifest": b"\0" * 32}
        if tf is None:
            out["code"] = 1
            return out
        c = tf.unrecognized_fields.get("custom", {})
        out.update(version=c.get("version", 0), expires_at=c.get("expires_at", 0))
        if c.get("active"):
            out["active_manifest"] = bytes.fromhex(tf.hashes["sha256"])
        if mh in c.get("revoked", []):
            out["code"] = 4
        elif c.get("active") and tf.hashes["sha256"] == mh:
            out["code"] = 3 if now_ts >= c.get("expires_at", 0) else 0
        elif mh in c.get("history", []):
            out["code"] = 5
        else:
            out["code"] = 2 if c.get("active") else 1
        return out
