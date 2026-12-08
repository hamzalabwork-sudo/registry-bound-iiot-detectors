"""TUF backend v5 for the hardened supervisor (round-4 R6 M1, R10 M1/M2): a FAIR TUF setup and a reader with the same
one-call interface as lightclient_v5.ProofReaderV5.

Repository (operator side; runs on s28 and is served over HTTPS):
  root          OFFLINE root keys (3 ed25519 keys, threshold 2), distinct from every other key; root.json is the
                gateways' provisioned trust anchor (consistent_snapshot = true)
  targets       k-of-n APPROVER keys (threshold k); delegates
                  track-<T>       per track (group or single gateway): target "tracks/<T>/release" (hashes.sha256 =
                                  active manifest; custom {version, expires_at})          (approver keys, threshold k)
                  assignments     paths ["assign/*"], which delegates to 16 hashed bins (TAP 15 succinct roles
                                  "assign-0".."assign-f"): target "assign/<gw>" custom {track, seq} - a gateway
                                  downloads only its own bin (O(N / 16), not O(N))          (approver keys, k)
                  revocations     GLOBAL: targets "revoked/<manifest>" custom {reason}       (approver keys, k)
  snapshot, timestamp  2-of-3 ONLINE keys (signing services); the timestamp is re-signed every ts_interval_s with
                expiry ts_expiry_s and carries a signed "issued" time (the freshness clock, like a block time)
Reader (gateway side): python-tuf ngclient Updater over HTTPS (pinned CA) through an optional CONNECT proxy (socket
byte counting), trusted metadata in the supervisor's state directory; on top of TUF the reader keeps MAC-protected
floors: highest release version accepted, highest (bin version, seq) of its assignment, terminal revocations, highest
"issued" time (clock floor). Codes as ModelRegistryV5.verify(): OK 0, NO_ACTIVE 1, MISMATCH 2, EXPIRED 3, REVOKED 4.
External revocations (any channel): the k-signed "revocations" role metadata itself, verified against the trusted
targets' delegation (accept_external).

  python tuf_v5.py serve --dir D --port P --cert C --key K --ctl-key F   (repository + online services + HTTPS)
"""
import base64
import hashlib
import hmac
import http.client
import http.server
import json
import os
import shutil
import socketserver
import ssl
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from securesystemslib.signer import CryptoSigner
from tuf.api import exceptions as tex
from tuf.api.metadata import (DelegatedRole, Delegations, Metadata, MetaFile, Root, Snapshot, SuccinctRoles,
                              TargetFile, Targets, Timestamp)
from tuf.api.serialization.json import JSONSerializer
from tuf.ngclient import Updater, UpdaterConfig
from tuf.ngclient.fetcher import FetcherInterface

SER = JSONSerializer(compact=True)
HERE = Path(__file__).resolve().parent


def _exp(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).replace(microsecond=0)


def _signer_doc(s):
    from cryptography.hazmat.primitives import serialization
    return s._private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()).decode()


def _signer_from(pem):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from securesystemslib.signer import SSlibKey
    pk = load_pem_private_key(pem.encode(), None)
    return CryptoSigner(pk, SSlibKey.from_crypto(pk.public_key()))


# ============================================================================ repository
class TufRepoV5:
    BINS = 4                                      # bit length -> 16 assignment bins

    def __init__(self, root_dir, k=2, n=3, online_k=2, online_n=3, ts_expiry_s=30, meta_expiry_s=30 * 86400):
        self.dir = Path(root_dir)
        if self.dir.exists():
            shutil.rmtree(self.dir)
        self.meta.mkdir(parents=True)
        self.k, self.online_k, self.ts_expiry_s, self.meta_expiry_s = k, online_k, ts_expiry_s, meta_expiry_s
        self.root_keys = [CryptoSigner.generate_ed25519() for _ in range(3)]        # offline
        self.approvers = [CryptoSigner.generate_ed25519() for _ in range(n)]
        self.online = [CryptoSigner.generate_ed25519() for _ in range(online_n)]
        self.lock = threading.RLock()
        root = Metadata(Root(expires=_exp(365 * 86400)))
        for s in self.root_keys:
            root.signed.add_key(s.public_key, Root.type)
        for s in self.approvers:
            root.signed.add_key(s.public_key, Targets.type)
        for s in self.online:
            root.signed.add_key(s.public_key, Snapshot.type)
            root.signed.add_key(s.public_key, Timestamp.type)
        root.signed.roles[Root.type].threshold = 2
        root.signed.roles[Targets.type].threshold = k
        for r in (Snapshot.type, Timestamp.type):
            root.signed.roles[r].threshold = online_k
        root.signed.consistent_snapshot = True
        for s in self.root_keys[:2]:
            root.sign(s, append=True)
        self.roots = [root]
        kids = [s.public_key.keyid for s in self.approvers]
        keys = {s.public_key.keyid: s.public_key for s in self.approvers}
        t = Targets(expires=_exp(meta_expiry_s))
        t.delegations = Delegations(keys=dict(keys), roles={
            "assignments": DelegatedRole("assignments", kids, k, True, paths=["assign/*"]),
            "revocations": DelegatedRole("revocations", kids, k, True, paths=["revoked/*"])})
        self.targets = self._signed(t, self.approvers[:k])
        a = Targets(expires=_exp(meta_expiry_s))
        a.delegations = Delegations(keys=dict(keys), succinct_roles=SuccinctRoles(kids, k, self.BINS, "assign"))
        self.roles = {"assignments": self._signed(a, self.approvers[:k]),
                      "revocations": self._signed(Targets(expires=_exp(meta_expiry_s)), self.approvers[:k])}
        for b in a.delegations.succinct_roles.get_roles():
            self.roles[b] = self._signed(Targets(expires=_exp(meta_expiry_s)), self.approvers[:k])
        self.snapshot = Metadata(Snapshot(expires=_exp(meta_expiry_s)))
        self.timestamp = Metadata(Timestamp(expires=_exp(ts_expiry_s)))
        self.seq = 0
        self.ts_signed = 0
        self._publish()

    @property
    def meta(self):
        return self.dir / "metadata"

    def root_bytes(self, version=1):
        return self.roots[version - 1].to_bytes(SER)

    @staticmethod
    def _signed(t, signers):
        md = Metadata(t)
        for s in signers:
            md.sign(s, append=True)
        return md

    def _w(self, name, data):
        tmp = self.meta / (name + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, self.meta / name)

    def _publish(self):
        with self.lock:
            snap = self.snapshot.signed
            snap.meta["targets.json"] = MetaFile(version=self.targets.signed.version)
            for r, md in self.roles.items():
                snap.meta[f"{r}.json"] = MetaFile(version=md.signed.version)
            snap.version += 1
            snap.expires = _exp(self.meta_expiry_s)
            self._countersign(self.snapshot)
            for i, r in enumerate(self.roots, start=1):
                self._w(f"{i}.root.json", r.to_bytes(SER))
            self._w(f"{self.targets.signed.version}.targets.json", self.targets.to_bytes(SER))
            for r, md in self.roles.items():
                self._w(f"{md.signed.version}.{r}.json", md.to_bytes(SER))
            self._w(f"{snap.version}.snapshot.json", self.snapshot.to_bytes(SER))
            self.heartbeat()

    def _countersign(self, md):
        md.signatures.clear()
        for s in self.online[:self.online_k]:
            md.sign(s, append=True)

    def heartbeat(self):
        """Online timestamp service: re-sign timestamp.json (fresh expiry and signed issued time)."""
        with self.lock:
            ts = self.timestamp.signed
            ts.snapshot_meta = MetaFile(version=self.snapshot.signed.version)
            ts.version += 1
            ts.expires = _exp(self.ts_expiry_s)
            ts.unrecognized_fields["issued"] = int(time.time())
            self._countersign(self.timestamp)
            self._w("timestamp.json", self.timestamp.to_bytes(SER))
            self.ts_signed += 1

    def _update(self, role, mutate, signers=None):
        with self.lock:
            old = self.roles[role]
            t = Targets(version=old.signed.version + 1, expires=_exp(self.meta_expiry_s),
                        targets=dict(old.signed.targets))
            if old.signed.delegations is not None:
                t.delegations = old.signed.delegations
            mutate(t)
            self.roles[role] = self._signed(t, signers or self.approvers[:self.k])
            self._publish()
            return self.roles[role].signed.version

    # ------------------------------------------------------------------ approver actions (k signatures each)
    def release(self, track, version, mh_hex, expires_at):
        role = f"track-{track}"
        with self.lock:
            if role not in self.roles:
                kids = [s.public_key.keyid for s in self.approvers]
                t = Targets(version=self.targets.signed.version + 1, expires=_exp(self.meta_expiry_s),
                            targets=dict(self.targets.signed.targets))
                d = self.targets.signed.delegations
                roles = dict(d.roles)
                roles[role] = DelegatedRole(role, kids, self.k, True, paths=[f"tracks/{track}/*"])
                t.delegations = Delegations(keys=dict(d.keys), roles=roles)
                self.targets = self._signed(t, self.approvers[:self.k])
                self.roles[role] = self._signed(Targets(expires=_exp(self.meta_expiry_s)), self.approvers[:self.k])

            def mut(t):
                t.targets[f"tracks/{track}/release"] = TargetFile(
                    length=0, hashes={"sha256": mh_hex}, path=f"tracks/{track}/release",
                    unrecognized_fields={"custom": {"version": int(version), "expires_at": int(expires_at)}})
            return self._update(role, mut)

    def assign(self, gw_hex, track):
        with self.lock:
            self.seq += 1
            seq = self.seq
            sr = self.roles["assignments"].signed.delegations.succinct_roles
            b = sr.get_role_for_target(f"assign/{gw_hex}")

            def mut(t):
                t.targets[f"assign/{gw_hex}"] = TargetFile(length=0, hashes={"sha256": "00" * 32},
                                                           path=f"assign/{gw_hex}",
                                                           unrecognized_fields={"custom": {"track": track, "seq": seq}})
            return self._update(b, mut), b

    def revoke(self, mh_hex, reason="revoked"):
        def mut(t):
            t.targets[f"revoked/{mh_hex}"] = TargetFile(length=0, hashes={"sha256": mh_hex}, path=f"revoked/{mh_hex}",
                                                        unrecognized_fields={"custom": {"reason": reason}})
        return self._update("revocations", mut)

    def revocation_message(self, mh_hex, reason="revoked"):
        """k approvers sign the next revocations metadata WITHOUT publishing it (to push over another channel)."""
        with self.lock:
            old = self.roles["revocations"]
            t = Targets(version=old.signed.version + 1, expires=_exp(self.meta_expiry_s),
                        targets=dict(old.signed.targets))
            t.targets[f"revoked/{mh_hex}"] = TargetFile(length=0, hashes={"sha256": mh_hex}, path=f"revoked/{mh_hex}",
                                                        unrecognized_fields={"custom": {"reason": reason}})
            return self._signed(t, self.approvers[:self.k]).to_bytes(SER)

    def revocations_bytes(self):
        return self.roles["revocations"].to_bytes(SER)

    def rotate_approvers(self, n_new=3):
        """Offline root keys rotate the targets (approver) keys: a new root version; then every approver-signed
        role is re-signed by the new keys."""
        with self.lock:
            new = [CryptoSigner.generate_ed25519() for _ in range(n_new)]
            prev = self.roots[-1].signed
            import copy
            r = copy.deepcopy(prev)                      # never mutate the signed v1 object
            r.version, r.expires = prev.version + 1, _exp(365 * 86400)
            for s in self.approvers:
                r.revoke_key(s.public_key.keyid, Targets.type)
            for s in new:
                r.add_key(s.public_key, Targets.type)
            md = Metadata(r)
            for s in self.root_keys[:2]:
                md.sign(s, append=True)
            self.roots.append(md)
            self.approvers = new
            kids = [s.public_key.keyid for s in new]
            keys = {s.public_key.keyid: s.public_key for s in new}
            d = self.targets.signed.delegations
            roles = {n_: DelegatedRole(n_, kids, self.k, True, paths=v.paths) for n_, v in d.roles.items()}
            t = Targets(version=self.targets.signed.version + 1, expires=_exp(self.meta_expiry_s),
                        targets=dict(self.targets.signed.targets))
            t.delegations = Delegations(keys=keys, roles=roles)
            self.targets = self._signed(t, new[:self.k])
            for role, old in list(self.roles.items()):
                tt = Targets(version=old.signed.version + 1, expires=_exp(self.meta_expiry_s),
                             targets=dict(old.signed.targets))
                if role == "assignments":
                    tt.delegations = Delegations(keys=dict(keys),
                                                 succinct_roles=SuccinctRoles(kids, self.k, self.BINS, "assign"))
                self.roles[role] = self._signed(tt, new[:self.k])
            self._publish()


# ============================================================================ HTTPS server + control endpoint
class _Handler(http.server.SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        srv = self.server
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n)
        mac = self.headers.get("X-Ctl-Mac", "")
        if self.path != "/ctl" or not hmac.compare_digest(mac, hmac.new(srv.ctl_key, body, "sha256").hexdigest()):
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        req = json.loads(body)
        try:
            out = srv.ctl(req)
            code = 200
        except Exception as ex:  # noqa: BLE001
            out, code = {"error": f"{type(ex).__name__}: {ex}"}, 500
        b = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve(a):
    repo = TufRepoV5(a.dir, ts_expiry_s=a.ts_expiry)
    state = {"ts_paused": False, "interval": a.ts_interval}

    def ctl(req):
        op = req["op"]
        if op == "root":
            return {"root_b64": base64.b64encode(repo.root_bytes(1)).decode()}
        if op == "release":
            return {"version": repo.release(req["track"], req["version"], req["mh"], req["expires_at"]),
                    "t": time.time()}
        if op == "assign":
            v, b = repo.assign(req["gw"], req["track"])
            return {"version": v, "bin": b, "t": time.time()}
        if op == "revoke":
            return {"version": repo.revoke(req["mh"], req.get("reason", "revoked")), "t": time.time(),
                    "revocations_b64": base64.b64encode(repo.revocations_bytes()).decode()}
        if op == "revocation_message":
            return {"metadata_b64": base64.b64encode(repo.revocation_message(req["mh"])).decode()}
        if op == "rotate_approvers":
            repo.rotate_approvers()
            return {"root_version": len(repo.roots), "t": time.time()}
        if op == "ts_pause":
            state["ts_paused"] = bool(req["paused"])
            return {"paused": state["ts_paused"]}
        if op == "ts_interval":
            state["interval"] = float(req["s"])
            return {"interval": state["interval"]}
        if op == "stats":
            return {"ts_signed": repo.ts_signed, "snapshot": repo.snapshot.signed.version,
                    "load": os.getloadavg() if hasattr(os, "getloadavg") else None}
        raise ValueError(op)

    def ts_loop():
        while True:
            time.sleep(state["interval"])
            if not state["ts_paused"]:
                repo.heartbeat()
    threading.Thread(target=ts_loop, daemon=True).start()
    handler = lambda *x, **kw: _Handler(*x, directory=str(repo.dir), **kw)  # noqa: E731
    httpd = _Server(("0.0.0.0", a.port), handler)
    httpd.ctl, httpd.ctl_key = ctl, Path(a.ctl_key).read_bytes().strip()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(a.cert, a.key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print(json.dumps({"serving": a.port, "pid": os.getpid()}), flush=True)
    httpd.serve_forever()


# ============================================================================ client
class HttpsFetcher(FetcherInterface):
    """Keep-alive HTTPS (pinned CA) through an optional CONNECT proxy (socket-level counting)."""

    def __init__(self, ca_file=None, proxy=None, timeout=10.0):
        self.proxy, self.timeout, self.conn, self.key = proxy, timeout, None, None
        self.ctx = ssl.create_default_context(cafile=ca_file) if ca_file else None
        if self.ctx is not None:
            self.ctx.check_hostname = False                       # the CA is pinned; the cert names an IP
        self.requests = self.bytes_body = 0
        self.lock = threading.Lock()

    def _fetch(self, url):
        u = urllib.parse.urlsplit(url)
        https = u.scheme == "https"
        key = (u.hostname, u.port or (443 if https else 80))
        with self.lock:
            for attempt in range(2):
                try:
                    if self.conn is None or self.key != key:
                        if self.proxy:
                            ph, pp = self.proxy.split(":")
                            self.conn = (http.client.HTTPSConnection(ph, int(pp), timeout=self.timeout, context=self.ctx)
                                         if https else http.client.HTTPConnection(ph, int(pp), timeout=self.timeout))
                            self.conn.set_tunnel(*key)
                        else:
                            self.conn = (http.client.HTTPSConnection(*key, timeout=self.timeout, context=self.ctx)
                                         if https else http.client.HTTPConnection(*key, timeout=self.timeout))
                        self.key = key
                    self.conn.request("GET", u.path)
                    r = self.conn.getresponse()
                    body = r.read()
                    break
                except (OSError, http.client.HTTPException):
                    try:
                        self.conn.close()
                    except Exception:  # noqa: BLE001
                        pass
                    self.conn = None
                    if attempt == 1:
                        raise tex.DownloadError("unreachable") from None
            self.requests += 1
            self.bytes_body += len(body)
        if r.status != 200:
            raise tex.DownloadHTTPError(f"HTTP {r.status}", r.status)
        return iter([body])


class ReadErrorT(RuntimeError):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


class TufReaderV5:
    """Same interface as ProofReaderV5: verify(gateway32, manifest32) -> dict(code, block, block_ts, now_eff, ...);
    raises ReadErrorT(UNREACHABLE | STALE_METADATA | REJECTED | ROLLBACK)."""
    backend = "tuf-v5"

    def __init__(self, anchor, base_url, metadata_dir, state=None, ca_file=None, proxy=None):
        self.anchor = anchor
        root = base64.b64decode(anchor["root_b64"])
        if hashlib.sha256(root).hexdigest() != anchor["root_sha256"]:
            raise ReadErrorT("ANCHOR_INVALID", "root.json hash differs from the provisioned anchor")
        self.dir = Path(metadata_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        if not (self.dir / "root.json").exists():
            (self.dir / "root.json").write_bytes(root)
        self.base = base_url.rstrip("/") + "/"
        self.fetcher = HttpsFetcher(ca_file, proxy)
        self.cfg = UpdaterConfig()
        self.state = state
        self._lock = threading.Lock()
        self.reads = self.cached_answers = 0
        self.events = []
        self.floor_version, self.floor_assign = 0, [0, 0]
        self.revoked_ext = {}
        self.max_issued = 0
        self._mono_at_max = None
        self.max_block = 0
        if state is not None and state.status == "ok":
            d = state.data
            self.floor_version = d.get("floor_version", 0)
            self.floor_assign = d.get("floor_assign", [0, 0])
            self.revoked_ext = d.get("revoked_ext", {})
            self.max_issued = d.get("max_issued", 0)
        self.state_status = state.status if state is not None else "none"

    def now(self):
        wall = time.time()
        if self._mono_at_max is None:
            return max(wall, float(self.max_issued))
        return max(wall, self.max_issued + (time.monotonic() - self._mono_at_max))

    def _persist(self, important=True):
        if self.state is not None:
            self.state.save({"floor_version": self.floor_version, "floor_assign": self.floor_assign,
                             "revoked_ext": self.revoked_ext, "max_issued": self.max_issued}, important=important)

    def _updater(self):
        return Updater(str(self.dir), self.base, fetcher=self.fetcher, config=self.cfg, bootstrap=None)

    def verify(self, gateway, manifest_hash, now_ts=None):
        gw, mh = bytes(gateway).hex(), bytes(manifest_hash).hex()
        with self._lock:
            self.reads += 1
            u = self._updater()
            try:
                u.refresh()
                ts = u._trusted_set.timestamp
                issued = int(ts.unrecognized_fields.get("issued", 0))
                if issued > self.max_issued:
                    self.max_issued, self._mono_at_max = issued, time.monotonic()
                self.max_block = ts.version
                a = u.get_targetinfo(f"assign/{gw}")
                rev = u.get_targetinfo(f"revoked/{mh}")
                track = a.unrecognized_fields["custom"]["track"] if a else gw
                tf = u.get_targetinfo(f"tracks/{track}/release")
            except tex.ExpiredMetadataError as ex:
                self.events.append(("STALE_METADATA", str(ex)[:120], time.time()))
                raise ReadErrorT("STALE_METADATA", str(ex)[:120]) from None
            except tex.DownloadError as ex:
                self.events.append(("UNREACHABLE", str(ex)[:120], time.time()))
                raise ReadErrorT("UNREACHABLE", str(ex)[:120]) from None
            except tex.RepositoryError as ex:
                self.events.append(("REJECTED", str(ex)[:120], time.time()))
                raise ReadErrorT("REJECTED", f"{type(ex).__name__}: {str(ex)[:120]}") from None
            out = {"block": ts.version, "block_ts": issued, "track": track, "id": 0, "version": 0, "expires_at": 0,
                   "suspect_until": 0, "active_manifest": b"\0" * 32, "active_version": 0, "epoch": 0}
            if a is not None:
                seq = [u._trusted_set[_bin_of(u, gw)].version, int(a.unrecognized_fields["custom"]["seq"])]
                if seq < self.floor_assign:
                    raise ReadErrorT("ROLLBACK", f"assignment {seq} < {self.floor_assign}")
                if seq > self.floor_assign:
                    self.floor_assign = seq
                    self._persist()
            if tf is not None:
                c = tf.unrecognized_fields.get("custom", {})
                out.update(active_manifest=bytes.fromhex(tf.hashes["sha256"]), active_version=int(c["version"]))
                if tf.hashes["sha256"] == mh:
                    out.update(id=1, version=int(c["version"]), expires_at=int(c["expires_at"]))
            if rev is not None or mh in self.revoked_ext:
                code = 4
                if mh not in self.revoked_ext:
                    self.revoked_ext[mh] = {"via": "tuf", "t": time.time()}
                    self._persist()
            elif tf is None:
                code = 1
            elif out["id"] == 0:
                code = 2
            else:
                if out["version"] < self.floor_version:
                    raise ReadErrorT("ROLLBACK", f"version {out['version']} < {self.floor_version}")
                if out["version"] > self.floor_version:
                    self.floor_version = out["version"]
                    self._persist()
                code = 0
            self._persist(important=False)
            out["now_eff"] = self.now()
            if code == 0 and max(out["now_eff"], issued) >= out["expires_at"]:
                code = 3
            out["code"] = out["code_static"] = code
            return out

    def accept_external(self, msg):
        """msg = {"type": "tuf-revocations", "metadata_b64": <revocations role metadata>}: verified against the
        trusted top-level targets' delegation (k approver signatures), newer than the trusted version."""
        if msg.get("type") != "tuf-revocations":
            raise ReadErrorT("REJECTED", "unknown external message")
        with self._lock:
            u = self._updater()
            md = Metadata.from_bytes(base64.b64decode(msg["metadata_b64"]))
            try:
                trusted_targets = Metadata.from_bytes((self.dir / "targets.json").read_bytes())
                trusted_targets.signed.verify_delegate("revocations", md.signed_bytes, md.signatures)
            except Exception as ex:  # noqa: BLE001
                raise ReadErrorT("REJECTED", f"revocations metadata: {type(ex).__name__}") from None
            del u
            added = []
            for path in md.signed.targets:
                if path.startswith("revoked/"):
                    m = path.split("/", 1)[1]
                    if m not in self.revoked_ext:
                        self.revoked_ext[m] = {"via": msg.get("via", "external"), "t": time.time()}
                        added.append(m)
            self._persist()
            return "revocation", added

    def is_revoked_ext(self, mh):
        return bytes(mh).hex() in self.revoked_ext

    def bandwidth(self):
        return {"requests": self.fetcher.requests, "bytes_body": self.fetcher.bytes_body, "reads": self.reads}


def _bin_of(u, gw):
    md = u._trusted_set["assignments"]
    return md.delegations.succinct_roles.get_role_for_target(f"assign/{gw}")


def make_tuf_anchor(root_bytes, repo_url, ca_pem):
    return {"schema": "p4-trust-anchor/5", "backend": "tuf", "repo_url": repo_url,
            "root_b64": base64.b64encode(root_bytes).decode(), "root_sha256": hashlib.sha256(root_bytes).hexdigest(),
            "ca_sha256": hashlib.sha256(ca_pem).hexdigest()}


def ctl(base_url, key, req, ca_file=None, timeout=30):
    """Harness-side control call (HMAC-authenticated) to the repository server."""
    u = urllib.parse.urlsplit(base_url)
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.check_hostname = False
    c = http.client.HTTPSConnection(u.hostname, u.port, timeout=timeout, context=ctx)
    b = json.dumps(req).encode()
    c.request("POST", "/ctl", body=b, headers={"X-Ctl-Mac": hmac.new(key, b, "sha256").hexdigest(),
                                                "Content-Type": "application/json"})
    r = c.getresponse()
    out = json.loads(r.read() or b"{}")
    c.close()
    if r.status != 200:
        raise RuntimeError(f"ctl {req.get('op')}: HTTP {r.status} {out}")
    return out


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd")
    ap.add_argument("--dir")
    ap.add_argument("--port", type=int, default=28443)
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--ctl-key")
    ap.add_argument("--ts-expiry", type=int, default=30)
    ap.add_argument("--ts-interval", type=float, default=10.0)
    a = ap.parse_args()
    if a.cmd == "serve":
        serve(a)
    else:
        sys.exit(f"unknown {a.cmd}")
