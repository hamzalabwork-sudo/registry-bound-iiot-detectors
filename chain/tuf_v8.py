"""TUF reader v8 = tuf_v7.TufReaderV7 with the round-7 TARGETED fixes only (repository side unchanged: tuf_v6).

  A1  (R2 M1, R6 M3 - the TUF counterpart) every read has ONE overall wall-clock deadline (read_deadline_s): the
      fetcher shuts its socket down when the deadline passes (a drip-feeding or blackholing repository cannot hold a
      read open past it) and fails READ_DEADLINE; response bodies are read in chunks and refused above
      max_response_bytes (RESPONSE_TOO_LARGE); a read that cannot get the reader lock within the deadline fails
      READ_BUSY. Pushed revocations never take the reader lock (separate small lock, no network).
  A3  (R2 M3, M4; rule identical to lightclient_v8)
      * REVOCATIONS ARE MONOTONE: a revocation target of the queried manifest that verifies (k approver signatures
        through the revocations delegation of the anchor-chained root) is acted on FIRST - before the provisioning
        floors and the track / assignment checks - and recorded as terminal (revoked_ext, persisted); a later read
        error or rollback cannot un-revoke it. (TUF has no per-class counters, so there is no counter-collision case.)
      * ROOT CHAIN ON THE PUSH CHANNEL: a pushed revocations metadata may carry "root_chain_b64", the root versions
        after the reader's newest trusted root, each verified with python-tuf's root-rotation rule (threshold of the
        previous root AND of itself). The revocation is then verified against the newest root's targets (approver)
        keys and threshold. Carried roots are used ONLY for that pushed revocation (never written to the metadata
        directory, never used for releases). Stated difference that remains (TRIAGE B3): on TUF a rotation is signed
        by the ROOT keys, on the ledger by k approvers of the previous set.
"""
import base64
import http.client
import json
import socket
import threading
import time
import urllib.parse

import tuf_v6 as T6
import tuf_v7 as T7
from tuf_v6 import AdminV6, MemFetcher, ReadErrorT, own_track_id  # noqa: F401
from tuf_v7 import anchor_sha, make_anchor_v7  # noqa: F401
from tuf.api import exceptions as tex
from tuf.api.metadata import Metadata, Root, Targets

DEFAULT_READ_DEADLINE_S = 30.0
DEFAULT_MAX_RESPONSE = 4 << 20
MAX_PUSH_ROOTS = 8
MAX_ROOT_BYTES = 64 << 10


class HttpsFetcherV8(T6.HttpsFetcherV6):
    """HttpsFetcherV6 with a body cap and an overall deadline (socket shut down when it passes)."""

    def __init__(self, ca_file=None, proxy=None, timeout=10.0, max_response_bytes=DEFAULT_MAX_RESPONSE):
        super().__init__(ca_file, proxy, timeout)
        self.max_response_bytes = int(max_response_bytes)
        self.deadline = None
        self.deadline_hits = self.oversize = 0

    def remaining(self):
        return None if self.deadline is None else self.deadline - time.monotonic()

    def _fetch(self, url):
        u = urllib.parse.urlsplit(url)
        https = u.scheme == "https"
        key = (u.hostname, u.port or (443 if https else 80))
        cap = self.max_response_bytes
        with self.lock:
            for attempt in range(2):
                rem = self.remaining()
                if rem is not None and rem <= 0:
                    self.deadline_hits += 1
                    raise ReadErrorT("READ_DEADLINE", "repository read exceeded its overall wall-clock deadline")
                fired = [False]
                timer = None
                too_large = None
                try:
                    if self.conn is None or self.key != key:
                        self.conn, self.key = self._new(https, key), key
                    conn = self.conn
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
                    conn.request("GET", u.path)
                    r = conn.getresponse()
                    cl = r.getheader("Content-Length")
                    if cl is not None and cl.strip().isdigit() and int(cl) > cap:
                        too_large = int(cl)
                        raise OSError("too large")
                    buf = bytearray()
                    while True:
                        chunk = r.read1(65536)
                        if not chunk:
                            break
                        buf += chunk
                        if len(buf) > cap:
                            too_large = len(buf)
                            raise OSError("too large")
                    if fired[0]:
                        raise OSError("deadline")
                    body = bytes(buf)
                    if r.will_close:
                        conn.close()
                        self.conn = None
                    break
                except (OSError, http.client.HTTPException, ValueError):
                    try:
                        self.conn.close()
                    except Exception:  # noqa: BLE001
                        pass
                    self.conn = None
                    if too_large is not None:
                        self.oversize += 1
                        raise ReadErrorT("RESPONSE_TOO_LARGE", f"repository answer larger than {cap} bytes "
                                                               f"({too_large}+)") from None
                    rem2 = self.remaining()
                    if fired[0] or (rem2 is not None and rem2 <= 0):
                        self.deadline_hits += 1
                        raise ReadErrorT("READ_DEADLINE", "repository read exceeded its overall wall-clock "
                                                          "deadline") from None
                    if attempt == 1:
                        raise tex.DownloadError("unreachable") from None
                finally:
                    if timer is not None:
                        timer.cancel()
            self.requests += 1
            self.bytes_body += len(body)
        if r.status != 200:
            raise tex.DownloadHTTPError(f"HTTP {r.status}", r.status)
        return iter([body])


class TufReaderV8(T7.TufReaderV7):
    backend = "tuf-v8"

    def __init__(self, anchor, base_url, metadata_dir, read_deadline_s=DEFAULT_READ_DEADLINE_S,
                 max_response_bytes=DEFAULT_MAX_RESPONSE, **kw):
        self._ext_lock = threading.Lock()
        self._ext_dirty = False
        self.retired = False
        if kw.get("fetcher") is None:
            kw["fetcher"] = HttpsFetcherV8(kw.get("ca_file"), kw.get("proxy"), kw.get("timeout", 10.0),
                                           max_response_bytes)
        super().__init__(anchor, base_url, metadata_dir, **kw)
        self.read_deadline_s = float(read_deadline_s)

    # ---------------------------------------------------------------- persistence (ext-safe snapshot)
    def _persist(self):
        if self.state is not None and not getattr(self, "retired", False):
            with self._ext_lock:
                rev = dict(self.revoked_ext)
                self._ext_dirty = False
            self.state.save({"track_floors": self.track_floors, "assign_floor": self.assign_floor,
                             "assign_track": self.assign_track, "revoked_ext": rev,
                             "max_issued": self.max_issued}, important=True)
            self.state_writes += 1
        self._persisted_issued = self.max_issued

    def _record_revoked(self, mhh, via, **kw):
        with self._ext_lock:
            if mhh not in self.revoked_ext:
                self.revoked_ext[mhh] = {"via": via, "t": self.wall(), **kw}
                self._ext_dirty = True
                return True
        return False

    # ---------------------------------------------------------------- A1: bounded lock wait + overall deadline
    def verify(self, gw32, mh32):
        t0 = time.monotonic()
        if not self._lock.acquire(timeout=self.read_deadline_s):
            raise ReadErrorT("READ_BUSY", "another registry read holds the reader longer than the read deadline")
        f = self.fetcher
        opened = False
        try:
            if hasattr(f, "deadline") and f.deadline is None:
                f.deadline = t0 + self.read_deadline_s
                opened = True
            return self._verify_a10(gw32, mh32)
        finally:
            if opened:
                f.deadline = None
            if self._ext_dirty:
                try:
                    self._persist()
                except Exception:  # noqa: BLE001
                    pass
            self._lock.release()

    def _verify_a10(self, gw32, mh32):
        """tuf_v7 A10 wrapper (anchor age bound) around the v8 read."""
        if self.max_anchor_age_s is None:
            return self._verify_v8(gw32, mh32)
        t_trust = max(self.trust_issued, int(self.max_issued))
        if float(self.wall()) - t_trust > self.max_anchor_age_s:
            self._stale(float(self.wall()) - t_trust)
        snap = (self.max_issued, self._mono_at, self.cold, self._persisted_issued, dict(self.track_floors),
                list(self.assign_floor), self.assign_track)
        out = self._verify_v8(gw32, mh32)
        age = max(float(self.wall()), float(out["block_ts"])) - t_trust
        if age > self.max_anchor_age_s:
            (self.max_issued, self._mono_at, self.cold, self._persisted_issued, self.track_floors,
             self.assign_floor, self.assign_track) = snap
            self._persist()
            self._stale(age)
        return out

    def _verify_v8(self, gw32, mh32):
        """tuf_v6.TufReaderV6.verify body (caller holds the lock) with the A3 revocation-first rule."""
        gw, mh = bytes(gw32), bytes(mh32)
        if len(gw) != 32 or len(mh) != 32:
            raise ValueError("gateway and manifest must be 32 bytes")
        gwh, mhh = gw.hex(), mh.hex()
        self.reads += 1
        revoked_first = False
        try:
            u = self._updater()
            u.refresh()
            ts, snap = u._trusted_set.timestamp, u._trusted_set.snapshot
            issued = ts.unrecognized_fields.get("issued")
            if not isinstance(issued, int) or issued <= 0:
                raise ReadErrorT("REJECTED", "timestamp without a signed issued time")
            rev = u.get_targetinfo(f"revoked/{mhh}")
            if rev is not None and (rev.hashes.get("sha256") != mhh):
                raise ReadErrorT("REJECTED", "revocation target hash differs from its path")
            rel = track = akey = None
            if rev is not None:                                      # v8 A3: revocation FIRST
                revoked_first = True
            else:
                self._check_min_versions(ts, snap)
                if self.group_mode:
                    track, akey = self._assignment(u, gwh)
                else:
                    track, akey = own_track_id(gw), None
                tf = u.get_targetinfo(f"tracks/{track}/release") if track else None
                if tf is not None:
                    c = T6._custom(tf)
                    h = tf.hashes.get("sha256")
                    if (not isinstance(h, str) or not T6.HEX64.match(h) or not isinstance(c.get("version"), int)
                            or not isinstance(c.get("expires_at"), int)):
                        raise ReadErrorT("REJECTED", "release target malformed")
                    rel = (h, c["version"], c["expires_at"])
                    if rel[1] < self.track_floors.get(track, 0):
                        raise ReadErrorT("ROLLBACK", f"track {track[:12]} version {rel[1]} < "
                                                     f"{self.track_floors[track]}")
            root_version = u._trusted_set.root.version
        except ReadErrorT as ex:
            self.events.append((ex.code, ex.detail[:160], self.wall()))
            raise
        except tex.ExpiredMetadataError as ex:
            self._fail("STALE_METADATA", ex)
        except tex.BadVersionNumberError as ex:
            self._fail("ROLLBACK", ex)
        except tex.DownloadError as ex:
            inner = ex.__cause__ or ex.__context__          # python-tuf wraps fetcher errors in DownloadError
            if isinstance(inner, ReadErrorT):
                self._fail(inner.code, inner)
            self._fail("UNREACHABLE", ex)
        except (tex.RepositoryError, ValueError, KeyError, TypeError, AttributeError) as ex:
            self._fail("REJECTED", ex)
        changed = False
        self._accept_time(issued)
        self.max_block = ts.version
        if akey is not None and akey > self.assign_floor:
            self.assign_floor, self.assign_track, changed = akey, track, True
        if rel is not None and rel[1] > self.track_floors.get(track, 0):
            self.track_floors[track] = rel[1]
            changed = True
        out = {"block": ts.version, "block_ts": issued, "track": track, "version": 0, "expires_at": 0,
               "active_manifest": b"\0" * 32, "active_version": 0, "epoch": root_version,
               "snapshot": snap.version, "assign": akey, "mode": "group" if self.group_mode else "own"}
        if rel is not None:
            out.update(active_manifest=bytes.fromhex(rel[0]), active_version=rel[1])
            if rel[0] == mhh:
                out.update(version=rel[1], expires_at=rel[2])
        if revoked_first:
            code = 4
            changed = self._record_revoked(mhh, "tuf") or changed
        elif rel is None:
            code = 1
        elif rel[0] != mhh:
            code = 2
        else:
            code = 0
        if changed:
            self._persist()
        out["code_static"] = code
        out["now_eff"] = self.now()
        out["time_fresh"] = not self.cold
        if mhh in self.revoked_ext:
            code = 4
        elif code == 0 and max(out["now_eff"], issued) >= out["expires_at"]:
            code = 3
        out["code"] = code
        return out

    # ---------------------------------------------------------------- A3 push: no reader lock, carried root chain
    def _push_root(self, msg):
        root = self.trusted_root_offline()                 # file reads only (python-tuf replaces files atomically)
        chain = msg.get("root_chain_b64")
        if chain is None:
            return root, False
        if not isinstance(chain, list) or len(chain) > MAX_PUSH_ROOTS:
            raise ReadErrorT("REJECTED", "pushed root chain malformed or too long")
        for i, b64 in enumerate(chain):
            if not isinstance(b64, str) or len(b64) > (MAX_ROOT_BYTES * 4) // 3 + 8:
                raise ReadErrorT("REJECTED", f"pushed root {i}: missing or larger than the size limit")
            try:
                raw = base64.b64decode(b64, validate=True)
                new = Metadata[Root].from_bytes(raw)
            except Exception:  # noqa: BLE001
                raise ReadErrorT("REJECTED", f"pushed root {i}: not root metadata") from None
            if new.signed.version != root.signed.version + 1:
                raise ReadErrorT("REJECTED", f"pushed root {i}: version {new.signed.version}, expected "
                                             f"{root.signed.version + 1}")
            try:
                root.signed.verify_delegate(Root.type, new.signed_bytes, new.signatures)
                new.signed.verify_delegate(Root.type, new.signed_bytes, new.signatures)
            except Exception as ex:  # noqa: BLE001
                raise ReadErrorT("REJECTED", f"pushed root {i}: not a rotation of the trusted root "
                                             f"({type(ex).__name__})") from None
            root = new
        return root, bool(chain)

    def accept_external(self, msg):
        self.ext_msgs += 1
        try:
            raw, kids, paths = self._precheck(msg)
            root, carried = self._push_root(msg)
            tb = None
            if not carried:
                try:
                    tb = (self.dir / "targets.json").read_bytes()
                except OSError:
                    tb = None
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
                    raise ReadErrorT("REJECTED", "signature by a key the current root's targets role does not list")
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
        for p in paths:
            m = p.split("/", 1)[1]
            if self._record_revoked(m, msg.get("via", "external"),
                                    verified_by=("carried_root_chain" if carried else
                                                 ("targets" if trusted is not None else "root"))):
                added.append(m)
        if added and self._lock.acquire(blocking=False):
            try:
                self._persist()
            finally:
                self._lock.release()
        return "revocation", added

    def bandwidth(self):
        b = super().bandwidth()
        f = self.fetcher
        b.update(deadline_hits=getattr(f, "deadline_hits", 0), oversize=getattr(f, "oversize", 0))
        return b
