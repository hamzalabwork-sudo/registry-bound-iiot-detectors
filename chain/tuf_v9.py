"""TUF reader v9 = tuf_v8.TufReaderV8 with the round-8 TARGETED fixes only (repository side unchanged: tuf_v6).

  A3  (R6 M3, TUF counterpart) MONOTONE SECURE CLOCK: now() = max(wall, clock_base + monotonic time since the last
      accepted timestamp); at every accept clock_base = max(now(), issued). v8 reset the base to the timestamp's signed
      issued time, so a repository that drip-fed GENUINE timestamp metadata slower than it was issued kept every
      timestamp unexpired (python-tuf's reference time = now()) and the visible age near 0 while the real lag grew.
      With v9 the age grows and the timestamp expires (STALE_METADATA) once now() - issued exceeds its expiry.
      max_issued keeps its v8 meaning (newest signed issued time seen).
  A4  (R2 M1) PUSHED REVOCATIONS EXPIRE and cannot resurrect a superseded version:
        * the pushed revocations metadata must be unexpired against secure now() (its signed "expires" field - TUF's
          own validity rule for every metadata file; REVOCATION_EXPIRED otherwise);
        * WITHDRAWAL on TUF = the approvers publish a newer revocations version without the target. If the reader
          holds a cached revocations metadata (written by python-tuf after verification and re-verified here against
          the trusted targets delegation, no network), a pushed version <= the cached version is accepted only for
          targets the cached version also lists (REVOCATION_SUPERSEDED otherwise).
      Carried root chains keep python-tuf's root-rotation rule (unchanged from v8).
Everything else is unchanged from v8.
"""
import base64
import json
from datetime import datetime

import tuf_v8 as T8
from tuf_v6 import AdminV6, MemFetcher, ReadErrorT, own_track_id  # noqa: F401
from tuf_v8 import DEFAULT_MAX_RESPONSE, DEFAULT_READ_DEADLINE_S, HttpsFetcherV8, anchor_sha, make_anchor_v7  # noqa
from tuf.api.metadata import Metadata, Targets


def _ts(iso):
    s = str(iso)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s).timestamp()


class TufReaderV9(T8.TufReaderV8):
    backend = "tuf-v9"

    def __init__(self, anchor, base_url, metadata_dir, **kw):
        super().__init__(anchor, base_url, metadata_dir, **kw)
        self._clock_base = float(self.max_issued)
        self.ext_expired = self.ext_superseded = 0

    # ---------------------------------------------------------------- A3 monotone secure clock
    def now(self):
        w = float(self.wall())
        base = getattr(self, "_clock_base", None)
        if base is None:
            base = float(self.max_issued)
        if self._mono_at is None:
            return max(w, base)
        return max(w, base + (self.mono() - self._mono_at))

    def _accept_time(self, issued):
        base = max(self.now(), float(issued))                # never backwards, elapsed time kept
        if self.cold:
            if issued > self._boot_floor:
                self.cold = False
                self.max_issued = max(self.max_issued, issued)
                self._clock_base, self._mono_at = base, self.mono()
                self.events.append(("FRESH_AFTER_COLD", str(issued), self.wall()))
        elif issued > self.max_issued:
            self.max_issued = issued
            self._clock_base, self._mono_at = base, self.mono()
        if not self.cold and self.max_issued >= self._persisted_issued + self.persist_min_s:
            self._persist()

    def _verify_a10(self, gw32, mh32):
        """tuf_v8 A10 wrapper with the v9 clock base in the snapshot."""
        if self.max_anchor_age_s is None:
            return self._verify_v8(gw32, mh32)
        t_trust = max(self.trust_issued, int(self.max_issued))
        if float(self.wall()) - t_trust > self.max_anchor_age_s:
            self._stale(float(self.wall()) - t_trust)
        snap = (self.max_issued, self._mono_at, self.cold, self._persisted_issued, dict(self.track_floors),
                list(self.assign_floor), self.assign_track, self._clock_base)
        out = self._verify_v8(gw32, mh32)
        age = max(float(self.wall()), float(out["block_ts"])) - t_trust
        if age > self.max_anchor_age_s:
            (self.max_issued, self._mono_at, self.cold, self._persisted_issued, self.track_floors,
             self.assign_floor, self.assign_track, self._clock_base) = snap
            self._persist()
            self._stale(age)
        return out

    # ---------------------------------------------------------------- A4 push: expiry, superseded versions
    def _cached_revocations(self):
        """-> (version, set of target paths) of the cached revocations metadata, verified against the cached
        top-level targets (itself verified against the trusted root); None if absent or not verifiable."""
        try:
            root = self.trusted_root_offline()
            tmd = Metadata[Targets].from_bytes((self.dir / "targets.json").read_bytes())
            root.signed.verify_delegate(Targets.type, tmd.signed_bytes, tmd.signatures)
            rmd = Metadata[Targets].from_bytes((self.dir / "revocations.json").read_bytes())
            tmd.signed.verify_delegate("revocations", rmd.signed_bytes, rmd.signatures)
            return rmd.signed.version, set(rmd.signed.targets)
        except Exception:  # noqa: BLE001 - no usable cache: nothing to compare with
            return None

    def accept_external(self, msg):
        if isinstance(msg, dict) and msg.get("type") == "tuf-revocations":
            try:
                doc = json.loads(base64.b64decode(msg["metadata_b64"], validate=True))
                signed = doc["signed"]
                exp, ver, paths = _ts(signed["expires"]), int(signed["version"]), set(signed["targets"])
            except Exception:  # noqa: BLE001 - malformed: the v8 path refuses it
                exp = None
            if exp is not None:
                now = self.now()
                if exp < now:
                    self.ext_msgs += 1
                    self.ext_expired += 1
                    self.events.append(("EXT_REVOCATION_EXPIRED", f"expires {exp:.0f} < now {now:.0f}", self.wall()))
                    raise ReadErrorT("REVOCATION_EXPIRED", f"pushed revocations metadata expired at {exp:.0f} < "
                                                           f"secure now {now:.0f}")
                cached = self._cached_revocations()
                if cached is not None and ver <= cached[0] and not paths <= cached[1]:
                    self.ext_msgs += 1
                    self.ext_superseded += 1
                    self.events.append(("EXT_REVOCATION_SUPERSEDED", f"v{ver} <= cached v{cached[0]}", self.wall()))
                    raise ReadErrorT("REVOCATION_SUPERSEDED", f"pushed revocations v{ver} <= cached trusted "
                                                              f"v{cached[0]}, which does not list "
                                                              f"{len(paths - cached[1])} of its target(s)")
        return super().accept_external(msg)

    def bandwidth(self):
        b = super().bandwidth()
        b.update(ext_expired=self.ext_expired, ext_superseded=self.ext_superseded)
        return b
