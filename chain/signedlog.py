"""Signed-log baseline (no blockchain) for the ablation.

An append-only JSON-lines log, every entry signed by ONE operator Ed25519 key and hash-chained to
the previous entry:

  {"seq": n, "prev": sha256(previous entry line), "ts": unix seconds, "type": T, "body": {...},
   "sig": Ed25519(operator, SHA-256(canonical_json({seq, prev, ts, type, body})))}

  T = "release"    body {gateway, version, manifest_hash, expires_at}   register + activate
      "revoke"     body {gateway, manifest_hash, reason}
      "heartbeat"  body {}                                               freshness only

The gateway loader pins the operator public key and replays the log with the same rules as
ModelRegistry.sol (monotonic versions per gateway, no re-use of a manifest, revoked is terminal,
expiry), so verify() returns the same codes. What the log CANNOT give (the point of the ablation):
  * k-of-n: one operator key decides (a stolen key registers anything);
  * freshness: a gateway that is served an older, correctly signed prefix of the log cannot tell
    unless it persisted the head it saw before (pin_head) or requires a recent heartbeat (max_age_s);
  * a single writer/host: the log host can withhold entries (e.g. a revocation).
"""
import hashlib
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from manifest import canonical_json

OK, NO_ACTIVE, MISMATCH, EXPIRED, REVOKED, NOT_ACTIVE, STALE, LOG_INVALID = 0, 1, 2, 3, 4, 5, 6, 7
GENESIS_PREV = "0" * 64


def _payload(e):
    return hashlib.sha256(canonical_json({k: e[k] for k in ("seq", "prev", "ts", "type", "body")})).digest()


def line_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def load_or_create_key(path):
    """Dev operator key (PEM, unencrypted, kept under paper4/chain/.secrets/, never printed)."""
    path = Path(path)
    if path.exists():
        return serialization.load_pem_private_key(path.read_bytes(), password=None)
    k = Ed25519PrivateKey.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    return k


def public_bytes(priv):
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class SignedLogWriter:
    def __init__(self, path, priv, clock=time.time):
        self.path, self.priv, self.clock = Path(path), priv, clock
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.write_text("")
        lines = [ln for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.seq = len(lines)
        self.prev = line_hash(lines[-1]) if lines else GENESIS_PREV

    def append(self, typ, body):
        t0 = time.perf_counter()
        e = {"seq": self.seq, "prev": self.prev, "ts": int(self.clock()), "type": typ, "body": body}
        e["sig"] = self.priv.sign(_payload(e)).hex()
        line = json.dumps(e, sort_keys=True, separators=(",", ":"))
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()
        self.seq += 1
        self.prev = line_hash(line)
        return {"seq": e["seq"], "line": line, "latency_s": time.perf_counter() - t0}

    def release(self, gateway_hex, version, manifest_hex, expires_at):
        return self.append("release", {"gateway": gateway_hex, "version": int(version),
                                       "manifest_hash": manifest_hex, "expires_at": int(expires_at)})

    def revoke(self, gateway_hex, manifest_hex, reason="revoked"):
        return self.append("revoke", {"gateway": gateway_hex, "manifest_hash": manifest_hex, "reason": reason})

    def heartbeat(self):
        return self.append("heartbeat", {})


class SignedLogReader:
    """Loader-side reader. source: a path (or a callable returning the log text, e.g. an HTTP fetch
    or, in the harness, an attacker-controlled view). pin_head=True persists the highest (seq, hash)
    seen, so a later shorter/forked log is flagged LOG_INVALID (truncation / fork / freeze below
    the pinned head); a fresh gateway has nothing pinned."""

    backend = "signedlog"

    def __init__(self, source, operator_pub: bytes, max_age_s=None, pin_head=False, clock=time.time):
        self.source, self.pub = source, Ed25519PublicKey.from_public_bytes(operator_pub)
        self.max_age_s, self.pin_head, self.clock = max_age_s, pin_head, clock
        self.pinned = None           # (seq, line_hash)
        self.reads = 0

    def _text(self):
        if callable(self.source):
            return self.source()
        return Path(self.source).read_text(encoding="utf-8")

    def replay(self):
        """Verify signatures + hash chain and rebuild the registry state. Returns (state, problem)."""
        lines = [ln for ln in self._text().splitlines() if ln.strip()]
        prev, rel, active, maxv, last_ts = GENESIS_PREV, {}, {}, {}, None
        hashes = []
        for i, ln in enumerate(lines):
            try:
                e = json.loads(ln)
                if e["seq"] != i or e["prev"] != prev:
                    return None, f"chain broken at seq {i}"
                self.pub.verify(bytes.fromhex(e["sig"]), _payload(e))
            except Exception as ex:  # noqa: BLE001
                return None, f"bad entry {i}: {type(ex).__name__}"
            prev = line_hash(ln)
            hashes.append(prev)
            last_ts = e["ts"]
            b = e["body"]
            if e["type"] == "release":
                gw, mh = b["gateway"], b["manifest_hash"]
                if b["version"] <= maxv.get(gw, 0) or (gw, mh) in rel:
                    continue                      # rule violation: ignored (as the contract would revert)
                maxv[gw] = b["version"]
                if gw in active:
                    rel[active[gw]]["status"] = "superseded"
                rel[(gw, mh)] = {"version": b["version"], "expires_at": b["expires_at"], "status": "active",
                                 "seq": i}
                active[gw] = (gw, mh)
            elif e["type"] == "revoke":
                key = (b["gateway"], b["manifest_hash"])
                if key in rel and rel[key]["status"] != "revoked":
                    if active.get(b["gateway"]) == key:
                        del active[b["gateway"]]
                    rel[key]["status"] = "revoked"
        if self.pin_head and self.pinned is not None:
            pseq, ph = self.pinned
            if len(hashes) <= pseq or hashes[pseq] != ph:
                return None, f"log shorter than / forked from pinned head seq {pseq}"
        if self.pin_head and hashes:
            self.pinned = (len(hashes) - 1, hashes[-1])
        return {"rel": rel, "active": active, "n": len(lines), "last_ts": last_ts}, None

    def verify(self, gateway: bytes, manifest_hash: bytes, now_ts: int):
        """Same codes as ModelRegistry.verify (+ STALE / LOG_INVALID)."""
        self.reads += 1
        st, problem = self.replay()
        if problem:
            return {"code": LOG_INVALID, "detail": problem, "block": None}
        gw, mh = gateway.hex(), manifest_hash.hex()
        if self.max_age_s is not None and (st["last_ts"] is None or now_ts - st["last_ts"] > self.max_age_s):
            return {"code": STALE, "detail": "no recent signed entry", "block": st["n"]}
        r = st["rel"].get((gw, mh))
        out = {"block": st["n"], "id": r["seq"] if r else 0, "version": r["version"] if r else 0,
               "expires_at": r["expires_at"] if r else 0}
        if r is None:
            out["code"] = NO_ACTIVE if gw not in st["active"] else MISMATCH
        elif r["status"] == "revoked":
            out["code"] = REVOKED
        elif st["active"].get(gw) != (gw, mh):
            out["code"] = NOT_ACTIVE
        elif now_ts >= r["expires_at"]:
            out["code"] = EXPIRED
        else:
            out["code"] = OK
        return out
