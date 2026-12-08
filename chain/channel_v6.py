"""Authenticated local plant channel, signed alert sink, gossip of self-authenticating messages (v6; round-5 R3 M5: smaller frames, gossip = revocations only).

Plant channel (supervisor = server; plant = client). Linux: AF_UNIX socket; Windows: TCP on 127.0.0.1.
  1. server -> HELLO {nonce, gateway, boot_id, build}
  2. client -> AUTH {cnonce, mac = HMAC(plant_key, "p4-plant/5|" + nonce + cnonce)}
  3. server -> OK {mac = HMAC(session, "server|" + nonce + cnonce)}   (the plant authenticates the supervisor too)
  then every frame = len(4) | payload | HMAC(session, direction | payload); the payload header carries a strictly
  increasing seq (no replay, no reordering). session = HMAC(plant_key, "session|" + nonce + cnonce).
  The plant can: infer (rows + the extractor hash it uses), status, push (an external self-authenticating message),
  load (a bundle path; verified like any load). It can NOT start / stop monitoring or stop the supervisor.
Alerts: every event and a periodic heartbeat are canonical JSON signed with the supervisor's Ed25519 alert key and sent
as UDP datagrams to one or more EXTERNAL sinks (another host); SinkReceiver verifies them and detects silence.
Gossip: UDP datagrams carrying k-signed revocations only; a supervisor
verifies them through its reader and forwards accepted ones once to its peers.
"""
import hashlib
import hmac
import json
import os
import socket
import struct
import threading
import time

import numpy as np

DTYPES = {"<f8": np.float64, "<f4": np.float32, "<i8": np.int64, "|u1": np.uint8, "|b1": np.bool_}
MAX_HEADER, MAX_ARRAY = 1 << 16, 1 << 24


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def pack(header, arrays=()):
    arrs = [np.ascontiguousarray(a) for a in arrays]
    header = dict(header)
    header["arrays"] = [{"dtype": a.dtype.str, "shape": list(a.shape)} for a in arrs]
    hb = json.dumps(header, default=str).encode()
    return struct.pack(">I", len(hb)) + hb + b"".join(a.tobytes() for a in arrs)


def unpack(payload):
    n = struct.unpack(">I", payload[:4])[0]
    if n > MAX_HEADER:
        raise ValueError("header too large")
    h = json.loads(payload[4:4 + n])
    off, arrs = 4 + n, []
    for spec in h.get("arrays", []):
        dt = DTYPES.get(spec["dtype"])
        if dt is None:
            raise ValueError("dtype not allowed")
        shape = [int(x) for x in spec["shape"]]
        size = int(np.prod(shape)) * np.dtype(dt).itemsize
        if size > MAX_ARRAY or any(x < 0 for x in shape):
            raise ValueError("array too large")
        arrs.append(np.frombuffer(payload[off:off + size], dtype=dt).reshape(shape).copy())
        off += size
    return h, arrs


def _recvn(sock, n):
    b = bytearray()
    while len(b) < n:
        c = sock.recv(n - len(b))
        if not c:
            raise EOFError
        b += c
    return bytes(b)


def raw_send(sock, payload, mac=b""):
    sock.sendall(struct.pack(">I", len(payload)) + payload + mac)


def raw_recv(sock, with_mac):
    n = struct.unpack(">I", _recvn(sock, 4))[0]
    if n > MAX_ARRAY + MAX_HEADER:
        raise ValueError("frame too large")
    payload = _recvn(sock, n)
    mac = _recvn(sock, 32) if with_mac else b""
    return payload, mac


class Session:
    """MAC'd, sequenced frames on an authenticated connection."""

    def __init__(self, sock, key, is_server):
        self.sock, self.key = sock, key
        self.tx_dir, self.rx_dir = (b"S", b"C") if is_server else (b"C", b"S")
        self.tx_seq = self.rx_seq = 0
        self.lock = threading.Lock()

    def send(self, header, arrays=()):
        with self.lock:
            self.tx_seq += 1
            p = pack({**header, "seq": self.tx_seq}, arrays)
            raw_send(self.sock, p, hmac.new(self.key, self.tx_dir + p, "sha256").digest())

    def recv(self):
        p, mac = raw_recv(self.sock, True)
        if not hmac.compare_digest(mac, hmac.new(self.key, self.rx_dir + p, "sha256").digest()):
            raise PermissionError("FRAME_MAC_INVALID")
        h, a = unpack(p)
        if h.get("seq") != self.rx_seq + 1:
            raise PermissionError("FRAME_SEQ_INVALID")
        self.rx_seq += 1
        return h, a


def server_handshake(sock, plant_key, hello):
    nonce = os.urandom(32)
    raw_send(sock, pack({**hello, "type": "HELLO", "nonce": nonce.hex()}))
    p, _ = raw_recv(sock, False)
    h, _ = unpack(p)
    cn = bytes.fromhex(h.get("cnonce", ""))
    want = hmac.new(plant_key, b"p4-plant/6|" + nonce + cn, "sha256").hexdigest()
    if h.get("type") != "AUTH" or len(cn) != 32 or not hmac.compare_digest(h.get("mac", ""), want):
        raise PermissionError("PLANT_AUTH_FAILED")
    sk = hmac.new(plant_key, b"session|" + nonce + cn, "sha256").digest()
    raw_send(sock, pack({"type": "OK", "mac": hmac.new(sk, b"server|" + nonce + cn, "sha256").hexdigest()}))
    return Session(sock, sk, True)


class PlantClient:
    """The plant side (untrusted for the supervisor, but it holds the plant key)."""

    def __init__(self, address, plant_key, timeout=30.0):
        if isinstance(address, str):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(address)
        p, _ = raw_recv(self.sock, False)
        h, _ = unpack(p)
        self.hello = h
        nonce, cn = bytes.fromhex(h["nonce"]), os.urandom(32)
        raw_send(self.sock, pack({"type": "AUTH", "cnonce": cn.hex(),
                                  "mac": hmac.new(plant_key, b"p4-plant/6|" + nonce + cn, "sha256").hexdigest()}))
        p, _ = raw_recv(self.sock, False)
        h2, _ = unpack(p)
        sk = hmac.new(plant_key, b"session|" + nonce + cn, "sha256").digest()
        if h2.get("type") != "OK" or not hmac.compare_digest(
                h2.get("mac", ""), hmac.new(sk, b"server|" + nonce + cn, "sha256").hexdigest()):
            raise PermissionError("SUPERVISOR_AUTH_FAILED")
        self.s = Session(self.sock, sk, False)
        self.lock = threading.Lock()

    def call(self, cmd, arrays=(), **kw):
        with self.lock:
            self.s.send({"cmd": cmd, **kw}, arrays)
            return self.s.recv()

    def infer(self, X, extractor_sha256):
        h, a = self.call("infer", [np.asarray(X, np.float64)], extractor=extractor_sha256)
        return h, a

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


# ============================================================================ signed alerts -> external sink
class AlertSender:
    def __init__(self, signing_key, sinks, gateway_id, boot_id, build):
        self.key, self.sinks, self.gw, self.boot_id, self.build = signing_key, list(sinks), gateway_id, boot_id, build
        self.seq = 0
        self.lock = threading.Lock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sent = 0

    def send(self, ev):
        with self.lock:
            self.seq += 1
            body = {**ev, "gw": self.gw, "boot_id": self.boot_id, "build": self.build, "aseq": self.seq,
                    "t_sent": time.time()}
            b = canon(body)
            msg = canon({"ev": body, "sig": self.key.sign(b).hex()})
            for h, p in self.sinks:
                try:
                    self.sock.sendto(msg[:60000], (h, int(p)))
                    self.sent += 1
                except OSError:
                    pass


class SinkReceiver:
    """External sink: verifies signatures (Ed25519 public keys per gateway), records events, flags silence and
    replays (aseq must increase per boot_id)."""

    def __init__(self, port, pubkeys, host="0.0.0.0", log_path=None):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        self.pub = {g: Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)) for g, k in pubkeys.items()}
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.port = self.sock.getsockname()[1]
        self.events, self.rejected, self.last = [], 0, {}
        self.lock = threading.Lock()
        self.log = open(log_path, "a", encoding="utf-8") if log_path else None
        self._stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self._stop:
            try:
                data, addr = self.sock.recvfrom(65535)
            except OSError:
                return
            t = time.time()
            try:
                d = json.loads(data)
                ev = d["ev"]
                self.pub[ev["gw"]].verify(bytes.fromhex(d["sig"]), canon(ev))
                k = (ev["gw"], ev["boot_id"])
                if ev["aseq"] <= self.last.get(k, 0):
                    raise ValueError("replay")
                self.last[k] = ev["aseq"]
            except Exception:  # noqa: BLE001
                with self.lock:
                    self.rejected += 1
                continue
            ev["t_recv"] = t
            with self.lock:
                self.events.append(ev)
            if self.log:
                self.log.write(json.dumps(ev) + "\n")
                self.log.flush()

    def since(self, t0, gw=None, kind=None):
        with self.lock:
            return [e for e in self.events if e["t_recv"] >= t0 and (gw is None or e["gw"] == gw)
                    and (kind is None or e.get("kind") == kind)]

    def silent_for(self, gw):
        with self.lock:
            ts = [e["t_recv"] for e in self.events if e["gw"] == gw]
        return time.time() - max(ts) if ts else float("inf")

    def close(self):
        self._stop = True
        self.sock.close()
        if self.log:
            self.log.close()


def ed25519_new():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.generate()
    raw = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return raw, pub.hex()


def ed25519_load(raw):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(raw)


def gossip_send(msg, peers):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    b = json.dumps(msg).encode()
    for h, p in peers:
        try:
            s.sendto(b, (h, int(p)))
        except OSError:
            pass
    s.close()


def msg_id(msg):
    return hashlib.sha256(canon(msg)).hexdigest()
