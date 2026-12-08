"""Plant channel v9 = channel_v6 with the round-8 TARGETED change of the handshake only (R3 M3).

  * The server's first frame (HELLO) carries ONLY the server nonce: no gateway id, boot id or build is sent before
    the client has proven the plant key (v6 sent all three to any local account that could connect).
  * The identity (gateway, boot_id, build) is sent in the server's OK frame, MAC'd together with the nonces under the
    session key: mac = HMAC(sk, "server|" + nonce + cnonce + canon(identity)). The client checks it.
Everything else (framing, Session, alerts, gossip, ed25519 helpers) is channel_v6, re-exported.
"""
import hmac
import os
import socket
import threading

import channel_v6 as C6
from channel_v6 import (AlertSender, Session, canon, ed25519_load, ed25519_new, gossip_send, msg_id, pack,  # noqa
                        raw_recv, raw_send, unpack)

TAG = b"p4-plant/9|"


def server_handshake(sock, plant_key, identity):
    nonce = os.urandom(32)
    raw_send(sock, pack({"type": "HELLO", "v": 9, "nonce": nonce.hex()}))
    p, _ = raw_recv(sock, False)
    h, _ = unpack(p)
    cn = bytes.fromhex(h.get("cnonce", "")) if isinstance(h.get("cnonce"), str) else b""
    want = hmac.new(plant_key, TAG + nonce + cn, "sha256").hexdigest()
    if h.get("type") != "AUTH" or len(cn) != 32 or not hmac.compare_digest(str(h.get("mac", "")), want):
        raise PermissionError("PLANT_AUTH_FAILED")
    sk = hmac.new(plant_key, b"session|" + nonce + cn, "sha256").digest()
    ident = {k: identity.get(k) for k in ("gateway", "boot_id", "build")}
    raw_send(sock, pack({"type": "OK", "identity": ident,
                         "mac": hmac.new(sk, b"server|" + nonce + cn + canon(ident), "sha256").hexdigest()}))
    return Session(sock, sk, True)


class PlantClient:
    """The plant side of the v9 channel (same API as channel_v6.PlantClient; .hello = the MAC'd identity)."""

    def __init__(self, address, plant_key, timeout=30.0):
        if isinstance(address, str):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(address)
        p, _ = raw_recv(self.sock, False)
        h, _ = unpack(p)
        self.pre_auth_hello = h
        nonce, cn = bytes.fromhex(h["nonce"]), os.urandom(32)
        raw_send(self.sock, pack({"type": "AUTH", "cnonce": cn.hex(),
                                  "mac": hmac.new(plant_key, TAG + nonce + cn, "sha256").hexdigest()}))
        p, _ = raw_recv(self.sock, False)
        h2, _ = unpack(p)
        sk = hmac.new(plant_key, b"session|" + nonce + cn, "sha256").digest()
        ident = h2.get("identity") if isinstance(h2.get("identity"), dict) else {}
        if h2.get("type") != "OK" or not hmac.compare_digest(
                str(h2.get("mac", "")), hmac.new(sk, b"server|" + nonce + cn + canon(ident), "sha256").hexdigest()):
            raise PermissionError("SUPERVISOR_AUTH_FAILED")
        self.hello = ident
        self.s = Session(self.sock, sk, False)
        self.lock = threading.Lock()

    call = C6.PlantClient.call
    infer = C6.PlantClient.infer
    close = C6.PlantClient.close
