"""On-path / malicious-node proxy for v3 (handles JSON-RPC batches; HTTPS upstream such as PureChain).

LyingNodeV3(upstream) modes (set at run time; `pin` = a block number before the revocation):
  pass            forward unchanged
  block           HTTP 503 (unreachable)
  delay           forward after delay_s
  freeze          a node stuck at `pin`: eth_blockNumber = pin, "latest" -> pin, headers above pin -> null
                  (real, correctly sealed but old chain: only freshness can catch it)
  liar_call       v2-style liar for eth_call: verify() answers come from block `pin` but carry the CURRENT block
                  number and wall-clock time (fools the unauthenticated eth_call reader)
  old_proof       real headers; eth_getProof answered at block `pin` (state before the revocation)
  forge_root      headers above `pin` are rewritten with pin's stateRoot and a recomputed hash (seal kept), proofs
                  at `pin`: the forged header no longer recovers to a sealer
  forge_keep_hash same, but the original hash is kept (hash no longer matches the fields)
"""
import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import rlp
from eth_utils import keccak, function_signature_to_4byte_selector

from chain_v2 import free_port

VERIFY_SEL = "0x" + function_signature_to_4byte_selector("verify(bytes32,bytes32,uint64)").hex()


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class LyingNodeV3:
    def __init__(self, upstream, timeout=30):
        self.upstream, self.mode, self.delay_s, self.pin, self.timeout = upstream, "pass", 0.0, None, timeout
        self.n = {"requests": 0, "items": 0, "rewritten": 0, "blocked": 0, "bytes_in": 0, "bytes_out": 0}
        self._root_cache = {}
        self._lock = threading.Lock()
        proxy = self
        if upstream.startswith("https"):
            import truststore
            truststore.inject_into_ssl()

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                with proxy._lock:
                    proxy.n["requests"] += 1
                    proxy.n["bytes_in"] += len(body)
                if proxy.mode == "block":
                    proxy.n["blocked"] += 1
                    self.send_response(503)
                    self.end_headers()
                    return
                if proxy.mode == "delay":
                    time.sleep(proxy.delay_s)
                try:
                    out = proxy.handle(json.loads(body))
                except Exception as ex:  # noqa: BLE001
                    self.send_response(502)
                    self.end_headers()
                    self.wfile.write(str(ex).encode()[:200])
                    return
                data = json.dumps(out).encode()
                with proxy._lock:
                    proxy.n["bytes_out"] += len(data)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.srv = _Server(("127.0.0.1", self.port), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    # ------------------------------------------------------------------ upstream
    def _post(self, obj):
        r = urllib.request.Request(self.upstream, data=json.dumps(obj).encode(),
                                   headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(r, timeout=self.timeout) as f:
            return json.loads(f.read())

    def _up(self, method, params):
        return self._post({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})["result"]

    def freeze_at(self, block=None, mode="freeze"):
        self.pin = int(self._up("eth_blockNumber", []), 16) if block is None else block
        self.mode = mode
        return self.pin

    # ------------------------------------------------------------------ rewriting
    def handle(self, req):
        if isinstance(req, list):
            return [self.handle_one(r) for r in req]
        return self.handle_one(req)

    def handle_one(self, req):
        self.n["items"] += 1
        mode, m, p = self.mode, req.get("method"), list(req.get("params", []))
        rid = req.get("id")
        if mode in ("pass", "delay"):
            return self._post(req)
        pin = self.pin
        if mode == "freeze":
            if m == "eth_blockNumber":
                self.n["rewritten"] += 1
                return {"jsonrpc": "2.0", "id": rid, "result": hex(pin)}
            if m == "eth_getBlockByNumber":
                if p[0] in ("latest", "pending", "safe", "finalized"):
                    p[0] = hex(pin)
                elif int(p[0], 16) > pin:
                    self.n["rewritten"] += 1
                    return {"jsonrpc": "2.0", "id": rid, "result": None}
            if m in ("eth_call", "eth_getProof", "eth_getStorageAt", "eth_getCode") and p and \
                    p[-1] in ("latest", "pending"):
                p[-1] = hex(pin)
            return self._post({**req, "params": p})
        if mode == "liar_call":
            if m == "eth_call" and (p[0].get("data") or p[0].get("input") or "").startswith(VERIFY_SEL):
                latest = int(self._up("eth_blockNumber", []), 16)
                out = self._post({**req, "params": [p[0], hex(pin)]})
                res = out.get("result")
                if res and len(res) >= 2 + 64 * 12:
                    w = [res[2 + 64 * i: 2 + 64 * (i + 1)] for i in range((len(res) - 2) // 64)]
                    w[10] = format(latest, "064x")
                    w[11] = format(int(time.time()), "064x")
                    out["result"] = "0x" + "".join(w)
                    self.n["rewritten"] += 1
                return out
            return self._post(req)
        if mode in ("old_proof", "forge_root", "forge_keep_hash"):
            if m == "eth_getProof":
                self.n["rewritten"] += 1
                return self._post({**req, "params": [p[0], p[1], hex(pin)]})
            if m == "eth_getBlockByNumber" and mode != "old_proof":
                out = self._post(req)
                blk = out.get("result")
                if blk and int(blk["number"], 16) > pin:
                    out["result"] = self._forge(blk, keep_hash=(mode == "forge_keep_hash"))
                    self.n["rewritten"] += 1
                return out
            return self._post(req)
        return self._post(req)

    def _old_root(self):
        if self.pin not in self._root_cache:
            self._root_cache[self.pin] = self._up("eth_getBlockByNumber", [hex(self.pin), False])["stateRoot"]
        return self._root_cache[self.pin]

    def _forge(self, blk, keep_hash):
        from lightclient_v3 import header_fields
        b = dict(blk)
        b["stateRoot"] = self._old_root()
        if not keep_hash:
            b["hash"] = "0x" + keccak(rlp.encode(header_fields(b))).hex()
        return b

    def close(self):
        self.srv.shutdown()
