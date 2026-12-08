"""Network-side adversaries (A4, on path between gateway and registry) and a static HTTP server for the TUF baseline.

  RpcProxy(upstream)     JSON-RPC proxy in front of an EVM node; mode (set at run time):
      pass               forward unchanged
      block              answer HTTP 503 (registry unreachable)
      delay              forward after `delay_s`
      stale              a node frozen at block N: every "latest"/"pending" tag in eth_call / eth_getBlockByNumber /
                         eth_getBalance... is rewritten to N and eth_blockNumber answers N (an eclipsed or stopped node)
      liar               a malicious node: state of block N, but verify() answers carry the CURRENT block number and
                         wall-clock timestamp (fresh-looking stale state; possible because eth_call answers are not
                         authenticated - the honest-node assumption)
  StaticServer(root)     serves files under root (TUF metadata); per-path views; modes pass / block / delay
"""
import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from chain_v2 import free_port

VERIFY_SELECTOR = None


def _verify_selector():
    global VERIFY_SELECTOR
    if VERIFY_SELECTOR is None:
        from eth_utils import function_signature_to_4byte_selector
        VERIFY_SELECTOR = "0x" + function_signature_to_4byte_selector("verify(bytes32,bytes32,uint64)").hex()
    return VERIFY_SELECTOR


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class RpcProxy:
    def __init__(self, upstream):
        self.upstream, self.mode, self.delay_s, self.pin = upstream, "pass", 0.0, None
        self.n = {"requests": 0, "blocked": 0, "rewritten": 0}
        proxy = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                proxy.n["requests"] += 1
                mode = proxy.mode
                if mode == "block":
                    proxy.n["blocked"] += 1
                    self.send_response(503)
                    self.end_headers()
                    return
                if mode == "delay":
                    time.sleep(proxy.delay_s)
                req = json.loads(body)
                if mode in ("stale", "liar"):
                    req, fake = proxy._rewrite(req)
                    body = json.dumps(req).encode()
                out = proxy._forward(body)
                if mode in ("stale", "liar"):
                    out = proxy._patch(req, out, mode)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.srv = _Server(("127.0.0.1", self.port), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def _forward(self, body):
        r = urllib.request.Request(self.upstream, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(r, timeout=60) as resp:
            return resp.read()

    def _upstream_call(self, method, params):
        return json.loads(self._forward(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                    "params": params}).encode()))["result"]

    def freeze_at(self, block=None, mode="stale"):
        self.pin = int(self._upstream_call("eth_blockNumber", []), 16) if block is None else block
        self.mode = mode
        return self.pin

    def _rewrite(self, req):
        m, p = req.get("method"), list(req.get("params", []))
        tag = hex(self.pin)
        if m == "eth_blockNumber":
            req["__answer"] = tag
        elif m in ("eth_call", "eth_getBalance", "eth_getCode", "eth_getTransactionCount", "eth_getStorageAt"):
            if len(p) < 2:
                p.append(tag)
            elif p[-1] in ("latest", "pending", "safe", "finalized") or p[-1] is None:
                p[-1] = tag
            self.n["rewritten"] += 1
        elif m == "eth_getBlockByNumber" and p and p[0] in ("latest", "pending"):
            p[0] = tag
        req["params"] = p
        return req, None

    def _patch(self, req, out, mode):
        if req.get("__answer"):
            o = json.loads(out)
            o["result"] = req["__answer"]
            return json.dumps(o).encode()
        if mode != "liar" or req.get("method") != "eth_call":
            return out
        p = req["params"]
        data = (p[0].get("data") or p[0].get("input") or "")
        if not data.startswith(_verify_selector()):
            return out
        o = json.loads(out)
        res = o.get("result")
        if not res or len(res) < 2 + 64 * 11:
            return out
        latest = int(self._upstream_call("eth_blockNumber", []), 16)
        words = [res[2 + 64 * i: 2 + 64 * (i + 1)] for i in range((len(res) - 2) // 64)]
        words[9] = format(latest, "064x")
        words[10] = format(int(time.time()), "064x")
        o["result"] = "0x" + "".join(words)
        return json.dumps(o).encode()

    def close(self):
        self.srv.shutdown()


class StaticServer:
    """GET /<view>/<path>: file root/<views[view]>/<path>. mode: pass | block | delay."""

    def __init__(self, root):
        self.root, self.views, self.mode, self.delay_s = Path(root), {}, "pass", 0.0
        self.n = {"requests": 0, "blocked": 0}
        srv = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                srv.n["requests"] += 1
                if srv.mode == "block":
                    srv.n["blocked"] += 1
                    self.send_response(503)
                    self.end_headers()
                    return
                if srv.mode == "delay":
                    time.sleep(srv.delay_s)
                parts = self.path.lstrip("/").split("/", 1)
                if len(parts) != 2:
                    self.send_response(404)
                    self.end_headers()
                    return
                base = srv.root / srv.views.get(parts[0], parts[0])
                f = (base / parts[1]).resolve()
                if not str(f).startswith(str(base.resolve())) or not f.is_file():
                    self.send_response(404)
                    self.end_headers()
                    return
                b = f.read_bytes()
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.srv = _Server(("127.0.0.1", self.port), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
