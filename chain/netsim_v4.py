"""Socket-level byte counter and network attacker for the v4 evaluation (triage F2, B3/B4).

CountingProxy: an HTTP CONNECT proxy on 127.0.0.1. Every byte that crosses the client's socket (TLS records incl. the
handshake, HTTP request / response headers and bodies, chunking) is counted in both directions; TCP/IP headers are
not (estimate: +40 B per segment). The gateway's reader (lightclient_v4.Rpc, proxy="127.0.0.1:<port>") and the TUF
client's HTTP session go through it. mode "block": refuse new tunnels and cut open ones (an eclipse / network
blocking attacker on the gateway's path).
"""
import select
import socket
import threading
import time


class CountingProxy:
    def __init__(self, port=0):
        self.ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.bind(("127.0.0.1", port))
        self.ls.listen(64)
        self.port = self.ls.getsockname()[1]
        self.addr = f"127.0.0.1:{self.port}"
        self.up = self.down = self.tunnels = self.refused = 0     # up = client -> server, down = server -> client
        self.mode = "pass"
        self._lock = threading.Lock()
        self._open = set()
        self._stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def counters(self):
        with self._lock:
            return {"bytes_up": self.up, "bytes_down": self.down, "tunnels": self.tunnels, "refused": self.refused}

    def reset(self):
        with self._lock:
            self.up = self.down = self.tunnels = self.refused = 0

    def set_mode(self, mode):
        self.mode = mode
        if mode == "block":
            with self._lock:
                socks = list(self._open)
            for s in socks:
                try:
                    s.close()
                except OSError:
                    pass

    def _accept(self):
        while not self._stop:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        try:
            req = b""
            while b"\r\n\r\n" not in req and len(req) < 8192:
                b = c.recv(4096)
                if not b:
                    c.close()
                    return
                req += b
            head, rest = req.split(b"\r\n\r\n", 1)
            line = head.split(b"\r\n", 1)[0].decode()
            meth, target = line.split()[:2]
            with self._lock:
                self.up += len(req)
            if meth != "CONNECT" or self.mode == "block":
                with self._lock:
                    self.refused += 1
                c.sendall(b"HTTP/1.1 503 blocked\r\n\r\n")
                c.close()
                return
            host, port = target.rsplit(":", 1)
            s = socket.create_connection((host, int(port)), timeout=20)
            ok = b"HTTP/1.1 200 Connection established\r\n\r\n"
            c.sendall(ok)
            with self._lock:
                self.down += len(ok)
                self.tunnels += 1
                self._open |= {c, s}
            if rest:
                s.sendall(rest)
            self._pipe(c, s)
        except Exception:  # noqa: BLE001
            try:
                c.close()
            except OSError:
                pass

    def _pipe(self, c, s):
        try:
            while True:
                r, _, _ = select.select([c, s], [], [], 60)
                if not r:
                    continue
                for x in r:
                    b = x.recv(65536)
                    if not b:
                        raise EOFError
                    (s if x is c else c).sendall(b)
                    with self._lock:
                        if x is c:
                            self.up += len(b)
                        else:
                            self.down += len(b)
        except Exception:  # noqa: BLE001
            pass
        finally:
            with self._lock:
                self._open -= {c, s}
            for x in (c, s):
                try:
                    x.close()
                except OSError:
                    pass

    def close(self):
        self._stop = True
        try:
            self.ls.close()
        except OSError:
            pass
        self.set_mode("block")


def wait_until(pred, timeout, step=0.05):
    t_end = time.time() + timeout
    while time.time() < t_end:
        if pred():
            return True
        time.sleep(step)
    return False


class KeepAliveStaticServer:
    """GET /<path> from a directory over HTTP/1.1 with keep-alive (TUF repository / mirror for the TUF baseline).
    mode: pass | block."""

    def __init__(self, root):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from pathlib import Path
        self.root, self.mode = Path(root), "pass"
        self.n = {"requests": 0, "blocked": 0}
        srv = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_GET(self):
                srv.n["requests"] += 1
                f = (srv.root / self.path.lstrip("/")).resolve()
                if srv.mode == "block" or not str(f).startswith(str(srv.root.resolve())) or not f.is_file():
                    self.send_response(503 if srv.mode == "block" else 404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                b = f.read_bytes()
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self):
        self.httpd.shutdown()
