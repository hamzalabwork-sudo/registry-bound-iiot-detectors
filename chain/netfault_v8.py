"""Network fault doubles for the v8 regression tests and harness parts (harness code, not system code).

  FaultHttpServer(mode, ...)  a local HTTP/1.1 server that answers EVERY request (GET or POST) according to `mode`:
      "big"        200, no Content-Length, streams `big_bytes` bytes of filler until done or the client disconnects
      "big_cl"     200 with an announced Content-Length of `big_bytes`, then streams the filler
      "drip"       200 with Content-Length of `answer`, then sends `answer` ONE BYTE every `drip_s` seconds
      "blackhole"  reads the request and never answers (the connection stays open until stop())
      bytes_sent / requests are counted.
  StallProxy(target_host, target_port)  a TCP forwarder in front of a real registry (anvil / TUF repository); modes
      switchable at any time: "pass" (forward), "blackhole" (requests still reach the server, its answers are
      dropped - the client sees an open connection that never answers), "drip" (answers forwarded one byte every
      drip_s seconds). Counts the bytes forwarded to the client.
"""
import socket
import threading
import time


class FaultHttpServer:
    def __init__(self, mode, answer=b"", drip_s=0.5, big_bytes=64 << 20, host="127.0.0.1"):
        self.mode, self.answer, self.drip_s, self.big_bytes = mode, bytes(answer), float(drip_s), int(big_bytes)
        self.bytes_sent = self.requests = 0
        self._stop = threading.Event()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((host, 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        self.url = f"http://{host}:{self.port}"
        self._conns = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self._stop.is_set():
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            self._conns.append(c)
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    @staticmethod
    def _read_request(c):
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = c.recv(65536)
            if not d:
                return None
            buf += d
        head, rest = buf.split(b"\r\n\r\n", 1)
        n = 0
        for ln in head.split(b"\r\n")[1:]:
            if ln.lower().startswith(b"content-length:"):
                n = int(ln.split(b":", 1)[1])
        while len(rest) < n:
            d = c.recv(65536)
            if not d:
                break
            rest += d
        return head

    def _serve(self, c):
        try:
            while not self._stop.is_set():
                if self._read_request(c) is None:
                    return
                self.requests += 1
                if self.mode == "blackhole":
                    self._stop.wait()
                    return
                if self.mode in ("big", "big_cl"):
                    hdr = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    hdr += (b"Content-Length: %d\r\n" % self.big_bytes) if self.mode == "big_cl" else b""
                    hdr += b"Connection: close\r\n\r\n"
                    c.sendall(hdr)
                    chunk = b"[" + b"0," * 32767 + b"0"
                    sent = 0
                    while sent < self.big_bytes and not self._stop.is_set():
                        part = chunk[:min(len(chunk), self.big_bytes - sent)]
                        c.sendall(part)
                        sent += len(part)
                        self.bytes_sent += len(part)
                    return
                if self.mode == "drip":
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n"
                              % len(self.answer))
                    for i in range(len(self.answer)):
                        if self._stop.wait(self.drip_s):
                            return
                        c.sendall(self.answer[i:i + 1])
                        self.bytes_sent += 1
                    continue
                return
        except OSError:
            return
        finally:
            try:
                c.close()
            except OSError:
                pass

    def stop(self):
        self._stop.set()
        for c in self._conns:
            try:
                c.close()
            except OSError:
                pass
        try:
            self.srv.close()
        except OSError:
            pass


class StallProxy:
    def __init__(self, target_host, target_port, host="127.0.0.1", drip_s=1.0):
        self.target = (target_host, int(target_port))
        self.mode, self.drip_s = "pass", float(drip_s)
        self.bytes_to_client = self.dropped = 0
        self._stop = threading.Event()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((host, 0))
        self.srv.listen(64)
        self.port = self.srv.getsockname()[1]
        self.addr = f"{host}:{self.port}"
        self._socks = []
        self.mode_t = time.time()
        threading.Thread(target=self._accept, daemon=True).start()

    def set_mode(self, mode):
        self.mode, self.mode_t = mode, time.time()
        return self.mode_t

    def _accept(self):
        while not self._stop.is_set():
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            try:
                s = socket.create_connection(self.target, timeout=10)
                s.settimeout(None)
            except OSError:
                c.close()
                continue
            self._socks += [c, s]
            threading.Thread(target=self._c2s, args=(c, s), daemon=True).start()
            threading.Thread(target=self._s2c, args=(s, c), daemon=True).start()

    def _c2s(self, c, s):
        try:
            while not self._stop.is_set():
                d = c.recv(65536)
                if not d:
                    break
                s.sendall(d)
        except OSError:
            pass
        finally:
            for x in (c, s):
                try:
                    x.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def _s2c(self, s, c):
        try:
            while not self._stop.is_set():
                d = s.recv(65536)
                if not d:
                    break
                i = 0
                while i < len(d):
                    m = self.mode
                    if m == "blackhole":
                        self.dropped += len(d) - i
                        break
                    if m == "drip":
                        c.sendall(d[i:i + 1])
                        self.bytes_to_client += 1
                        i += 1
                        if self._stop.wait(self.drip_s):
                            return
                        continue
                    c.sendall(d[i:])
                    self.bytes_to_client += len(d) - i
                    i = len(d)
        except OSError:
            pass
        finally:
            for x in (c, s):
                try:
                    x.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def stop(self):
        self._stop.set()
        for x in self._socks:
            try:
                x.close()
            except OSError:
                pass
        try:
            self.srv.close()
        except OSError:
            pass
