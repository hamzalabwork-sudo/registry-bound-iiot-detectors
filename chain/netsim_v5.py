"""Socket-level byte counter and network attacker for v5 (extends netsim_v4.CountingProxy).
Modes: pass | block (refuse new tunnels, cut open ones: a network outage / a refusing attacker) | blackhole (accept and
then never answer; open tunnels stop forwarding: a stalling attacker, detected only by timeouts)."""
import select
import threading
import time

from netsim_v4 import CountingProxy


class ProxyV5(CountingProxy):
    def _handle(self, c):
        if self.mode == "blackhole":
            try:
                while self.mode == "blackhole" and not self._stop:
                    time.sleep(0.2)
            finally:
                try:
                    c.close()
                except OSError:
                    pass
            return
        return super()._handle(c)

    def _pipe(self, c, s):
        try:
            while True:
                if self.mode == "blackhole":
                    time.sleep(0.1)
                    continue
                if self.mode == "block":
                    raise EOFError
                r, _, _ = select.select([c, s], [], [], 1.0)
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


def start_proxy():
    p = ProxyV5()
    threading.Thread(target=lambda: None, daemon=True).start()
    return p
