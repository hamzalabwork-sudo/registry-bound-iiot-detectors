"""Unit tests of tuf_v5 (repository + reader) over a local plain-HTTP server (development tests, pre-freeze).
  python -m pytest tests/test_tuf_v5.py -q
"""
import base64
import http.server
import socketserver
import sys
import threading
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import tuf_v5 as T  # noqa: E402


class _Q(http.server.SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass


@pytest.fixture()
def repo(tmp_path):
    r = T.TufRepoV5(tmp_path / "repo", ts_expiry_s=30)
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), lambda *x, **k: _Q(*x, directory=str(r.dir), **k))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield r, f"http://127.0.0.1:{srv.server_address[1]}/metadata/", tmp_path
    srv.shutdown()


def reader(r, url, tmp, name="gw"):
    a = T.make_tuf_anchor(r.root_bytes(1), url, b"")
    return T.TufReaderV5(a, url, tmp / name)


GW = bytes.fromhex("11" * 32)
M1, M2 = bytes.fromhex("aa" * 32), bytes.fromhex("bb" * 32)


def test_release_assign_revoke(repo):
    r, url, tmp = repo
    r.release("grpA", 1, M1.hex(), int(time.time()) + 86400)
    r.assign(GW.hex(), "grpA")
    rd = reader(r, url, tmp)
    out = rd.verify(GW, M1)
    assert out["code"] == 0 and out["version"] == 1 and out["block_ts"] > 0
    assert rd.verify(GW, M2)["code"] == 2
    r.release("grpA", 2, M2.hex(), int(time.time()) + 86400)
    assert rd.verify(GW, M2)["code"] == 0 and rd.floor_version == 2
    r.revoke(M2.hex())
    assert rd.verify(GW, M2)["code"] == 4


def test_external_revocation_and_rotation(repo):
    r, url, tmp = repo
    r.release("grpB", 1, M1.hex(), int(time.time()) + 86400)
    r.assign(GW.hex(), "grpB")
    rd = reader(r, url, tmp)
    assert rd.verify(GW, M1)["code"] == 0
    r2 = T.TufRepoV5(tmp / "other")                 # a revocation signed by keys the gateway does not trust
    r2.revoke(M1.hex())
    with pytest.raises(T.ReadErrorT):
        rd.accept_external({"type": "tuf-revocations", "metadata_b64": base64.b64encode(r2.revocations_bytes()).decode()})
    # signed but not published to the repository: delivered by push
    msg = r.revocation_message(M1.hex())
    rd.accept_external({"type": "tuf-revocations", "metadata_b64": base64.b64encode(msg).decode()})
    assert rd.verify(GW, M1)["code"] == 4
    # offline root rotates the approver keys; a fresh gateway follows root v2
    r.rotate_approvers()
    r.release("grpB", 2, M2.hex(), int(time.time()) + 86400)
    rd2 = reader(r, url, tmp, "gw2")
    assert rd2.verify(GW, M2)["code"] == 0


def test_stale_timestamp(repo):
    r, url, tmp = repo
    r.release("grpC", 1, M1.hex(), int(time.time()) + 86400)
    r.assign(GW.hex(), "grpC")
    r.ts_expiry_s = 1
    r.heartbeat()
    time.sleep(2.2)
    rd = reader(r, url, tmp)
    with pytest.raises(T.ReadErrorT) as e:
        rd.verify(GW, M1)
    assert e.value.code == "STALE_METADATA"
