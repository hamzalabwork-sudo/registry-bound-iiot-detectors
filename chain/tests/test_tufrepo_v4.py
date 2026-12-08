"""Unit test of the TUF delegation baseline (tufrepo_v4): one k-signed delegated update revokes every member of a
group; an under-signed delegated update is refused by the repository; fetch through the counting proxy.
  python -m pytest tests/test_tufrepo_v4.py -q
"""
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from netsim_v4 import CountingProxy, KeepAliveStaticServer  # noqa: E402
from tufrepo_v3 import RepositoryRefused  # noqa: E402
from tufrepo_v4 import TufGroupReader, TufRepoDelegated  # noqa: E402

WORK = HERE / "runs" / "v4" / "work" / "pytest_tuf"


def test_group_revocation_one_update():
    repo = TufRepoDelegated(WORK / "repo")
    srv = KeepAliveStaticServer(repo.dir)
    px = CountingProxy()
    try:
        gws = [f"{i:064x}" for i in range(5)]
        repo.add_group("G1", gws, repo.approvers[:2])
        mh = "ab" * 32
        repo.group_release("G1", 1, mh, int(time.time()) + 3600, repo.approvers[1:])
        rds = [TufGroupReader(WORK / f"gw{i}", srv.url + "/live/metadata", repo.root_bytes(), g, proxy=px.addr)
               for i, g in enumerate(gws)]
        assert all(r.verify(mh, int(time.time()))["code"] == "OK" for r in rds)
        with pytest.raises(RepositoryRefused):
            repo.group_revoke("G1", mh, repo.approvers[:1])
        repo.group_revoke("G1", mh, repo.approvers[:2])
        assert all(r.verify(mh, int(time.time()))["code"] == "REVOKED" for r in rds)
        assert px.counters()["bytes_down"] > 0 and px.counters()["tunnels"] == 5
    finally:
        px.close()
        srv.stop()
