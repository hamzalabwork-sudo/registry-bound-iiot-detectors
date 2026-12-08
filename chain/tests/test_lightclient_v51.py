"""v5.1 regression tests (development, before freeze 11): reader rule A4 after the fix.
  ANVIL=<anvil> python -m pytest tests/test_lightclient_v51.py -q
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tests"))
from attacks_v5 import ForgerV5, sign_action  # noqa: E402
from chain_v5 import payload_release  # noqa: E402
from manifest import gateway_key  # noqa: E402
from test_lightclient_v5 import TTL, code, env, mh, now, reader, rejects  # noqa: E402,F401


def test_switch_after_revocation_is_accepted(env):
    """v5 bug: while the gateway asked about its revoked manifest, the views already contained the next release; the
    next release was then rejected as back-dated. v5.1 must accept it."""
    node, ch, R = env
    A = ch.approvers[:2]
    gw = gateway_key("s51")
    assert R.register(ch.relayer, A, gw, 1, mh(51), now(ch) + TTL)["ok"]
    rd = reader(node, ch, R)
    assert code(rd, gw, mh(51)) == 0
    assert R.revoke(ch.relayer, A, mh(51))["ok"]
    assert code(rd, gw, mh(51)) == 4
    assert R.register(ch.relayer, A, gw, 2, mh(52), now(ch) + TTL)["ok"]
    ch.w3.provider.make_request("evm_mine", [])
    for _ in range(3):                       # the gateway keeps asking about its revoked manifest
        assert code(rd, gw, mh(51)) == 4
        ch.w3.provider.make_request("evm_mine", [])
    assert code(rd, gw, mh(52)) == 0


def test_backdated_new_record_still_refused(env):
    node, ch, R = env
    A = ch.approvers[:2]
    gw = gateway_key("b51")
    assert R.register(ch.relayer, A, gw, 1, mh(53), now(ch) + TTL)["ok"]
    rd = reader(node, ch, R)
    assert code(rd, gw, mh(53)) == 0
    F = ForgerV5(ch.w3, R.address)
    exp, dl = now(ch) + TTL, now(ch) + 3600
    n = R.seq(1)
    F.release(88, gw, mh(54), 2, exp, words=sign_action(A, ch.chain_id, R.address, 1,
                                                        payload_release(gw, 2, mh(54), exp, True), 0, dl, n),
              deadline=dl, nonce=n, recorded=now(ch) - 3600)
    F.activate(gw, 88, mh(54))
    F.mine()
    rejects(rd, gw, mh(54), "before the")
