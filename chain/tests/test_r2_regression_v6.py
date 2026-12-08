"""Regression test from R2's offline reproduction (reviews/round5/R2.md M1; scratchpad r2/r2_withdraw_check.py), ported
to the v6 reader (no chain, no RPC). v5.1 behaviour: an external withdrawal by a rotated-out key was accepted and then
voided a 3-of-3 relayed record ("2 valid, 2 needed (1 withdrawn)"). v6: withdrawals are not a reader concept at all."""
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import lightclient_v6 as LC  # noqa: E402
from eth_account import Account  # noqa: E402
from eth_utils import keccak  # noqa: E402


def test_withdrawal_cannot_void_relayed_record():
    ks = sorted([Account.create() for _ in range(4)], key=lambda a: int(a.address, 16))
    a0, a1, a2, a3 = ks
    L = LC.LayoutV6()
    body = {"schema": "p4-trust-anchor/6", "backend": "ledger", "chain_id": 1337, "registry": "0x" + "11" * 20,
            "code_keccak": "0x" + L.code_keccak.hex(), "sealers": [], "approvers": [a0.address, a1.address, a2.address],
            "k": 2, "checkpoint": None, "issued_at": 0}
    rd = LC.ProofReaderV6(LC.make_anchor(body, [a0, a1]), "http://127.0.0.1:1", mode="dev", confirmations=0)
    d = LC.action_digest(1337, rd.address, LC.K_RELEASE, b"\x22" * 32, 0, 2 ** 40, 1)
    words = []
    for a in (a0, a1, a2):
        s = a.unsafe_sign_hash(d).signature
        v = s[64] - 27 if s[64] >= 27 else s[64]
        words += [s[:32], ((v << 255) | int.from_bytes(s[32:64], "big")).to_bytes(32, "big")]
    assert rd._quorum(d, words, 0, "release")
    rd.sets[0].update(hwA=5, hwR=0)
    rd.sets[1] = {"k": 2, "approvers": sorted([a1.address, a2.address, a3.address]), "hwA": None, "hwR": None}
    w = a0.unsafe_sign_hash(keccak(b"\x19P4-WITHDRAW-v5\x00" + (1337).to_bytes(32, "big") + bytes.fromhex(rd.address[2:])
                                   + d)).signature
    with pytest.raises(LC.ReadError):
        rd.accept_external({"type": "withdrawal", "signer": a0.address, "digest": d.hex(), "sig": bytes(w).hex()})
    assert rd._quorum(d, words, 0, "release")                       # still valid: k remain, no withdrawal concept
    # a 2-of-3 record where one signer is outside the set still counts if k members signed
    assert rd._quorum(d, words[:4], 0, "release")
