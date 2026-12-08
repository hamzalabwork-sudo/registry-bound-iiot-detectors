"""Tests of the authenticated reader v4 (lightclient_v4.ProofReaderV4).
  (1) anvil: for random registry states the reader's answer (proofs + signature checks) equals ModelRegistryV4.verify()
      via eth_call at the same block;
  (2) anvil, colluding sealers simulated by forged storage (attacks_v4.Forger): an unapproved release, a release with
      one approver's signature, a forged approver-set rotation, a forged track assignment and a forged revocation
      are all rejected (SIGNATURE_INVALID) although the contract's own verify() on that state answers OK / REVOKED;
      a legitimate rotation is followed;
  (3) synthetic clique chains: decreasing or future header timestamps (HEADER_TIME), the clock floor, and re-anchoring
      at an epoch checkpoint after a gap beyond max_catchup.
  ANVIL=<anvil.exe> python -m pytest tests/test_lightclient_v4.py -q
"""
import random
import sys
import time
from pathlib import Path

import pytest
import rlp
from eth_account import Account
from eth_utils import keccak

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import lightclient_v4 as LC  # noqa: E402
from attacks_v4 import Forger, compact_words  # noqa: E402
from chain_v4 import K, AnvilNode, ChainV4, RegistryV4, action_digest, payload_release, payload_rotate  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402


@pytest.fixture()
def anvil():
    node = AnvilNode()
    ch = ChainV4("anvil", url=node.url)
    R = RegistryV4(ch)
    R.deploy(ch.approvers, 2, 600, 3, 86400, 3, 86400, 86400, 10)
    yield node, ch, R
    node.stop()


def reader(node, ch, R, c=0):
    return LC.ProofReaderV4(R.address, node.url, ch.chain_id, [a.address for a in ch.approvers], 2, mode="dev",
                            confirmations=c)


def now(ch):
    return max(int(time.time()), ch.now())


def test_digest_matches_contract(anvil):
    node, ch, R = anvil
    ph = payload_release(b"\1" * 32, 3, b"\2" * 32, 10 ** 10, True)
    assert R.view("actionDigest", 1, ph, 0, 123, 456) == \
        LC.action_digest(ch.chain_id, R.address, 1, ph, 0, 123, 456) == \
        action_digest(ch.chain_id, R.address, 1, ph, 0, 123, 456)


def test_proof_answers_equal_eth_call(anvil):
    node, ch, R = anvil
    A, rel = ch.approvers, ch.relayer
    rng = random.Random(4)
    gws = [gateway_key(f"lc4/gw{i}") for i in range(4)]
    G = gateway_key("lc4/group")
    mhs = [manifest_hash({"lc4": i}) for i in range(6)]
    assert R.register(rel, A[:2], G, 1, mhs[5], now(ch) + 86400, True)["ok"]
    assert R.assign(rel, A[1:], G, gws[2:])["ok"]
    rds = {g: reader(node, ch, R) for g in gws}
    checked = 0
    for step in range(30):
        op = rng.randrange(7)
        t = rng.choice(gws[:2] + [G])
        try:
            if op == 0:
                R.register(rel, A[:2], t, R.view("maxVersion", t) + 1, rng.choice(mhs[:5]),
                           now(ch) + rng.choice([4, 86400]), rng.random() < 0.6)
            elif op == 1:
                R.revoke(rel, A[1:], rng.choice(mhs[:5]))
            elif op == 2 and R.view("releaseCount"):
                rid = rng.randrange(1, R.view("releaseCount") + 1)
                r = R.release(rid)
                R.activate(rel, A[::2], r["track"], r["mh"], r["version"])
            elif op == 3 and R.view("releaseCount"):
                R.flag(A[rng.randrange(3)], rng.randrange(1, R.view("releaseCount") + 1))
            elif op == 4 and R.view("releaseCount"):
                R.clear(rel, A[:2], rng.randrange(1, R.view("releaseCount") + 1))
            elif op == 5:
                R.heartbeat(ch.outsider)
            else:
                time.sleep(1.1)
                R.heartbeat(ch.outsider)
        except Exception:  # noqa: BLE001
            pass
        blk = ch.w3.eth.block_number
        for g in gws:
            for m in mhs:
                try:
                    a = rds[g].verify(g, m)
                except LC.ReadError as e:
                    if e.code == "ROLLBACK":           # the gateway-local floor refuses an older line (by design)
                        continue
                    raise
                assert a["block"] == blk
                b = R.c.functions.verify(g, m, int(a["now_eff"])).call(block_identifier=blk)
                assert (a["code"], a["id"], a["active_id"], a["version"], a["expires_at"], a["suspect_until"],
                        a["active_manifest"], a["active_version"], a["track"]) == \
                       (b[0], b[2], b[6], b[3], b[4], b[5], bytes(b[7]), b[8], bytes(b[1])), (step, op)
                checked += 1
    assert checked >= 30 * 20


def test_forged_states_rejected(anvil):
    """Colluding sealers (forged storage) cannot make the gateway run anything no quorum signed."""
    node, ch, R = anvil
    A, rel = ch.approvers, ch.relayer
    gw, other = gateway_key("lc4/victim"), gateway_key("lc4/other")
    good, bad = manifest_hash({"good": 1}), manifest_hash({"backdoor": 1})
    assert R.register(rel, A[:2], gw, 1, good, now(ch) + 86400, True)["ok"]
    F = Forger(ch.w3, R.address)
    rd = reader(node, ch, R)
    assert rd.verify(gw, good)["code"] == 0
    # (a) unapproved release, no signatures
    F.release(99, gw, bad, 2, now(ch) + 86400, words=[])
    F.activate(gw, 99, bad)
    F.mine()
    assert R.verify(gw, bad, now(ch))["code"] == 0, "the contract's own verify() answers OK on the forged state"
    with pytest.raises(LC.ReadError) as e:
        reader(node, ch, R).verify(gw, bad)
    assert e.value.code == "SIGNATURE_INVALID"
    # (b) one approver key + colluding sealers
    ph = payload_release(gw, 2, bad, now(ch) + 86400, True)
    d = action_digest(ch.chain_id, R.address, K["Release"], ph, 0, 2 ** 40, 5)
    w = compact_words(bytes(A[2].unsafe_sign_hash(d).signature))
    F.release(99, gw, bad, 2, now(ch) + 86400, words=w, deadline=2 ** 40, nonce=5)
    F.mine()
    with pytest.raises(LC.ReadError) as e:
        reader(node, ch, R).verify(gw, bad)
    assert e.value.code == "SIGNATURE_INVALID"
    # (c) forged approver-set rotation to attacker keys, release signed by them
    X = [Account.create() for _ in range(3)]
    xs = sorted(X, key=lambda a: int(a.address, 16))
    F.approver_set(1, [a.address for a in xs], 2, kind=1,
                   words=sum((compact_words(bytes(a.unsafe_sign_hash(action_digest(
                       ch.chain_id, R.address, K["Rotate"], payload_rotate([b.address for b in xs], 2), 0, 2 ** 40,
                       9)).signature)) for a in xs[:2]), []))
    d1 = action_digest(ch.chain_id, R.address, K["Release"], ph, 1, 2 ** 40, 5)
    F.release(99, gw, bad, 2, now(ch) + 86400, words=sum((compact_words(bytes(a.unsafe_sign_hash(d1).signature))
                                                          for a in xs[:2]), []), epoch=1, deadline=2 ** 40, nonce=5)
    F.mine()
    with pytest.raises(LC.ReadError) as e:
        reader(node, ch, R).verify(gw, bad)
    assert e.value.code == "SIGNATURE_INVALID"


def test_forged_assignment_and_revocation(anvil):
    node, ch, R = anvil
    A, rel = ch.approvers, ch.relayer
    gw, G = gateway_key("lc4/a"), gateway_key("lc4/G")
    m1, m2 = manifest_hash({"a": 1}), manifest_hash({"a": 2})
    assert R.register(rel, A[:2], gw, 1, m1, now(ch) + 86400, True)["ok"]
    assert R.register(rel, A[:2], G, 1, m2, now(ch) + 86400, True)["ok"]       # legit release for ANOTHER group
    F = Forger(ch.w3, R.address)
    F.track_of(gw, G, 0)                         # sealers move the gateway onto the group without an assignment
    F.mine()
    with pytest.raises(LC.ReadError) as e:
        reader(node, ch, R).verify(gw, m2)
    assert e.value.code == "SIGNATURE_INVALID"
    F.track_of(gw, b"\0" * 32, 0)
    F.revoke(m1)                                 # forged revocation: must not become terminal at the gateway
    F.mine()
    with pytest.raises(LC.ReadError) as e:
        reader(node, ch, R).verify(gw, m1)
    assert e.value.code == "SIGNATURE_INVALID"
    F.unrevoke(m1)
    F.mine()
    # a real revocation is accepted with its signatures
    assert R.revoke(rel, A[:2], m1)["ok"]
    assert reader(node, ch, R).verify(gw, m1)["code"] == 4


def test_legit_rotation_and_suspension_followed(anvil):
    node, ch, R = anvil
    A, rel = ch.approvers, ch.relayer
    gw = gateway_key("lc4/rot")
    m1, m2 = manifest_hash({"r": 1}), manifest_hash({"r": 2})
    assert R.register(rel, A[:2], gw, 1, m1, now(ch) + 86400, True)["ok"]
    rd = reader(node, ch, R)
    assert rd.verify(gw, m1)["code"] == 0
    new = [A[0], A[1], ch.extra[0], ch.extra[1]]
    assert R.rotate(rel, A[:2], [a.address for a in new], 3)["ok"]
    ch.time_travel(R.view("rotationExecutableAt") + 1)
    r = R.execute_rotation(ch.outsider)
    assert r["ok"], r["revert"]
    assert R.register(rel, new[:3], gw, 2, m2, now(ch) + 86400, True)["ok"]
    assert rd.verify(gw, m2)["code"] == 0 and rd.sets[1][0] == 3
    assert not R.suspend(rel, new[:3], ch.extra[1].address)["ok"]      # 3-of-4 -> 3-of-3: refused (n >= k + 1)
    assert R.view("epoch") == 1
    assert R.suspend(rel, [new[0], new[1], new[2]], ch.extra[1].address, ch.extra[2].address)["ok"]
    assert R.view("epoch") == 2
    R.heartbeat(ch.outsider)
    assert rd.verify(gw, m2)["code"] == 0 and 2 in rd.sets


# ---------------------------------------------------------------------------------------------------- (3) clique
SEALERS = sorted([Account.create() for _ in range(4)], key=lambda a: int(a.address, 16))


def seal_block(parent, number, signer, state_root, ts, extra_signers=None):
    vanity = b"\0" * 32
    mid = b"".join(bytes.fromhex(s.address[2:]) for s in extra_signers) if extra_signers else b""
    in_turn = [a.address for a in SEALERS].index(signer.address) == number % len(SEALERS)
    blk = {"parentHash": "0x" + parent.hex(), "sha3Uncles": "0x" + keccak(rlp.encode([])).hex(),
           "miner": "0x" + "00" * 20, "stateRoot": "0x" + state_root.hex(), "transactionsRoot": "0x" + "22" * 32,
           "receiptsRoot": "0x" + "33" * 32, "logsBloom": "0x" + "00" * 256, "difficulty": hex(2 if in_turn else 1),
           "number": hex(number), "gasLimit": hex(30_000_000), "gasUsed": "0x0", "timestamp": hex(ts),
           "extraData": "0x" + (vanity + mid + b"\0" * 65).hex(), "mixHash": "0x" + "00" * 32,
           "nonce": "0x0000000000000000", "baseFeePerGas": "0x7"}
    sh = keccak(rlp.encode(LC.header_fields(blk, strip_seal=True)))
    sig = signer.unsafe_sign_hash(sh)
    seal = sig.r.to_bytes(32, "big") + sig.s.to_bytes(32, "big") + bytes([sig.v - 27])
    blk["extraData"] = "0x" + (vanity + mid + seal).hex()
    blk["hash"] = "0x" + keccak(rlp.encode(LC.header_fields(blk))).hex()
    return blk


class FakeRpc:
    def __init__(self, chain):
        self.chain = chain
        self.calls = self.bytes_in = self.bytes_out = self.connects = 0

    def call(self, m, p):
        if m == "eth_chainId":
            return hex(77)
        if m == "eth_blockNumber":
            return hex(len(self.chain) - 1)
        if m == "eth_getBlockByNumber":
            n = int(p[0], 16)
            return self.chain[n] if n < len(self.chain) else None
        raise NotImplementedError(m)

    def batch(self, calls):
        return [self.call(m, p) for m, p in calls]


def chain_of(n_blocks, t0, epoch_len=None, dt=1):
    ch = [seal_block(b"\0" * 32, 0, SEALERS[0], keccak(b"0"), t0, SEALERS)]
    for n in range(1, n_blocks):
        ex = SEALERS if epoch_len and n % epoch_len == 0 else None
        ch.append(seal_block(bytes.fromhex(ch[-1]["hash"][2:]), n, SEALERS[n % 4], keccak(str(n).encode()),
                             t0 + n * dt, ex))
    return ch


def clique_reader(chain, c=2, **kw):
    rd = LC.ProofReaderV4("0x" + "ab" * 20, "http://unused", 77, ["0x" + "01" * 20, "0x" + "02" * 20,
                                                                  "0x" + "03" * 20], 2, mode="clique",
                          signers=[s.address for s in SEALERS], confirmations=c, **kw)
    rd.rpc = FakeRpc(chain)
    return rd


def test_header_time_checks_and_clock_floor(monkeypatch):
    t0 = int(time.time()) - 100
    ch = chain_of(12, t0)
    rd = clique_reader(ch)
    rd.sync()
    # decreasing timestamp in a new block
    bad = list(ch) + [seal_block(bytes.fromhex(ch[-1]["hash"][2:]), 12, SEALERS[0], keccak(b"x"), t0 - 50)]
    rd.rpc.chain = bad
    with pytest.raises(LC.ReadError) as e:
        rd.sync()
    assert e.value.code == "HEADER_TIME"
    # a header far in the future
    rd = clique_reader(ch)
    rd.sync()
    fut = list(ch) + [seal_block(bytes.fromhex(ch[-1]["hash"][2:]), 12, SEALERS[0], keccak(b"y"),
                                 int(time.time()) + 3600)]
    rd.rpc.chain = fut
    with pytest.raises(LC.ReadError) as e:
        rd.sync()
    assert e.value.code == "HEADER_TIME"
    # clock floor: the wall clock set back by a day cannot make now_eff fall below the newest sealed time seen
    rd = clique_reader(ch)
    rd.sync()
    real = time.time
    monkeypatch.setattr(LC.time, "time", lambda: real() - 86400)
    assert rd.now() >= rd.max_block_ts
    time.sleep(0.3)
    assert rd.now() >= rd.max_block_ts + 0.25            # advances with the monotonic clock


def test_reanchor_beyond_max_catchup(monkeypatch):
    monkeypatch.setattr(LC, "EPOCH_LEN", 20)
    t0 = int(time.time()) - 200
    ch = chain_of(70, t0, epoch_len=20)
    rd = clique_reader(ch[:10], max_catchup=15)
    rd.sync()
    rd.rpc.chain = ch
    T = rd.sync()
    assert T.number == 67 and rd.resyncs == 1
    assert any(e[0] == "RESYNC" for e in rd.events)
    # an epoch header listing another sealer set -> SIGNER_SET_CHANGED
    other = sorted([Account.create() for _ in range(4)], key=lambda a: int(a.address, 16))
    ch2 = list(ch[:60]) + [seal_block(bytes.fromhex(ch[59]["hash"][2:]), 60, SEALERS[0], keccak(b"60"), t0 + 60,
                                      other)]
    for n in range(61, 70):
        ch2.append(seal_block(bytes.fromhex(ch2[-1]["hash"][2:]), n, SEALERS[n % 4], keccak(str(n).encode()), t0 + n))
    rd = clique_reader(ch2[:10], max_catchup=15)
    rd.sync()
    rd.rpc.chain = ch2
    with pytest.raises(LC.ReadError) as e:
        rd.sync()
    assert e.value.code == "SIGNER_SET_CHANGED"


def test_in_turn_order_is_by_address_bytes():
    """Freeze-4 regression test: a sealer set whose checksummed-string order differs from its byte order."""
    import itertools
    from eth_account import Account as A
    for seed in itertools.count(1):
        keys = [A.from_key((seed * 1000 + i).to_bytes(32, "big")) for i in range(4)]
        by_int = sorted(keys, key=lambda a: int(a.address, 16))
        if [a.address for a in by_int] != sorted(a.address for a in keys):
            break
    t0 = int(time.time()) - 100
    from attacks_v4 import FakeRpc, clique_chain
    ch = clique_chain(by_int, 12, t0)
    rd = LC.ProofReaderV4("0x" + "ab" * 20, "http://unused", 77, ["0x" + "01" * 20, "0x" + "02" * 20,
                                                                "0x" + "03" * 20], 2, mode="clique",
                          signers=[a.address for a in keys], confirmations=2)
    rd.rpc = FakeRpc(ch)
    assert rd.sync().number == 9
