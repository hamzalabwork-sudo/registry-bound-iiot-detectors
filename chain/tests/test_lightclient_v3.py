"""Tests of the authenticated reader (lightclient_v3.ProofReaderV3).

  (1) anvil: for random registry states (releases, renewals, staged, revocations, flags, groups) the answer the
      reader recomputes from Merkle-Patricia proofs equals ModelRegistryV3.verify() via eth_call, at the same block;
      a proof or header altered in transit is rejected;
  (2) synthetic clique chains (4 test sealer keys; headers built and sealed here with the go-ethereum clique rule):
      unknown sealer, broken seal, altered stateRoot, broken linkage, the recency rule, and what ONE compromised
      sealer can do with c = 0 (hide a state change: accepted) versus c = 2 (cannot confirm a forged block), and that
      3 colluding sealers can (stated limit).

  ANVIL=<anvil.exe> python -m pytest tests/test_lightclient_v3.py -q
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
import lightclient_v3 as LC  # noqa: E402
from chain_v3 import AnvilNode, ChainV3, RegistryV3  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402


# ---------------------------------------------------------------------------------------------------- (1) anvil
@pytest.fixture(scope="module")
def anvil():
    node = AnvilNode()
    ch = ChainV3("anvil", url=node.url)
    R = RegistryV3(ch)
    R.deploy(ch.approvers, 2, 600, 3600, 86400, 86400, 3)
    yield node, ch, R
    node.stop()


def test_proof_answers_equal_eth_call(anvil):
    node, ch, R = anvil
    A = ch.approvers
    rng = random.Random(3)
    gws = [gateway_key(f"lc/gw{i}") for i in range(4)]
    G = gateway_key("lc/group")
    R.assign_track_k(G, gws[2:], A[:2])
    mhs = [manifest_hash({"lc": i}) for i in range(6)]
    rd = LC.ProofReaderV3(R.address, node.url, ch.chain_id, mode="dev", confirmations=0)
    checked = 0
    for step in range(40):
        op = rng.randrange(6)
        t = rng.choice(gws[:2] + [G])
        now = max(int(time.time()), ch.now())
        try:
            if op == 0:
                R.register_k(t, R.view("maxVersion", t) + 1, rng.choice(mhs), now + rng.choice([3, 86400]), A[:2],
                             rng.random() < 0.7)
            elif op == 1 and R.view("releaseCount"):
                R.revoke_k(rng.randrange(1, R.view("releaseCount") + 1), A[:2])
            elif op == 2 and R.view("releaseCount"):
                R.activate_k(rng.randrange(1, R.view("releaseCount") + 1), A[:2])
            elif op == 3 and R.view("releaseCount"):
                R.flag_suspect(A[rng.randrange(3)], rng.randrange(1, R.view("releaseCount") + 1))
            elif op == 4:
                R.heartbeat(ch.outsider)
            else:
                time.sleep(1.1)
        except Exception:  # noqa: BLE001
            pass
        blk = ch.w3.eth.block_number
        now = max(int(time.time()), ch.now())
        for g in gws:
            for m in mhs:
                a = rd.verify(g, m, now)
                assert a["block"] == blk
                b = R.c.functions.verify(g, m, now).call(block_identifier=blk)
                assert (a["code"], a["id"], a["active_id"], a["version"], a["expires_at"], a["suspect_until"],
                        a["active_manifest"], a["active_version"], a["track"]) == \
                       (b[0], b[2], b[6], b[3], b[4], b[5], bytes(b[7]), b[8], bytes(b[1])), (step, op)
                checked += 1
    assert checked == 40 * 24


def test_altered_proof_or_header_rejected(anvil):
    node, ch, R = anvil
    rd = LC.ProofReaderV3(R.address, node.url, ch.chain_id, mode="dev", confirmations=0)
    T = rd.sync()
    r = rd.rpc.call("eth_getProof", [R.address, ["0x" + "00" * 32], hex(T.number)])
    acc = [bytes.fromhex(x[2:]) for x in r["accountProof"]]
    leaf = bytearray(acc[-1])
    leaf[-1] ^= 1
    with pytest.raises(LC.ReadError) as e:
        LC.mpt_get(T.state_root, bytes.fromhex(R.address[2:]), acc[:-1] + [bytes(leaf)])
    assert e.value.code == "PROOF_INVALID"
    blk = dict(T.raw)
    blk["stateRoot"] = "0x" + "11" * 32
    with pytest.raises(LC.ReadError) as e:
        LC.Header(blk, False)
    assert e.value.code == "HEADER_INVALID"
    other = RegistryV3(ch)
    from chain_v2 import RegistryV2
    v2 = RegistryV2(ch)
    ch2 = ch
    ch2._use_artifact(HERE / "ModelRegistryV2.json")
    v2.deploy(ch.approvers, 2, 600, 3600)
    ch._use_artifact(HERE / "ModelRegistryV3.json")
    rd2 = LC.ProofReaderV3(v2.address, node.url, ch.chain_id, mode="dev", confirmations=0)
    with pytest.raises(LC.ReadError) as e:
        rd2.verify(gateway_key("x"), manifest_hash({"x": 1}), int(time.time()))
    assert e.value.code == "CODE_MISMATCH"
    rd3 = LC.ProofReaderV3(R.address, node.url, ch.chain_id + 1, mode="dev", confirmations=0)
    with pytest.raises(LC.ReadError) as e:
        rd3.sync()
    assert e.value.code == "CHAIN_ID"
    del other


# ---------------------------------------------------------------------------------------------------- (2) clique
SEALERS = sorted([Account.create() for _ in range(4)], key=lambda a: int(a.address, 16))
OUTSIDER = Account.create()


def seal_block(parent, number, signer, state_root, ts, extra_signers=None):
    vanity = b"\0" * 32
    mid = b"".join(bytes.fromhex(s.address[2:]) for s in extra_signers) if extra_signers else b""
    n = len(SEALERS)
    in_turn = [a.address for a in SEALERS].index(signer.address) == number % n if signer in SEALERS else False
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
        self.chain = chain              # list of block dicts, index = number
        self.calls = self.bytes_in = self.bytes_out = 0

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


def honest_chain(n_blocks, t0=1_000_000):
    """Round-robin sealing (in-turn signer each block), stateRoot = keccak(number)."""
    ch = [seal_block(b"\0" * 32, 0, SEALERS[0], keccak(b"0"), t0)]
    for n in range(1, n_blocks):
        ch.append(seal_block(bytes.fromhex(ch[-1]["hash"][2:]), n, SEALERS[n % 4], keccak(str(n).encode()), t0 + n))
    return ch


def reader(chain, c):
    rd = LC.ProofReaderV3("0x" + "ab" * 20, "http://unused", 77, mode="clique",
                          signers=[s.address for s in SEALERS], confirmations=c)
    rd.rpc = FakeRpc(chain)
    return rd


def test_honest_chain_and_rejections():
    ch = honest_chain(12)
    rd = reader(ch, 2)
    T = rd.sync()
    assert T.number == 9
    bad = list(ch)
    bad.append(seal_block(bytes.fromhex(ch[-1]["hash"][2:]), 12, OUTSIDER, keccak(b"x"), 2_000_000))
    rd.rpc.chain = bad
    with pytest.raises(LC.ReadError) as e:
        rd.sync()
    assert e.value.code == "SIGNER_UNKNOWN"
    rd = reader(ch, 2)
    rd.sync()
    tampered = list(ch) + [dict(seal_block(bytes.fromhex(ch[-1]["hash"][2:]), 12, SEALERS[0], keccak(b"y"), 2_000_000))]
    tampered[-1]["stateRoot"] = "0x" + "55" * 32                      # altered after sealing
    rd.rpc.chain = tampered
    with pytest.raises(LC.ReadError) as e:
        rd.sync()
    assert e.value.code == "HEADER_INVALID"
    blk = seal_block(bytes.fromhex(ch[-1]["hash"][2:]), 12, SEALERS[0], keccak(b"y"), 2_000_000)
    blk = dict(blk)
    ex = bytearray(bytes.fromhex(blk["extraData"][2:]))
    ex[40] ^= 1                                                        # seal bytes altered, hash recomputed
    blk["extraData"] = "0x" + bytes(ex).hex()
    blk["hash"] = "0x" + keccak(rlp.encode(LC.header_fields(blk))).hex()
    rd = reader(ch, 2)
    rd.sync()
    rd.rpc.chain = list(ch) + [blk]
    with pytest.raises(LC.ReadError) as e:
        rd.sync()
    assert e.value.code in ("SIGNER_UNKNOWN", "SEAL_INVALID")


def _fork(base, start, signers, root, ts):
    """Branch from block start-1 of `base`, sealed by `signers` in order, all with the stale stateRoot `root`."""
    out = base[:start]
    for i, s in enumerate(signers):
        out.append(seal_block(bytes.fromhex(out[-1]["hash"][2:]), start + i, s, root, ts + i))
    return out


def test_one_compromised_sealer_needs_c0():
    """A revocation lands in block 10 (new stateRoot). One compromised sealer forks from block 9 with the OLD
    stateRoot and a fresh timestamp."""
    ch = honest_chain(10)
    stale_root = keccak(b"9")
    for c, expect in ((0, "accepted"), (2, "not confirmed")):
        rd = reader(ch, c)
        rd.sync()                                             # gateway has seen the chain up to the head
        ck = rd.ckpt[0]
        evil = next(s for s in SEALERS if s.address not in rd.recent)   # a sealer allowed to seal next
        fork = _fork(ch, ck + 1, [evil], stale_root, 5_000_000)
        rd.rpc.chain = fork
        try:
            T = rd.sync()
            got = "accepted" if T.number > ck and T.state_root == stale_root else "not confirmed"
        except LC.ReadError as e:
            got = e.code
        assert got == expect, (c, got)
    # the same sealer cannot extend its fork to reach c = 2 (recency rule)
    rd = reader(ch, 2)
    rd.sync()
    ck = rd.ckpt[0]
    evil = next(s for s in SEALERS if s.address not in rd.recent)
    rd.rpc.chain = _fork(ch, ck + 1, [evil, evil, evil], stale_root, 5_000_000)
    with pytest.raises(LC.ReadError) as e:
        rd.sync()
    assert e.value.code in ("RECENCY", "SEAL_INVALID")


def test_three_colluding_sealers_can_fork_c2():
    """Stated limit: floor(N/2)+1 = 3 colluding sealers produce a valid confirmed fork."""
    ch = honest_chain(10)
    rd = reader(ch, 2)
    rd.sync()
    ck = rd.ckpt[0]
    # choose 3 distinct sealers not in the recent window of the checkpoint
    recent = set(rd.recent)
    colluders = [s for s in SEALERS if s.address not in recent][:3]
    if len(colluders) < 3:
        colluders = SEALERS[:3]
    order = []
    for i in range(3):                                         # any order of 3 distinct signers satisfies recency
        order.append(colluders[i])
    fork = _fork(ch, ck + 1, order, keccak(b"9"), 5_000_000)
    rd.rpc.chain = fork
    try:
        T = rd.sync()
        res = T.state_root == keccak(b"9")
    except LC.ReadError:
        res = False
    assert res, "3 colluding sealers should be able to confirm a fork (stated limit)"
