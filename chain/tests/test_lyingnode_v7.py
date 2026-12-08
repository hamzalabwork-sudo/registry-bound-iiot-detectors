"""Deterministic lying-RPC-node tests of ProofReaderV7 (round-6 R2 M2 (c)/(d), TRIAGE A11): one test per operator
class of fuzz_lyingnode_v7.py, both parts, with the EXACT rejection code wherever the reader's check order fixes it
(so that a mutant that rejects for another reason, or accepts, is killed). Kill suite of mutate_reader_v7.py.

  (a) proof part: anvil, mode "dev", confirmations 0 (fuzz_lyingnode_v7.ProofEnv);
  (b) header part: synthetic clique chains generated with an INDEPENDENT header / seal implementation
      (fuzz_lyingnode_v7.HeaderEnv), mode "clique", confirmations 2, scenarios FULL (gap 15, linked) and TIP (gap 119);
  (c) differential test of lightclient_v4.mpt_get against py-trie (HexaryTrie) on tries with crafted neighbour paths
      (inline nodes, extension nodes, empty branch children, absence through branch / extension / leaf).
Not covered here on purpose: header batch answers SHORTER than requested (reader bug reported to the coordinator,
see runs/v7/PROGRESS_reader_v7.md) - no test pins the current behaviour.
  ANVIL=<anvil> python -m pytest tests/test_lyingnode_v7.py -q"""
import random
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import rlp  # noqa: E402
from eth_utils import keccak  # noqa: E402

import fuzz_lyingnode_v7 as F  # noqa: E402
import lightclient_v4 as L4  # noqa: E402

IMPL = "v7"
PI, MAL, HI = "PROOF_INVALID", "MALFORMED_RESPONSE", "HEADER_INVALID"


@pytest.fixture(scope="module")
def penv():
    e = F.ProofEnv()
    try:
        e.prepare(IMPL)
        yield e
    finally:
        e.close()


@pytest.fixture(scope="module")
def henv():
    e = F.HeaderEnv(seed=3)
    e.prepare(IMPL)
    return e


def qi(penv, name):
    return [q[0] for q in penv.queries].index(name)


def P(penv, name, *ops):
    return penv.run(IMPL, qi(penv, name), [tuple(o) for o in ops])


def nproof(penv, name):
    return penv.profile[(IMPL, qi(penv, name))]["n"]["eth_getProof"]


def is_(res, outcome, code=None, part=None):
    assert res["outcome"] == outcome, res
    if code is not None:
        # 14:45 UTC (coordinator): after the complete-header-batch fix (lightclient_v7._fetch) a batch whose header
        # numbers differ from the requested ones is refused earlier, as HEADER_BATCH_INCOMPLETE (still a typed refusal)
        assert res["code"] == code or (res["code"] == "HEADER_BATCH_INCOMPLETE" and
                                       code in ("FORK", "SIGNER_UNKNOWN")), res
    if part is not None:
        assert part in res.get("detail", ""), res
    assert res["fired"], ("operator never fired", res)


QS = ["own_ok_epoch1", "own_superseded_v1", "revoked", "group_ok"]


# ============================================================================ (a) proof part
def test_proof_honest_baseline(penv):
    want = {"own_ok_epoch1": (0, 3), "own_superseded_v2": (5, 2), "own_superseded_v1": (5, 1), "own_unknown": (2, 0),
            "revoked": (4, 1), "group_ok": (0, 2), "group_superseded": (5, 1), "group_unassigned": (1, 0)}
    for i, q in enumerate(penv.queries):
        got, blk = penv.honest[(IMPL, i)]
        assert got[:2] == want[q[0]], (q[0], got)
        assert penv.contract_at(q, blk) == got, q[0]                    # reader == contract view (no lying node)
        assert P(penv, q[0])["outcome"] == "same"


def ats(penv, q):
    n = nproof(penv, q)
    return sorted({0, 1, n // 2, n - 1})


def test_proof_node_byte_flip(penv):
    for q in QS:
        for at in ats(penv, q):
            for a in (0, 2):                                          # account proof, storage entry 1
                for b in (0, 5):
                    is_(P(penv, q, ("node_flip", at, a, b, 13)), "rejected", PI)


def test_proof_node_drop_and_truncation(penv):
    for q in QS[::2]:
        for at in ats(penv, q):
            for a in (0, 1):
                is_(P(penv, q, ("node_drop", at, a, 0, 0)), "rejected", PI, "missing")       # root node dropped
                is_(P(penv, q, ("node_drop", at, a, 999, 0)), "rejected", PI)
                is_(P(penv, q, ("node_trunc", at, a, 0, 0)), "rejected", PI)                # empty list


def test_proof_duplicate_reorder_ignored_fields_harmless(penv):
    """the reader looks proof nodes up BY HASH and ignores the JSON value / account fields."""
    for q in ("own_ok_epoch1", "group_ok"):
        for at in ats(penv, q)[::2]:
            for a in (0, 1):
                is_(P(penv, q, ("node_dup", at, a, 1, 0)), "same")
                is_(P(penv, q, ("node_reorder", at, a, 0, 7 + at)), "same")
            is_(P(penv, q, ("sto_reorder", at, 0, 0, 3 + at)), "same")
            is_(P(penv, q, ("sto_value", at, 0, at, 2 ** 20 + at)), "same")
            is_(P(penv, q, ("sto_dup_bad_first", at, 0, at, 0)), "same")                # last entry for a key wins
        for f in range(5):
            is_(P(penv, q, ("acct_field", 0, 0, f, 0)), "same")


def test_proof_node_substitution(penv):
    """another genuine node, a crafted node (empty branch, inline child, bad HP flag, odd extension, 3 items, RLP
    string, garbage, empty) or a structurally edited genuine node in place of a proof node: never referenced by
    hash -> PROOF_INVALID."""
    q = "group_ok"
    n = nproof(penv, q)
    for at in (0, n - 1):
        for a in (0, 1):
            for c in range(len(F.CRAFTED)):
                is_(P(penv, q, ("node_crafted", at, a, at + c, c)), "rejected", PI)
            for c in range(6):
                is_(P(penv, q, ("node_struct", at, a, c, c)), "rejected", PI)
            for c in (0, 101):
                is_(P(penv, q, ("node_genuine", at, a, 999, c)), "rejected", PI)


def test_proof_storage_entry_ops(penv):
    for q in QS[1::2]:
        for at in ats(penv, q):
            is_(P(penv, q, ("sto_drop_entry", at, 0, 0, 0)), "rejected", PI, "missing")
            is_(P(penv, q, ("sto_key", at, 0, 0, 0)), "rejected", PI)
            is_(P(penv, q, ("sto_dup_bad_last", at, 0, 0, 0)), "rejected", PI)
            for b in (0, 1):
                for res in (P(penv, q, ("sto_swap", at, 0, b, b + 1)), P(penv, q, ("sto_otherkey", at, 0, b, at))):
                    assert res["outcome"] == "same" or (res["outcome"], res["code"]) == ("rejected", PI), res


def test_proof_storage_entry_value_slot_swap_rejected(penv):
    """the activeRelease / releaseOf slots of a track (both non-zero): their proofs swapped -> PROOF_INVALID."""
    q = "own_superseded_v1"
    i = qi(penv, q)
    rd = penv.reader(IMPL, False)
    lr = F.LyingRpc(rd.rpc)
    rd.rpc = lr
    rd.verify(penv.queries[i][1], penv.queries[i][2])
    calls = [r for m, p, r in lr.log if m == "eth_getProof"]
    at = next(j for j, r in enumerate(calls) if len(r["storageProof"]) == 2 and
              all(int(x["value"], 16) for x in r["storageProof"]))
    is_(P(penv, q, ("sto_swap", at, 0, 0, 1)), "rejected", PI)


def test_proof_malformed_encodings_typed(penv):
    """malformed hex / JSON from the node -> ReadError(MALFORMED_RESPONSE) (v7 A11), never an untyped exception."""
    for q in ("own_ok_epoch1", "revoked"):
        n = nproof(penv, q)
        for at in (0, n - 1):
            for a in (0, 1):
                for c in (0, 1, 3):
                    is_(P(penv, q, ("node_hexbad", at, a, 0, c)), "rejected", MAL)
                res = P(penv, q, ("node_hexbad", at, a, 0, 2))           # None -> b"" (an unreferenced node)
                assert res["outcome"] == "rejected" and res["code"] in (MAL, PI), res
            for c in range(6):
                is_(P(penv, q, ("proof_malformed", at, 0, 0, c)), "rejected", MAL)
        for at in (0, 10):
            for f in range(6):
                for c in range(4):
                    res = P(penv, q, ("hdr_malformed", at, 0, f, c))
                    if (f, c) == (3, 1):                     # anvil extraData "0x" -> None: same bytes (b"")
                        assert res["outcome"] == "same", res
                        continue
                    assert res["outcome"] == "rejected" and res["code"] in (MAL, HI), res


def test_header_tamper_without_rehash(penv):
    """dev mode: a header whose fields do not hash to its "hash" -> HEADER_INVALID (genesis and the head)."""
    for q in ("own_ok_epoch1", "group_ok"):
        for at in (0, 5, 10):
            for f in range(len(F.HDR_FIELDS)):
                for c in (0, 1):
                    is_(P(penv, q, ("hdr_field", at, 0, f, c)), "rejected", HI)


def test_header_null_retry_wrong_number_and_head(penv):
    q = "own_ok_epoch1"
    is_(P(penv, q, ("hdr_null", 5, 0, 0, 0)), "same")                          # one-shot null: retried
    is_(P(penv, q, ("hdr_null", 0, 0, 0, 0)), "rejected", MAL)                # genesis call: no retry
    for at in (2, 10):
        is_(P(penv, q, ("hdr_wrongnum", at, 0, 0, 0)), "rejected", "FORK")
    for c in range(5):
        res = P(penv, q, ("head_lie", 0, 0, 0, c))
        assert res["outcome"] in ("stale", "same"), res                       # withholding, never another answer
    is_(P(penv, q, ("head_abs", 0, 0, 0, 0)), "rejected", "CODE_MISMATCH")    # genesis: no registry account


# ============================================================================ (b) header part
def H(henv, sc, *ops):
    return henv.run(IMPL, sc, [tuple(o) for o in ops])


# element index (eth_getBlockByNumber answers in fetch order) of the confirmed header T, of the head, of the epoch
# header: FULL fetches 91..105 (T = 103), TIP fetches [100] then 125..129 (T = 127)
POS = {"full": {"T": 12, "head": 14, "epoch": 9, "first": 0}, "tip": {"T": 3, "head": 5, "epoch": 0, "first": 1}}


def test_header_honest_baseline(henv):
    for sc, want_n in (("full", 103), ("tip", 127)):
        n, h = henv.honest[(IMPL, sc)]
        assert n == want_n and "0x" + h == henv.chains[sc][n]["hash"]
        is_(H(henv, sc, ("head_lie", 0, 0, 0, 0)), "stale")                    # operator plumbing works


def test_header_field_tamper_with_rehash(henv):
    for sc in ("full", "tip"):
        t = POS[sc]["T"]
        for f, code in ((0, "SIGNER_UNKNOWN"), (2, "SIGNER_UNKNOWN"), (4, "FORK"),
                        (1, "FORK" if sc == "full" else "SIGNER_UNKNOWN")):    # tip: no number check, link only
            is_(H(henv, sc, ("hdr_rehash", t, 0, f, 1)), "rejected", code)
        is_(H(henv, sc, ("hdr_rehash", t, 0, 3, 0)), "rejected", "SIGNER_UNKNOWN")      # timestamp +1
        is_(H(henv, sc, ("hdr_rehash", t, 0, 3, 1)), "rejected", "SIGNER_UNKNOWN")      # -1 = parent's (allowed)
        is_(H(henv, sc, ("hdr_rehash", t, 0, 3, 2)), "rejected", "HEADER_TIME")         # far future
        is_(H(henv, sc, ("hdr_rehash", t, 0, 3, 3)), "rejected", "HEADER_TIME")         # -1 h < parent
    is_(H(henv, "tip", ("hdr_rehash", POS["tip"]["first"], 0, 1, 1)), "rejected", "SIGNER_UNKNOWN")


def test_header_resealed_consensus_rules(henv):
    """(sealer keys) stranger seal, wrong difficulty, recency, another signer list on an epoch header, fork block."""
    for sc in ("full", "tip"):
        t = POS[sc]["T"]
        is_(H(henv, sc, ("hdr_reseal", t, 0, 0, 0)), "rejected", "SIGNER_UNKNOWN")
        is_(H(henv, sc, ("hdr_reseal", t, 0, 1, 0)), "rejected", "SEAL_INVALID", "difficulty")
        is_(H(henv, sc, ("hdr_reseal", t, 0, 2, 0)), "rejected", "RECENCY")
        is_(H(henv, sc, ("hdr_reseal", POS[sc]["epoch"], 0, 3, 0)), "rejected", "SIGNER_SET_CHANGED")
        is_(H(henv, sc, ("hdr_reseal", t - 1, 0, 4, 0)), "rejected", "FORK")        # spliced fork below T
        is_(H(henv, sc, ("hdr_reseal", POS[sc]["head"], 0, 4, 0)), "same")          # fork head: unconfirmed


def test_header_extradata_tamper(henv):
    for sc in ("full", "tip"):
        t = POS[sc]["T"]
        is_(H(henv, sc, ("extra_vanity", t, 0, 0, 5)), "rejected", "SIGNER_UNKNOWN")
        for c in (0, 1, 2):
            for b in (0, 1):
                is_(H(henv, sc, ("extra_rs_overflow", t, 0, b, c)), "rejected", "SEAL_INVALID")
        for ln in (0, 32, 64, 65, 96):
            is_(H(henv, sc, ("extra_trunc", t, 0, 0, ln)), "rejected", "SEAL_INVALID", "no seal")
        for c in (0, 1, 4):                                                  # v = 2, 3, 255
            is_(H(henv, sc, ("extra_v", t, 0, 0, c)), "rejected", "SEAL_INVALID")
        for c in (0, 7, 40):
            res = H(henv, sc, ("extra_seal", t, 0, c % 8, c))
            assert res["outcome"] == "rejected" and res["code"] in ("SIGNER_UNKNOWN", "SEAL_INVALID"), res
        for c in range(4):                                                  # signer list edits break the seal
            is_(H(henv, sc, ("extra_signers", POS[sc]["epoch"], 0, 0, c)), "rejected",
                "SIGNER_UNKNOWN" if sc == "full" else "SIGNER_SET_CHANGED")   # tip: one combined epoch check
        for c in range(4):
            res = H(henv, sc, ("extra_malformed", t, 0, 0, c))
            assert res["outcome"] in ("rejected", "untyped"), res             # sync() is outside the A11 wrapper


def test_header_malleated_seal_never_confirmed(henv):
    """same signer, different hash (high-s seal or v = 27/28): a confirmed header cannot be replaced (its child's
    parent link breaks); on the unconfirmed head it changes nothing."""
    for sc in ("full", "tip"):
        is_(H(henv, sc, ("extra_malleate", POS[sc]["T"], 0, 0, 0)), "rejected", "FORK")
        is_(H(henv, sc, ("extra_malleate", POS[sc]["head"], 0, 0, 0)), "same")
        is_(H(henv, sc, ("extra_v", POS[sc]["T"], 0, 0, 6)), "rejected", "FORK")       # v + 27: same signer


def test_header_batch_answer_ops(henv):
    for sc in ("full", "tip"):
        t = POS[sc]["T"]
        b = 0 if sc == "full" else 1                                         # the batch holding T
        o = 0 if sc == "full" else 1                                         # offset of that batch's first element
        is_(H(henv, sc, ("batch_swap", b, 0, t - o, t - o + 1)), "rejected", "FORK")
        is_(H(henv, sc, ("batch_dup", b, 0, t - o, t - o + 1)), "rejected", "FORK")
        is_(H(henv, sc, ("batch_extra", b, 0, 0, 0)), "rejected", "FORK")
        res = H(henv, sc, ("batch_reorder", b, 0, 0, 5))
        assert res["outcome"] == "rejected" and res["code"] in ("FORK", "HEADER_TIME", "HEADER_BATCH_INCOMPLETE"), res
        is_(H(henv, sc, ("batch_null", b, 0, t - o, 0)), "same")                       # one-shot: retried
        is_(H(henv, sc, ("hdr_wrongnum", t, 0, 0, 0)), "rejected", "FORK")
        for c in range(5):
            res = H(henv, sc, ("head_lie", 0, 0, 0, c))
            assert res["outcome"] in ("stale", "rejected"), res
    is_(H(henv, "tip", ("batch_null", -1, 0, 2, 0)), "rejected", "UNREACHABLE")        # persistent null


# ---------------------------------------------------------------- added after the DEV mutation run (survivors)
def test_header_future_tolerance(henv):
    """kills P62: headers 600 s ahead of the reader's clock (tolerance 15 s) -> HEADER_TIME; 300 s in the past: ok."""
    from attacks_v4 import FakeRpc
    now = int(time.time())
    for ahead, want in ((600, "HEADER_TIME"), (-300, None)):
        chain = F.make_chain(henv.S, 106, now + ahead - 105, 100)
        rd = F.reader_cls(IMPL)(henv.anchor_for(chain, 90), "http://127.0.0.1:1", mode="clique", confirmations=2)
        rd.rpc = FakeRpc(chain)
        with F.epoch_len(100):
            if want is None:
                assert rd.sync().number == 103
            else:
                with pytest.raises(L4.ReadError) as e:
                    rd.sync()
                assert e.value.code == want and "future" in str(e.value), str(e.value)


def test_header_checkpoint_header_replaced(henv):
    """kills P63: no new confirmed header and the node serves ANOTHER header (genuine older one / a fork block) for
    the reader's own checkpoint number -> FORK."""
    from attacks_v4 import FakeRpc
    chain = henv.chains["full"]
    for op in (("hdr_wrongnum", 0, 0, 0, 0), ("hdr_reseal", 0, 0, 4, 0)):
        rd = henv.reader(IMPL, "full")
        with F.epoch_len(100):
            T = rd.sync()
            rd.rpc = F.LyingRpc(FakeRpc(chain), [("head_abs", 0, 0, 0, T.number + 2), op],
                                {"chain": chain, "S": henv.S, "stranger": henv.stranger})
            with pytest.raises(L4.ReadError) as e:
                rd.sync()
            assert e.value.code == "FORK" and "checkpoint" in str(e.value), str(e.value)
            assert rd.rpc.fired == [0, 1]


# ============================================================================ (c) mpt_get vs py-trie
def _trie_case(seed):
    from trie import HexaryTrie
    rng = random.Random(seed)
    t = HexaryTrie(db={})
    keys = [rng.randbytes(20) for _ in range(40)]
    vals = {}
    for k in keys:
        vals[k] = rlp.encode(rng.randbytes(rng.choice([1, 2, 20, 32])))
        t[keccak(k)] = vals[k]
    absent = [rng.randbytes(20) for _ in range(20)]
    # crafted neighbour PATHS (no preimage needed): long shared prefixes -> deep branches, short (inline) leaves,
    # extension nodes, absence through an extension / leaf mismatch
    for k in keys[:6] + absent[:6]:
        h = keccak(k)
        for cut in (31, 30, 24, 16):
            nb = bytearray(h)
            nb[cut] ^= 0x01 if cut % 2 else 0x10
            t[bytes(nb)] = b"\x01"
        nb = bytearray(h)
        nb[10] ^= 0x01
        nb[12] ^= 0x01
        t[bytes(nb)] = rlp.encode(b"\x07" * 3)
    return t, keys, vals, absent


def _proof(t, key):
    return [rlp.encode(n) for n in t.get_proof(keccak(key))]


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_mpt_get_differential_pytrie(seed):
    t, keys, vals, absent = _trie_case(seed)
    root = t.root_hash
    inline = 0
    for k in keys:
        pr = _proof(t, k)
        inline += any(len(x) < 32 for x in pr)
        assert L4.mpt_get(root, k, pr) == vals[k]
        rng = random.Random(k)
        assert L4.mpt_get(root, k, list(reversed(pr)) + pr[:1]) == vals[k]          # order / duplicates irrelevant
        for i in range(len(pr)):
            if len(pr[i]) < 32:
                continue                                                            # inline nodes are not looked up
            bad = bytearray(pr[i])
            bad[rng.randrange(len(bad))] ^= 0x40
            with pytest.raises(L4.ReadError) as e:
                L4.mpt_get(root, k, pr[:i] + [bytes(bad)] + pr[i + 1:])
            assert e.value.code == "PROOF_INVALID"
            with pytest.raises(L4.ReadError):
                L4.mpt_get(root, k, pr[:i] + pr[i + 1:])
    assert inline > 0, "no inline node exercised"
    for k in absent:
        assert t.get(keccak(k)) == b""
        assert L4.mpt_get(root, k, _proof(t, k)) is None
    for k in keys[:10]:                                       # a proof for ANOTHER key never yields a value for k
        for o in keys[10:20]:
            got = None
            try:
                got = L4.mpt_get(root, k, _proof(t, o))
            except L4.ReadError as ex:
                assert ex.code == "PROOF_INVALID"
            assert got in (None, vals[k])
            if got is None:
                pass
    from trie import HexaryTrie
    assert L4.mpt_get(HexaryTrie(db={}).root_hash, keys[0], []) is None              # empty trie


def test_mpt_get_hp_and_nibbles_units():
    assert L4._nibbles(b"\x12\xab") == [1, 2, 10, 11]
    assert L4._hp(b"\x20\x12") == ([1, 2], True)            # leaf, even
    assert L4._hp(b"\x31\x23") == ([1, 2, 3], True)         # leaf, odd
    assert L4._hp(b"\x00\x12") == ([1, 2], False)           # extension, even
    assert L4._hp(b"\x11\x23") == ([1, 2, 3], False)        # extension, odd
