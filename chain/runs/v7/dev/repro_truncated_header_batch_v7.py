"""Run: python runs/v7/dev/repro_truncated_header_batch_v7.py <chain dir>   (needs no anvil).
Reproduction: a header batch answer SHORTER than requested lets ONE sealer + a lying RPC node get a fork block
accepted as the CONFIRMED head (0 confirmations), in both follow modes (tip sync and full linking), v6 and v7."""
import sys, time
sys.path.insert(0, sys.argv[1])
from eth_utils import keccak
import fuzz_lyingnode_v7 as F
from attacks_v4 import FakeRpc

class TruncRpc(FakeRpc):
    """honest FakeRpc, except: a batch request whose LAST requested number is `head` is answered with the honest
    headers up to fork_n - 1 followed by ONE fork header at fork_n (sealed by one sealer), then nothing."""
    def __init__(self, chain, fork):
        super().__init__(chain); self.fork = fork
    def batch(self, calls):
        out = super().batch(calls)
        ns = [int(p[0], 16) for _, p in calls]
        fn = int(self.fork["number"], 16)
        if fn in ns:
            out = out[:ns.index(fn)] + [self.fork]
        return out

env = F.HeaderEnv(seed=11)
S = env.S
for impl in ("v6", "v7"):
    for sc in ("tip", "full"):
        chain = env.chains[sc]
        head = len(chain) - 1
        fn = head - 2                                    # the block that must have c = 2 confirmations
        # one sealer (out of turn, allowed by recency: not among the sealers of fn-1, fn-2) seals a fork block
        used = {chain[fn - 1]["hash"], chain[fn - 2]["hash"]}
        in_turn = S[fn % 4]
        recent = {S[(fn - 1) % 4].address, S[(fn - 2) % 4].address}
        rogue = next(a for a in S if a.address not in recent and a.address != in_turn.address)
        fork = F.seal_header(S, bytes.fromhex(chain[fn - 1]["hash"][2:]), fn, rogue, keccak(b"forged-state"),
                             int(time.time()))
        rd = env.reader(impl, sc)
        rd.rpc = TruncRpc(chain, fork)
        with F.epoch_len(100):
            try:
                T = rd.sync()
                print(impl, sc, "ACCEPTED confirmed head", T.number, "hash", T.hash.hex()[:16], "fork?",
                      T.hash.hex() == fork["hash"][2:], "honest hash at that height", chain[fn]["hash"][2:18],
                      "sealed by", T.signer, "(rogue", rogue.address + ")", "ts", T.ts, "state_root",
                      T.state_root.hex()[:16])
            except Exception as ex:
                print(impl, sc, "refused", type(ex).__name__, getattr(ex, "code", ""), str(ex)[:120])
