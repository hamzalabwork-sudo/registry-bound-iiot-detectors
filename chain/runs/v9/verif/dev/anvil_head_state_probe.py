import sys
sys.path.insert(0, r"C:\Users\Hamza Ibrahim\Desktop\NEW IEEE paper Hamza\paper4\chain")
from chain_v6 import AnvilNode, ChainV6, RegistryV6
from attacks_v6 import ForgerV6
node = AnvilNode()
try:
    ch = ChainV6("anvil", n_approvers=4, url=node.url); R = RegistryV6(ch); R.deploy(ch.approvers[:3], 2)
    F = ForgerV6(ch.w3, R.address); w3 = ch.w3
    s0 = F.L.base["epoch"][0]
    B0 = w3.eth.block_number
    print("B0", B0, "epoch@B0", R.c.functions.epoch().call(block_identifier=B0))
    F.set_epoch(5)
    print("after setStorage, before mine: epoch@B0", R.c.functions.epoch().call(block_identifier=B0), "latest", R.c.functions.epoch().call())
    F.mine(); T = w3.eth.block_number
    print("T", T, "epoch@T", R.c.functions.epoch().call(block_identifier=T), "epoch@B0", R.c.functions.epoch().call(block_identifier=B0))
    # variant: mine an empty block first, then mutate
    F.set_epoch(0); F.mine(); B1 = w3.eth.block_number
    F.mine(); B2 = w3.eth.block_number
    F.set_epoch(7); F.mine(); T2 = w3.eth.block_number
    print("B1", B1, R.c.functions.epoch().call(block_identifier=B1), "B2", B2, R.c.functions.epoch().call(block_identifier=B2), "T2", T2, R.c.functions.epoch().call(block_identifier=T2))
    sid = w3.provider.make_request("evm_snapshot", [])["result"]
    F.set_epoch(9); F.mine(); T3 = w3.eth.block_number
    print("after snapshot: T2", R.c.functions.epoch().call(block_identifier=T2), "T3", T3, R.c.functions.epoch().call(block_identifier=T3))
finally:
    node.stop()
