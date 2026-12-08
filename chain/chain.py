"""EVM backends for ModelRegistry: local py-evm (eth-tester), local Besu (IBFT 2.0), live PureChain.

  Chain(backend)            connection, role accounts, nonce-managed legacy transactions, receipts
  Registry(chain, address)  admin client: deploy / propose / approve / activate / registerSigned / revoke
  EvmReader(chain, address) loader-side read of verify(): one eth_call, block-monotonic

Accounts (never printed; loaded from the existing key files at runtime, read-only):
  local       fresh keys generated in-process every run, funded from eth-tester's account 0
  besu        paper3/chain_bench/.secrets/accounts.json (prefunded in the Besu genesis):
              deployer = owner, approvers = validators[0..n-1], outsider = gateways[0], relayer = gateways[1]
  purechain   simulation/.secrets/purechain_accounts.json (gas-free chain, balance irrelevant):
              deployer = gateway, approvers = validators[0..2], outsider = gateways_extra[0],
              relayer = gateways_extra[1]

PureChain quirks handled (see simulation/chain/gate.py): ExtraDataToPOAMiddleware, truststore SSL,
legacy type-0 txs with gasPrice 0 and explicit gas (no eth_estimateGas on a lagging node), status
taken from receipts (not from a follow-up eth_call), reads checked for block monotonicity.
"""
import json
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent.parent
ARTIFACT = HERE / "ModelRegistry.json"
DEPLOYMENTS = HERE / "deployments"

PURECHAIN_RPC, PURECHAIN_ID = "https://purechainnode.com", 900520900520
PURECHAIN_KEYS = PROJECT / "simulation" / ".secrets" / "purechain_accounts.json"
BESU_RPC, BESU_ID = "http://127.0.0.1:18545", 31415
BESU_KEYS = PROJECT / "paper3" / "chain_bench" / ".secrets" / "accounts.json"

GAS = {"deploy": 3_000_000, "propose": 300_000, "approve": 150_000, "activate": 150_000,
       "registerSigned": 450_000, "revoke": 120_000}
STATUS = {0: "None", 1: "Proposed", 2: "Approved", 3: "Active", 4: "Superseded", 5: "Revoked"}
VERIFY_CODES = {0: "OK", 1: "NO_ACTIVE", 2: "MISMATCH", 3: "EXPIRED", 4: "REVOKED", 5: "NOT_ACTIVE",
                6: "STALE", 7: "LOG_INVALID"}


class Rec(dict):
    """Transaction record: ok, gas, block, latency_s, events [(name, args)], revert, fn, raw, hash."""


def _lock_provider(provider):
    """eth-tester is not thread-safe; the loader's monitor thread reads while the harness sends."""
    lock = threading.RLock()
    orig = provider.make_request

    def make_request(method, params):
        with lock:
            return orig(method, params)
    provider.make_request = make_request
    provider.lock = lock
    return provider


class Chain:
    def __init__(self, backend, n_approvers=3):
        from eth_account import Account
        from web3 import Web3
        self.backend, self.Web3 = backend, Web3
        art = json.loads(ARTIFACT.read_text())
        self.abi, self.bin = art["abi"], "0x" + art["bin"]
        if backend == "local":
            from web3 import EthereumTesterProvider
            self.w3 = Web3(_lock_provider(EthereumTesterProvider()))
            keys = [Account.create() for _ in range(3 + n_approvers)]
            self.deployer, self.outsider, self.relayer = keys[0], keys[1], keys[2]
            self.approvers = keys[3:]
            src = self.w3.eth.accounts[0]
            for a in keys:
                self.w3.eth.send_transaction({"from": src, "to": a.address, "value": 10 ** 21, "gas": 21_000})
            self.poll = 0.0
        elif backend == "besu":
            from web3.middleware import ExtraDataToPOAMiddleware
            self.w3 = Web3(Web3.HTTPProvider(BESU_RPC, request_kwargs={"timeout": 60}))
            self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
            assert self.w3.eth.chain_id == BESU_ID, "unexpected Besu chain id"
            raw = json.loads(BESU_KEYS.read_text())
            self.deployer = Account.from_key(raw["owner"][0])
            self.approvers = [Account.from_key(k) for k in raw["validators"][:n_approvers]]
            self.outsider, self.relayer = Account.from_key(raw["gateways"][0]), Account.from_key(raw["gateways"][1])
            del raw
            self.poll = 0.02
        elif backend == "purechain":
            import truststore
            truststore.inject_into_ssl()
            from web3.middleware import ExtraDataToPOAMiddleware
            self.w3 = Web3(Web3.HTTPProvider(PURECHAIN_RPC, request_kwargs={"timeout": 60}))
            self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
            assert self.w3.eth.chain_id == PURECHAIN_ID, "unexpected PureChain chain id"
            raw = json.loads(PURECHAIN_KEYS.read_text())
            assert n_approvers <= len(raw["validators"]), "not enough PureChain approver keys"
            self.deployer = Account.from_key(raw["gateway"])
            self.approvers = [Account.from_key(k) for k in raw["validators"][:n_approvers]]
            self.outsider = Account.from_key(raw["gateways_extra"][0])
            self.relayer = Account.from_key(raw["gateways_extra"][1])
            del raw
            self.poll = 0.1
        else:
            raise ValueError(backend)
        self.chain_id = self.w3.eth.chain_id
        self.nonce = {}
        self.last_block = 0
        from eth_utils import event_abi_to_log_topic, function_abi_to_4byte_selector
        self.ev_by_topic = {"0x" + event_abi_to_log_topic(e).hex(): e["name"] for e in self.abi
                            if e["type"] == "event"}
        self.err_by_sel = {}
        for e in self.abi:
            if e["type"] == "error":
                self.err_by_sel["0x" + function_abi_to_4byte_selector(e).hex()] = e
        self.c0 = self.w3.eth.contract(abi=self.abi, bytecode=self.bin)

    # ------------------------------------------------------------------ fees / nonces
    def fee(self):
        if self.backend == "local":
            return {"gasPrice": 2 * self.w3.eth.get_block("latest")["baseFeePerGas"]}
        return {"gasPrice": 0}

    def next_nonce(self, addr):
        if addr not in self.nonce:
            self.nonce[addr] = self.w3.eth.get_transaction_count(addr, "pending")
        return self.nonce[addr]

    def sign(self, acct, tx):
        tx = dict(tx)
        tx.update({"nonce": self.next_nonce(acct.address), "chainId": self.chain_id, "value": 0, **self.fee()})
        s = acct.sign_transaction(tx)
        return bytes(s.raw_transaction), tx

    # ------------------------------------------------------------------ send / wait
    def send_raw(self, raw, acct=None, label="raw", tx=None, consume_nonce=True):
        t0 = time.perf_counter()
        h = self.w3.eth.send_raw_transaction(raw)
        if acct is not None and consume_nonce:
            self.nonce[acct.address] += 1
        return {"h": h, "t0": t0, "fn": label, "tx": tx, "sender": acct.address if acct else None, "raw": raw}

    def wait(self, p, timeout=180):
        t_end = time.time() + timeout
        while True:
            try:
                r = self.w3.eth.get_transaction_receipt(p["h"])
                if r is not None:
                    break
            except Exception:  # noqa: BLE001  (not mined yet / unknown on this node)
                pass
            if time.time() > t_end:
                raise TimeoutError(f"{p['fn']} not mined in {timeout}s")
            time.sleep(self.poll)
        dt = time.perf_counter() - p["t0"]
        self.last_block = max(self.last_block, r["blockNumber"])
        evs = []
        c = self.w3.eth.contract(abi=self.abi)
        for lg in r["logs"]:
            name = self.ev_by_topic.get("0x" + bytes(lg["topics"][0]).hex()) if lg["topics"] else None
            if name:
                evs.append((name, dict(getattr(c.events, name)().process_log(lg)["args"])))
        rec = Rec(ok=r["status"] == 1, gas=r["gasUsed"], block=r["blockNumber"], latency_s=dt, events=evs,
                  fn=p["fn"], hash="0x" + bytes(p["h"]).hex(), raw=p["raw"],
                  contract=r.get("contractAddress"))
        rec["revert"] = None if rec["ok"] else self.revert_reason(p, r)
        return rec

    def tx(self, acct, tx, label):
        raw, tx = self.sign(acct, tx)
        return self.wait(self.send_raw(raw, acct, label, tx))

    def decode_error(self, data):
        if not data:
            return None
        if not isinstance(data, str):
            data = "0x" + bytes(data).hex()
        sel = data[:10]
        if sel == "0x08c379a0":
            from eth_abi import decode
            return decode(["string"], bytes.fromhex(data[10:]))[0]
        e = self.err_by_sel.get(sel)
        if e is None:
            return data[:74]
        from eth_abi import decode
        types = [i["type"] for i in e["inputs"]]
        args = decode(types, bytes.fromhex(data[10:])) if types else ()
        return f"{e['name']}({', '.join(str(a) for a in args)})" if args else e["name"]

    def revert_reason(self, p, r):
        rr = r.get("revertReason")
        if rr:
            return self.decode_error(rr)
        tx = p.get("tx") or {}
        call = {k: tx[k] for k in ("to", "data", "gas") if k in tx}
        call["from"] = p["sender"]
        for attempt in range(5):     # replay on the block's pre-state; PureChain: a lagging node may not have it
            try:
                self.w3.eth.call(call, block_identifier=max(r["blockNumber"] - 1, 0))
                return "reverted (replay did not revert)"
            except Exception as ex:  # noqa: BLE001
                data = getattr(ex, "data", None)
                if isinstance(data, str) and data.startswith("0x"):
                    return self.decode_error(data)
                msg = str(ex)
                if "execution reverted: b'" in msg or 'execution reverted: b"' in msg:   # eth-tester
                    import ast
                    try:
                        return self.decode_error(ast.literal_eval(msg.split("execution reverted: ", 1)[1]))
                    except Exception:  # noqa: BLE001
                        pass
                if "0x" in msg and "execution reverted" in msg.lower():
                    i = msg.find("0x")
                    return self.decode_error(msg[i:].split("'")[0].split('"')[0].split(",")[0])
                if attempt == 4:
                    return f"reverted ({type(ex).__name__})"
                time.sleep(0.3)

    def sync(self, block=None, timeout=30):
        """Read-after-write on a load-balanced RPC: wait until the node we hit has `block`."""
        block = block or self.last_block
        t = time.time()
        while self.w3.eth.block_number < block and time.time() - t < timeout:
            time.sleep(0.05)

    def now(self):
        """Seconds on the chain clock basis used for expiry (local: latest block timestamp)."""
        return int(self.w3.eth.get_block("latest")["timestamp"])


class Registry:
    def __init__(self, chain, address=None):
        self.ch = chain
        self.c = chain.w3.eth.contract(address=address, abi=chain.abi) if address else None

    @property
    def address(self):
        return self.c.address

    def deploy(self, approvers, k, record=True):
        ch = self.ch
        data = ch.c0.constructor([a.address for a in approvers], k).build_transaction(
            {"from": ch.deployer.address, "gas": GAS["deploy"], "gasPrice": 0, "nonce": 0, "chainId": ch.chain_id})["data"]
        rec = ch.tx(ch.deployer, {"data": data, "gas": GAS["deploy"]}, "deploy")
        assert rec["ok"], f"deploy failed: {rec['revert']}"
        self.c = ch.w3.eth.contract(address=rec["contract"], abi=ch.abi)
        if record and ch.backend != "local":
            DEPLOYMENTS.mkdir(exist_ok=True)
            (DEPLOYMENTS / f"{ch.backend}_{int(time.time())}.json").write_text(json.dumps({
                "backend": ch.backend, "chain_id": ch.chain_id, "address": rec["contract"], "tx": rec["hash"],
                "block": rec["block"], "gas": rec["gas"], "k": k, "approvers": [a.address for a in approvers],
                "deployer": ch.deployer.address, "deployed_at": time.strftime("%Y-%m-%d %H:%M:%S")}, indent=1))
        return rec

    def _call_tx(self, acct, fn, args, label=None, gas=None):
        data = self.c.encode_abi(fn, args=args)
        return self.ch.tx(acct, {"to": self.c.address, "data": data, "gas": gas or GAS[fn]}, label or fn)

    def build_raw(self, acct, fn, args, gas=None):
        """Signed raw tx without sending (replay tests)."""
        data = self.c.encode_abi(fn, args=args)
        return self.ch.sign(acct, {"to": self.c.address, "data": data, "gas": gas or GAS[fn]})

    def propose(self, acct, gw, version, mh, expires_at):
        return self._call_tx(acct, "propose", [gw, version, mh, expires_at])

    def approve(self, acct, rid):
        return self._call_tx(acct, "approve", [rid])

    def activate(self, acct, rid):
        return self._call_tx(acct, "activate", [rid])

    def revoke(self, acct, rid, reason=b"revoked"):
        return self._call_tx(acct, "revoke", [rid, reason.ljust(32, b"\0")[:32]])

    def digest(self, gw, version, mh, expires_at, chain_id=None, address=None):
        """Same as releaseDigest() (computed off-chain so a signing approver need not trust an RPC)."""
        from eth_abi import encode
        from eth_utils import keccak
        tag = keccak(text="ModelRegistry.v1.release")
        return keccak(encode(["bytes32", "uint256", "address", "bytes32", "uint64", "bytes32", "uint64"],
                             [tag, chain_id or self.ch.chain_id, address or self.c.address, gw, version, mh,
                              expires_at]))

    @staticmethod
    def sign_digest(acct, d):
        from eth_account.messages import encode_defunct
        return bytes(acct.sign_message(encode_defunct(primitive=d)).signature)

    def signatures(self, signers, d):
        """Signatures sorted by signer address (the contract requires strictly increasing signers)."""
        return [self.sign_digest(a, d) for a in sorted(signers, key=lambda a: int(a.address, 16))]

    def register_signed(self, relayer, gw, version, mh, expires_at, sigs, activate=True):
        return self._call_tx(relayer, "registerSigned", [gw, version, mh, expires_at, sigs, activate])

    def register_k(self, gw, version, mh, expires_at, signers, activate=True):
        """Approval path: propose (signer 0) + approve (signers 1..) + activate (signer 0)."""
        recs = [self.propose(signers[0], gw, version, mh, expires_at)]
        assert recs[0]["ok"], recs[0]["revert"]
        rid = next(a["id"] for n, a in recs[0]["events"] if n == "ReleaseProposed")
        for s in signers[1:]:
            recs.append(self.approve(s, rid))
        if activate:
            recs.append(self.activate(signers[0], rid))
        return rid, recs

    def view(self, fn, *args):
        return getattr(self.c.functions, fn)(*args).call()


class EvmReader:
    """Loader-side registry read: one eth_call of verify(gateway, manifestHash, now). Rejects a result
    whose block number is below the highest block already seen (stale node behind a load balancer)."""

    def __init__(self, chain, address, max_stale_retries=10):
        self.ch, self.backend = chain, chain.backend
        self.c = chain.w3.eth.contract(address=address, abi=chain.abi)
        self.max_block, self.stale_reads, self.reads, self.max_retries = 0, 0, 0, max_stale_retries

    def verify(self, gateway: bytes, manifest_hash: bytes, now_ts: int):
        for _ in range(self.max_retries + 1):
            self.reads += 1
            code, rid, ver, exp, blk = self.c.functions.verify(gateway, manifest_hash, int(now_ts)).call()
            if blk >= self.max_block:
                self.max_block = blk
                return {"code": code, "id": rid, "version": ver, "expires_at": exp, "block": blk}
            self.stale_reads += 1
            time.sleep(0.05)
        raise RuntimeError("registry reads stuck behind the highest block seen")
