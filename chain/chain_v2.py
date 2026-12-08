"""Client for ModelRegistryV2 on four backends: local py-evm (eth-tester, in-process), anvil (local node in its own
OS process, JSON-RPC over HTTP; lets other processes and an on-path proxy reach the registry), Besu, live PureChain.

  ChainV2(backend)              connection, role accounts (keys never printed), nonce-managed legacy txs, receipts
  RegistryV2(chain, address)    deploy / proposeRelease / approve / registerSigned (EIP-712) / revoke (k) /
                                flagSuspect / rotation / heartbeat
  EvmReaderV2(url|chain, addr)  loader-side read of verify(): one eth_call; returns status + block number + block
                                timestamp + release metadata; rejects answers below the highest block seen, which is
                                PERSISTED to a state file (survives restarts)
  start_anvil() / AnvilNode     anvil from Foundry (path: $ANVIL, PATH, or the session scratchpad copy)

Accounts: local / anvil: fresh random keys per run, funded by the node (eth-tester account 0 / anvil_setBalance);
besu / purechain: the existing key files (see chain.py), read-only.
"""
import json
import os
import secrets
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

from chain import (BESU_ID, BESU_KEYS, BESU_RPC, PURECHAIN_ID, PURECHAIN_KEYS, PURECHAIN_RPC, Chain, Rec,
                   _lock_provider)

HERE = Path(__file__).resolve().parent
ARTIFACT_V2 = HERE / "ModelRegistryV2.json"
DEPLOYMENTS = HERE / "deployments"
GAS_V2 = {"deploy": 6_000_000, "proposeRelease": 450_000, "approve": 600_000, "registerSigned": 650_000,
          "revokeSigned": 300_000, "proposeRevoke": 250_000, "proposeActivate": 250_000,
          "proposeClearSuspect": 250_000, "flagSuspect": 150_000, "heartbeat": 60_000, "proposeRotation": 700_000,
          "proposeCancelRotation": 250_000, "executeRotation": 700_000}
CODES_V2 = {0: "OK", 1: "NO_ACTIVE", 2: "MISMATCH", 3: "EXPIRED", 4: "REVOKED", 5: "NOT_ACTIVE", 6: "STALE",
            7: "LOG_INVALID", 8: "SUSPECT", 9: "METADATA_REJECTED"}
KIND = {"Release": 1, "Activate": 2, "Revoke": 3, "ClearSuspect": 4, "Rotate": 5, "CancelRotation": 6}
SCRATCH_ANVIL = Path(os.environ.get("ANVIL", "")) if os.environ.get("ANVIL") else None


# ============================================================================ anvil
def anvil_path():
    if SCRATCH_ANVIL and SCRATCH_ANVIL.exists():
        return str(SCRATCH_ANVIL)
    p = shutil.which("anvil")
    if p:
        return p
    sp = os.environ.get("CLAUDE_SCRATCH_FOUNDRY")
    if sp and (Path(sp) / "anvil.exe").exists():
        return str(Path(sp) / "anvil.exe")
    raise FileNotFoundError("anvil not found: set ANVIL=<path to anvil(.exe)> (Foundry)")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class AnvilNode:
    """anvil in its own process. Automine (one block per transaction, blocks only on demand, like PureChain)."""

    def __init__(self, chain_id=31337, port=None):
        self.port = port or free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.chain_id = chain_id
        self.proc = subprocess.Popen([anvil_path(), "--port", str(self.port), "--chain-id", str(chain_id),
                                      "--silent", "--accounts", "1", "--hardfork", "paris"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        from web3 import Web3
        t0 = time.time()
        while time.time() - t0 < 30:
            try:
                if Web3(Web3.HTTPProvider(self.url)).eth.chain_id == chain_id:
                    return
            except Exception:  # noqa: BLE001
                time.sleep(0.1)
        raise RuntimeError("anvil did not start")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


# ============================================================================ chain
class ChainV2(Chain):
    def __init__(self, backend, n_approvers=3, n_extra=3, url=None):
        from eth_account import Account
        if backend == "anvil":
            from web3 import Web3
            self.backend, self.Web3 = backend, Web3
            self.url = url
            self.w3 = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 30}))
            keys = [Account.create() for _ in range(3 + n_approvers + n_extra)]
            for a in keys:
                self.w3.provider.make_request("anvil_setBalance", [a.address, hex(10 ** 24)])
            self.deployer, self.outsider, self.relayer = keys[0], keys[1], keys[2]
            self.approvers = keys[3:3 + n_approvers]
            self.extra = keys[3 + n_approvers:]
            self.poll = 0.0
            self.chain_id = self.w3.eth.chain_id
            self.nonce, self.last_block = {}, 0
        else:
            super().__init__(backend, n_approvers)
            self.url = {"besu": BESU_RPC, "purechain": PURECHAIN_RPC}.get(backend)
            if backend == "local":
                self.extra = [Account.create() for _ in range(n_extra)]
                src = self.w3.eth.accounts[0]
                for a in self.extra:
                    self.w3.eth.send_transaction({"from": src, "to": a.address, "value": 10 ** 21, "gas": 21_000})
            else:
                self.extra = []
        self._use_artifact(ARTIFACT_V2)

    def _use_artifact(self, path):
        from eth_utils import event_abi_to_log_topic, function_abi_to_4byte_selector
        art = json.loads(Path(path).read_text())
        self.abi, self.bin = art["abi"], "0x" + art["bin"]
        self.ev_by_topic = {"0x" + event_abi_to_log_topic(e).hex(): e["name"] for e in self.abi if e["type"] == "event"}
        self.err_by_sel = {"0x" + function_abi_to_4byte_selector(e).hex(): e for e in self.abi if e["type"] == "error"}
        self.c0 = self.w3.eth.contract(abi=self.abi, bytecode=self.bin)

    def fee(self):
        if self.backend in ("local", "anvil"):
            return {"gasPrice": 2 * self.w3.eth.get_block("latest")["baseFeePerGas"] + 1}
        return {"gasPrice": 0}

    def time_travel(self, ts):
        """Dev backends only: next block gets timestamp ts."""
        if self.backend == "anvil":
            self.w3.provider.make_request("evm_setNextBlockTimestamp", [int(ts)])
            self.w3.provider.make_request("evm_mine", [])
        elif self.backend == "local":
            prov = self.w3.provider
            with prov.lock:
                prov.ethereum_tester.time_travel(int(ts))
        else:
            raise RuntimeError("time travel only on dev backends")


def local_chain(n_approvers=3, n_extra=3):
    return ChainV2("local", n_approvers, n_extra)


# ============================================================================ registry admin client
def _sorted(accts):
    return sorted(accts, key=lambda a: int(a.address, 16))


class RegistryV2:
    def __init__(self, chain, address=None):
        self.ch = chain
        self.c = chain.w3.eth.contract(address=address, abi=chain.abi) if address else None

    @property
    def address(self):
        return self.c.address

    def deploy(self, approvers, k, suspect_ttl=3600, rotation_delay=86_400, record=False, label=""):
        ch = self.ch
        data = ch.c0.constructor([a.address for a in approvers], k, suspect_ttl, rotation_delay).build_transaction(
            {"from": ch.deployer.address, "gas": GAS_V2["deploy"], "gasPrice": 0, "nonce": 0,
             "chainId": ch.chain_id})["data"]
        rec = ch.tx(ch.deployer, {"data": data, "gas": GAS_V2["deploy"]}, "deploy")
        assert rec["ok"], f"deploy failed: {rec['revert']}"
        self.c = ch.w3.eth.contract(address=rec["contract"], abi=ch.abi)
        if record and ch.backend in ("purechain", "besu"):
            DEPLOYMENTS.mkdir(exist_ok=True)
            (DEPLOYMENTS / f"v2_{ch.backend}_{int(time.time())}.json").write_text(json.dumps({
                "contract": "ModelRegistryV2", "backend": ch.backend, "chain_id": ch.chain_id,
                "address": rec["contract"], "tx": rec["hash"], "block": rec["block"], "gas": rec["gas"], "k": k,
                "approvers": [a.address for a in approvers], "suspect_ttl_s": suspect_ttl,
                "rotation_delay_s": rotation_delay, "deployer": ch.deployer.address, "label": label,
                "artifact_source_sha256": json.loads(ARTIFACT_V2.read_text())["source_sha256"],
                "deployed_at": time.strftime("%Y-%m-%d %H:%M:%S")}, indent=1))
        return rec

    # ------------------------------------------------------------------ raw calls
    def call_tx(self, acct, fn, args, gas=None, label=None):
        data = self.c.encode_abi(fn, args=args)
        return self.ch.tx(acct, {"to": self.c.address, "data": data, "gas": gas or GAS_V2[fn]}, label or fn)

    def build_raw(self, acct, fn, args, gas=None):
        data = self.c.encode_abi(fn, args=args)
        return self.ch.sign(acct, {"to": self.c.address, "data": data, "gas": gas or GAS_V2[fn]})

    def view(self, fn, *args):
        return getattr(self.c.functions, fn)(*args).call()

    @staticmethod
    def ev(rec, name, key=None):
        for n, a in rec.get("events", []):
            if n == name:
                return a if key is None else a[key]
        return None

    # ------------------------------------------------------------------ on-chain approval path
    def propose_release(self, acct, gw, version, mh, expires_at, activate=True):
        return self.call_tx(acct, "proposeRelease", [gw, version, mh, expires_at, activate])

    def approve(self, acct, action_id):
        return self.call_tx(acct, "approve", [action_id])

    def _quorum(self, first_rec, signers):
        """first_rec = the proposal tx; signers[1:] approve. Returns (actionId, recs)."""
        recs = [first_rec]
        if not first_rec["ok"]:
            return None, recs
        aid = self.ev(first_rec, "ActionProposed", "actionId")
        for s in signers[1:]:
            recs.append(self.approve(s, aid))
        return aid, recs

    def register_k(self, gw, version, mh, expires_at, signers, activate=True):
        aid, recs = self._quorum(self.propose_release(signers[0], gw, version, mh, expires_at, activate), signers)
        rid = next((self.ev(r, "ReleaseCreated", "id") for r in recs if self.ev(r, "ReleaseCreated")), None)
        return rid, recs

    def activate_k(self, rid, signers):
        return self._quorum(self.call_tx(signers[0], "proposeActivate", [rid]), signers)

    def revoke_k(self, rid, signers, reason=b"revoked"):
        return self._quorum(self.call_tx(signers[0], "proposeRevoke", [rid, reason.ljust(32, b"\0")[:32]]), signers)

    def clear_suspect_k(self, rid, signers):
        return self._quorum(self.call_tx(signers[0], "proposeClearSuspect", [rid]), signers)

    def rotate_k(self, new_addrs, new_k, signers):
        return self._quorum(self.call_tx(signers[0], "proposeRotation", [new_addrs, new_k]), signers)

    def cancel_rotation_k(self, signers):
        return self._quorum(self.call_tx(signers[0], "proposeCancelRotation", []), signers)

    def execute_rotation(self, acct):
        return self.call_tx(acct, "executeRotation", [])

    def flag_suspect(self, acct, rid, reason=b"suspect"):
        return self.call_tx(acct, "flagSuspect", [rid, reason.ljust(32, b"\0")[:32]])

    def heartbeat(self, acct):
        return self.call_tx(acct, "heartbeat", [])

    # ------------------------------------------------------------------ EIP-712 signature path (computed off-chain)
    def domain_separator(self, chain_id=None, address=None):
        from eth_abi import encode
        from eth_utils import keccak
        th = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
        return keccak(encode(["bytes32", "bytes32", "bytes32", "uint256", "address"],
                             [th, keccak(text="ModelRegistry"), keccak(text="2"), chain_id or self.ch.chain_id,
                              address or self.c.address]))

    def release_digest(self, gw, version, mh, expires_at, activate, epoch, nonce, chain_id=None, address=None):
        from eth_abi import encode
        from eth_utils import keccak
        th = keccak(text="Release(bytes32 gateway,uint64 version,bytes32 manifestHash,uint64 expiresAt,"
                         "bool activateNow,uint64 epoch,uint256 nonce)")
        s = keccak(encode(["bytes32", "bytes32", "uint64", "bytes32", "uint64", "bool", "uint64", "uint256"],
                          [th, gw, version, mh, expires_at, activate, epoch, nonce]))
        return keccak(b"\x19\x01" + self.domain_separator(chain_id, address) + s)

    def revoke_digest(self, rid, gw, mh, epoch, nonce, chain_id=None, address=None):
        from eth_abi import encode
        from eth_utils import keccak
        th = keccak(text="Revoke(uint256 releaseId,bytes32 gateway,bytes32 manifestHash,uint64 epoch,uint256 nonce)")
        s = keccak(encode(["bytes32", "uint256", "bytes32", "bytes32", "uint64", "uint256"],
                          [th, rid, gw, mh, epoch, nonce]))
        return keccak(b"\x19\x01" + self.domain_separator(chain_id, address) + s)

    @staticmethod
    def sign_hash(acct, d):
        return bytes(acct.unsafe_sign_hash(d).signature)

    def signatures(self, signers, d):
        return [self.sign_hash(a, d) for a in _sorted(signers)]

    def register_signed(self, relayer, gw, version, mh, expires_at, activate, nonce, sigs):
        return self.call_tx(relayer, "registerSigned", [gw, version, mh, expires_at, activate, nonce, sigs])

    def bundle(self, signers, gw, version, mh, expires_at, activate=True, epoch=None, nonce=None):
        epoch = self.view("epoch") if epoch is None else epoch
        nonce = secrets.randbits(256) if nonce is None else nonce
        d = self.release_digest(gw, version, mh, expires_at, activate, epoch, nonce)
        return {"gw": gw, "version": version, "mh": mh, "expires_at": expires_at, "activate": activate,
                "nonce": nonce, "sigs": self.signatures(signers, d)}

    def relay(self, relayer, b, **override):
        b = {**b, **override}
        return self.register_signed(relayer, b["gw"], b["version"], b["mh"], b["expires_at"], b["activate"],
                                    b["nonce"], b["sigs"])

    def revoke_signed(self, relayer, rid, signers, reason=b"revoked", nonce=None):
        r = self.view("releases", rid)
        gw, mh = r[0], r[1]
        nonce = secrets.randbits(256) if nonce is None else nonce
        d = self.revoke_digest(rid, gw, mh, self.view("epoch"), nonce)
        return self.call_tx(relayer, "revokeSigned", [rid, reason.ljust(32, b"\0")[:32], nonce,
                                                       self.signatures(signers, d)])

    def verify(self, gw, mh, now_ts):
        return result_dict(self.view("verify", gw, mh, int(now_ts)))


def result_dict(v):
    keys = ("code", "id", "version", "expires_at", "suspect_until", "active_id", "active_manifest", "active_version",
            "epoch", "block", "block_ts")
    d = dict(zip(keys, v))
    d["active_manifest"] = bytes(d["active_manifest"])
    return d


# ============================================================================ loader-side reader
class StaleRead(RuntimeError):
    pass


class EvmReaderV2:
    """verify() through one eth_call. Persists the highest block seen in `state_file` (JSON, atomic replace), so a
    restarted gateway still rejects answers from a node behind that block. Raises StaleRead after max_retries."""
    backend = "evm"

    def __init__(self, address, url=None, chain=None, state_file=None, max_retries=10, poa=False, timeout=10.0,
                 abi=None):
        from web3 import Web3
        if chain is not None:
            self.w3, poa = chain.w3, False
        else:
            self.w3 = Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": timeout}))
            if poa:
                from web3.middleware import ExtraDataToPOAMiddleware
                self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
        abi = abi or json.loads(ARTIFACT_V2.read_text())["abi"]
        self.c = self.w3.eth.contract(address=address, abi=abi)
        self.address, self.url, self.state_file = address, url, Path(state_file) if state_file else None
        self.max_block, self.max_block_ts = 0, 0
        self.stale_reads = self.reads = 0
        self.max_retries = max_retries
        self._lock = threading.Lock()
        if self.state_file and self.state_file.exists():
            st = json.loads(self.state_file.read_text())
            if st.get("address") == address:
                self.max_block, self.max_block_ts = st["max_block"], st.get("max_block_ts", 0)

    def _persist(self):
        if not self.state_file:
            return
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps({"address": self.address, "max_block": self.max_block,
                                   "max_block_ts": self.max_block_ts, "t": time.time()}))
        os.replace(tmp, self.state_file)

    def verify(self, gateway: bytes, manifest_hash: bytes, now_ts: int):
        for _ in range(self.max_retries + 1):
            with self._lock:
                self.reads += 1
            r = result_dict(self.c.functions.verify(gateway, manifest_hash, int(now_ts)).call())
            with self._lock:
                if r["block"] >= self.max_block:
                    if r["block"] > self.max_block:
                        self.max_block, self.max_block_ts = r["block"], r["block_ts"]
                        self._persist()
                    return r
                self.stale_reads += 1
            time.sleep(0.05)
        raise StaleRead(f"answers stuck below the highest block seen ({self.max_block})")


class StubReader:
    """Spoofed registry (S11c): answers OK for any manifest, with a fresh block."""
    backend = "stub"

    def verify(self, gateway, manifest_hash, now_ts):
        return {"code": 0, "id": 1, "version": 1, "expires_at": 2 ** 40, "suspect_until": 0, "active_id": 1,
                "active_manifest": manifest_hash, "active_version": 1, "epoch": 0, "block": 10 ** 9,
                "block_ts": int(time.time())}


def reader_from_spec(spec):
    """Readers are built from a JSON-able spec so that another OS process (the supervisor) can build its own."""
    kind = spec["kind"]
    if kind == "evm":
        if spec.get("truststore"):
            import truststore
            truststore.inject_into_ssl()
        return EvmReaderV2(spec["address"], url=spec["url"], state_file=spec.get("state_file"),
                           poa=spec.get("poa", False), timeout=spec.get("timeout", 10.0))
    if kind == "stub":
        return StubReader()
    if kind == "tuf":
        from tufrepo import TufReader
        return TufReader(**{k: v for k, v in spec.items() if k != "kind"})
    if kind == "signedlog":
        from signedlog import SignedLogReader
        return SignedLogReader(spec["path"], bytes.fromhex(spec["pub"]), max_age_s=spec.get("max_age_s"),
                               pin_head=spec.get("pin_head", False))
    raise ValueError(kind)
