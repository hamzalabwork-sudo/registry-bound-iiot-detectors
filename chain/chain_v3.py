"""Client for ModelRegistryV3 (anvil / py-evm / PureChain), reusing the v2 transport (chain_v2.ChainV2).

  ChainV3(backend, ...)          = ChainV2 with the V3 artefact (keys: as v2; PureChain keys read from the key file)
  RegistryV3(chain, address)     deploy / propose* / approve(id, actionHash) / withdraw / cancel / suspend /
                                 assignTrack / registerSigned (EIP-712 with deadline) / revokeSigned (reason signed) /
                                 cancelNonce / flagSuspect / heartbeat / rotation
  EvmReaderV3(...)               UNAUTHENTICATED eth_call reader (the v2 reader against V3; kept as the weak baseline
                                 for the lying-node rows); the authenticated reader is lightclient_v3.ProofReaderV3
"""
import json
import os
import secrets
import time
from pathlib import Path

from chain_v2 import (CODES_V2, AnvilNode, ChainV2, EvmReaderV2, StaleRead, StubReader, _sorted,  # noqa: F401
                      free_port)

HERE = Path(__file__).resolve().parent
ARTIFACT_V3 = Path(os.environ.get("P4_ARTIFACT_V3") or HERE / "ModelRegistryV3.json")   # override: mutants
DEPLOYMENTS = HERE / "deployments"
GAS_V3 = {"deploy": 7_000_000, "proposeRelease": 500_000, "approve": 700_000, "registerSigned": 700_000,
          "revokeSigned": 350_000, "proposeRevoke": 300_000, "proposeActivate": 300_000,
          "proposeClearSuspect": 300_000, "flagSuspect": 200_000, "heartbeat": 60_000, "proposeRotation": 800_000,
          "proposeCancelRotation": 300_000, "executeRotation": 800_000, "proposeSuspend": 300_000,
          "proposeAssignTrack": 9_000_000, "withdraw": 100_000, "cancel": 100_000, "cancelNonce": 100_000}
CODES_V3 = dict(CODES_V2)
KIND_V3 = {"Release": 1, "Activate": 2, "Revoke": 3, "ClearSuspect": 4, "Rotate": 5, "CancelRotation": 6,
           "Suspend": 7, "AssignTrack": 8}
RESULT_KEYS_V3 = ("code", "track", "id", "version", "expires_at", "suspect_until", "active_id", "active_manifest",
                  "active_version", "epoch", "block", "block_ts")


class ChainV3(ChainV2):
    def __init__(self, backend, n_approvers=3, n_extra=3, url=None):
        super().__init__(backend, n_approvers, n_extra, url)
        self._use_artifact(ARTIFACT_V3)


def b32(x):
    return x if isinstance(x, (bytes, bytearray)) else bytes.fromhex(x[2:] if x.startswith("0x") else x)


def result_dict_v3(v):
    d = dict(zip(RESULT_KEYS_V3, v))
    d["active_manifest"] = bytes(d["active_manifest"])
    d["track"] = bytes(d["track"])
    return d


class RegistryV3:
    def __init__(self, chain, address=None):
        self.ch = chain
        self.c = chain.w3.eth.contract(address=address, abi=chain.abi) if address else None

    @property
    def address(self):
        return self.c.address

    def deploy(self, approvers, k, suspect_ttl=3600, rotation_delay=86_400, proposal_ttl=86_400, flag_window=86_400,
               flag_budget=3, record=False, label=""):
        ch = self.ch
        args = ([a.address for a in approvers], k, suspect_ttl, rotation_delay, proposal_ttl, flag_window, flag_budget)
        data = ch.c0.constructor(*args).build_transaction(
            {"from": ch.deployer.address, "gas": GAS_V3["deploy"], "gasPrice": 0, "nonce": 0,
             "chainId": ch.chain_id})["data"]
        rec = ch.tx(ch.deployer, {"data": data, "gas": GAS_V3["deploy"]}, "deploy")
        assert rec["ok"], f"deploy failed: {rec['revert']}"
        self.c = ch.w3.eth.contract(address=rec["contract"], abi=ch.abi)
        if record and ch.backend in ("purechain", "besu"):
            DEPLOYMENTS.mkdir(exist_ok=True)
            art = json.loads(ARTIFACT_V3.read_text())
            (DEPLOYMENTS / f"v3_{ch.backend}_{int(time.time())}.json").write_text(json.dumps({
                "contract": "ModelRegistryV3", "backend": ch.backend, "chain_id": ch.chain_id,
                "address": rec["contract"], "tx": rec["hash"], "block": rec["block"], "gas": rec["gas"], "k": k,
                "approvers": [a.address for a in approvers], "suspect_ttl_s": suspect_ttl,
                "rotation_delay_s": rotation_delay, "proposal_ttl_s": proposal_ttl, "flag_window_s": flag_window,
                "flag_budget": flag_budget, "deployer": ch.deployer.address, "label": label,
                "artifact_source_sha256": art["source_sha256"], "runtime_code_keccak": art["runtime_code_keccak"],
                "deployed_at": time.strftime("%Y-%m-%d %H:%M:%S")}, indent=1))
        return rec

    # ------------------------------------------------------------------ raw
    def call_tx(self, acct, fn, args, gas=None, label=None):
        data = self.c.encode_abi(fn, args=args)
        return self.ch.tx(acct, {"to": self.c.address, "data": data, "gas": gas or GAS_V3[fn]}, label or fn)

    def build_raw(self, acct, fn, args, gas=None):
        data = self.c.encode_abi(fn, args=args)
        return self.ch.sign(acct, {"to": self.c.address, "data": data, "gas": gas or GAS_V3[fn]})

    def view(self, fn, *args):
        return getattr(self.c.functions, fn)(*args).call()

    @staticmethod
    def ev(rec, name, key=None):
        for n, a in rec.get("events", []):
            if n == name:
                return a if key is None else a[key]
        return None

    @staticmethod
    def evs(rec, name):
        return [a for n, a in rec.get("events", []) if n == name]

    # ------------------------------------------------------------------ on-chain approval path
    def action_hash(self, aid):
        return bytes(self.view("getAction", aid)[6])

    def propose_release(self, acct, track, version, mh, expires_at, activate=True):
        return self.call_tx(acct, "proposeRelease", [track, version, mh, expires_at, activate])

    def approve(self, acct, aid, h=None, gas=None):
        return self.call_tx(acct, "approve", [aid, h if h is not None else self.action_hash(aid)], gas=gas)

    def withdraw(self, acct, aid):
        return self.call_tx(acct, "withdraw", [aid])

    def cancel(self, acct, aid):
        return self.call_tx(acct, "cancel", [aid])

    def _quorum(self, first_rec, signers, gas=None):
        recs = [first_rec]
        if not first_rec["ok"]:
            return None, recs
        aid = self.ev(first_rec, "ActionProposed", "actionId")
        h = bytes(self.ev(first_rec, "ActionProposed", "actionHash"))
        for s in signers[1:]:
            recs.append(self.approve(s, aid, h, gas=gas))
        return aid, recs

    def register_k(self, track, version, mh, expires_at, signers, activate=True):
        aid, recs = self._quorum(self.propose_release(signers[0], track, version, mh, expires_at, activate), signers)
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

    def suspend_k(self, addr, signers):
        return self._quorum(self.call_tx(signers[0], "proposeSuspend", [addr]), signers)

    def assign_track_k(self, track, gws, signers):
        g = 400_000 + 60_000 * len(gws)           # payload storage + one trackOf write and event per gateway
        return self._quorum(self.call_tx(signers[0], "proposeAssignTrack", [track, list(gws)], gas=g), signers,
                            gas=g)

    def execute_rotation(self, acct):
        return self.call_tx(acct, "executeRotation", [])

    def flag_suspect(self, acct, rid, reason=b"suspect"):
        return self.call_tx(acct, "flagSuspect", [rid, reason.ljust(32, b"\0")[:32]])

    def heartbeat(self, acct):
        return self.call_tx(acct, "heartbeat", [])

    def cancel_nonce(self, acct, nonce):
        return self.call_tx(acct, "cancelNonce", [nonce])

    # ------------------------------------------------------------------ EIP-712 (computed off chain)
    def domain_separator(self, chain_id=None, address=None):
        from eth_abi import encode
        from eth_utils import keccak
        th = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
        return keccak(encode(["bytes32", "bytes32", "bytes32", "uint256", "address"],
                             [th, keccak(text="ModelRegistry"), keccak(text="3"), chain_id or self.ch.chain_id,
                              address or self.c.address]))

    def release_digest(self, track, version, mh, expires_at, activate, epoch, deadline, nonce, chain_id=None,
                       address=None):
        from eth_abi import encode
        from eth_utils import keccak
        th = keccak(text="Release(bytes32 track,uint64 version,bytes32 manifestHash,uint64 expiresAt,"
                         "bool activateNow,uint64 epoch,uint64 deadline,uint256 nonce)")
        s = keccak(encode(["bytes32", "bytes32", "uint64", "bytes32", "uint64", "bool", "uint64", "uint64", "uint256"],
                          [th, track, version, mh, expires_at, activate, epoch, deadline, nonce]))
        return keccak(b"\x19\x01" + self.domain_separator(chain_id, address) + s)

    def revoke_digest(self, rid, track, mh, reason, epoch, deadline, nonce, chain_id=None, address=None):
        from eth_abi import encode
        from eth_utils import keccak
        th = keccak(text="Revoke(uint256 releaseId,bytes32 track,bytes32 manifestHash,bytes32 reason,uint64 epoch,"
                         "uint64 deadline,uint256 nonce)")
        s = keccak(encode(["bytes32", "uint256", "bytes32", "bytes32", "bytes32", "uint64", "uint64", "uint256"],
                          [th, rid, track, mh, reason, epoch, deadline, nonce]))
        return keccak(b"\x19\x01" + self.domain_separator(chain_id, address) + s)

    @staticmethod
    def sign_hash(acct, d):
        return bytes(acct.unsafe_sign_hash(d).signature)

    def signatures(self, signers, d):
        return [self.sign_hash(a, d) for a in _sorted(signers)]

    def bundle(self, signers, track, version, mh, expires_at, activate=True, deadline=None, epoch=None, nonce=None):
        epoch = self.view("epoch") if epoch is None else epoch
        nonce = secrets.randbits(256) if nonce is None else nonce
        deadline = (self.ch.now() + 3600) if deadline is None else deadline
        d = self.release_digest(track, version, mh, expires_at, activate, epoch, deadline, nonce)
        return {"track": track, "version": version, "mh": mh, "expires_at": expires_at, "activate": activate,
                "deadline": deadline, "nonce": nonce, "sigs": self.signatures(signers, d)}

    def relay(self, relayer, b, **override):
        b = {**b, **override}
        q = (b["track"], b["version"], b["mh"], b["expires_at"], b["activate"], b["deadline"], b["nonce"])
        return self.call_tx(relayer, "registerSigned", [q, b["sigs"]])

    def revoke_bundle(self, signers, rid, reason=b"revoked", deadline=None, nonce=None, epoch=None):
        r = self.view("releases", rid)
        track, mh = bytes(r[0]), bytes(r[1])
        reason = reason.ljust(32, b"\0")[:32]
        nonce = secrets.randbits(256) if nonce is None else nonce
        deadline = (self.ch.now() + 3600) if deadline is None else deadline
        epoch = self.view("epoch") if epoch is None else epoch
        d = self.revoke_digest(rid, track, mh, reason, epoch, deadline, nonce)
        return {"rid": rid, "reason": reason, "deadline": deadline, "nonce": nonce, "sigs": self.signatures(signers, d)}

    def relay_revoke(self, relayer, b, **override):
        b = {**b, **override}
        return self.call_tx(relayer, "revokeSigned", [b["rid"], b["reason"], b["deadline"], b["nonce"], b["sigs"]])

    def revoke_signed(self, relayer, rid, signers, reason=b"revoked", deadline=None, nonce=None):
        return self.relay_revoke(relayer, self.revoke_bundle(signers, rid, reason, deadline, nonce))

    def verify(self, gw, mh, now_ts):
        return result_dict_v3(self.view("verify", gw, mh, int(now_ts)))


class EvmReaderV3(EvmReaderV2):
    """The v2 unauthenticated reader (one eth_call, highest block persisted in a plain file) against V3."""

    def __init__(self, address, url=None, chain=None, state_file=None, max_retries=10, poa=False, timeout=10.0):
        super().__init__(address, url=url, chain=chain, state_file=state_file, max_retries=max_retries, poa=poa,
                         timeout=timeout, abi=json.loads(ARTIFACT_V3.read_text())["abi"])

    def verify(self, gateway: bytes, manifest_hash: bytes, now_ts: int):
        for _ in range(self.max_retries + 1):
            with self._lock:
                self.reads += 1
            r = result_dict_v3(self.c.functions.verify(gateway, manifest_hash, int(now_ts)).call())
            with self._lock:
                if r["block"] >= self.max_block:
                    if r["block"] > self.max_block:
                        self.max_block, self.max_block_ts = r["block"], r["block_ts"]
                        self._persist()
                    return r
                self.stale_reads += 1
            time.sleep(0.05)
        raise StaleRead(f"answers stuck below the highest block seen ({self.max_block})")
