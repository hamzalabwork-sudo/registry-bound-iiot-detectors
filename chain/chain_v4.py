"""Client for ModelRegistryV4 (py-evm "local" / anvil / PureChain), reusing the v2 transport (chain_v2.ChainV2).

  ChainV4(backend, ...)         = ChainV2 with the V4 artefact (keys as v2/v3; PureChain keys read from the key file
                                  at run time, never printed or written)
  RegistryV4(chain, address)    deploy / sign (EIP-712 Action) / register / activate / revoke / clear / assign /
                                rotate / cancel_rotation / suspend / propose / cancel_nonce / flag / heartbeat / views
Every k-of-n action is signed OFF chain by k approvers (Action(kind, payloadHash, epoch, deadline, nonce)) and
relayed by anyone; the contract stores the k signatures with the record they authorise (gateways verify them).
"""
import json
import os
import secrets
import time
from pathlib import Path

from eth_abi import encode
from eth_utils import keccak

from chain_v2 import AnvilNode, ChainV2, _sorted, free_port  # noqa: F401

HERE = Path(__file__).resolve().parent
ARTIFACT_V4 = Path(os.environ.get("P4_ARTIFACT_V4") or HERE / "ModelRegistryV4.json")   # override: mutants
DEPLOYMENTS = HERE / "deployments"
K = {"Release": 1, "Activate": 2, "Revoke": 3, "ClearSuspect": 4, "Rotate": 5, "CancelRotation": 6, "Suspend": 7,
     "AssignTrack": 8}
GAS_V4 = {"deploy": 7_000_000, "registerSigned": 900_000, "activateSigned": 500_000, "revokeSigned": 600_000,
          "clearSuspectSigned": 300_000, "flagSuspect": 250_000, "heartbeat": 60_000, "rotateSigned": 1_500_000,
          "cancelRotationSigned": 400_000, "executeRotation": 1_500_000, "suspendSigned": 1_500_000,
          "propose": 300_000, "cancelNonce": 100_000}
CODES_V4 = {0: "OK", 1: "NO_ACTIVE", 2: "MISMATCH", 3: "EXPIRED", 4: "REVOKED", 5: "NOT_ACTIVE", 8: "SUSPECT",
            9: "BELOW_FLOOR"}
RESULT_KEYS = ("code", "track", "id", "version", "expires_at", "suspect_until", "active_id", "active_manifest",
               "active_version", "epoch", "block", "block_ts")
DOMAIN_TH = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
ACTION_TH = keccak(text="Action(uint8 kind,bytes32 payloadHash,uint64 epoch,uint64 deadline,uint256 nonce)")


# ============================================================================ EIP-712 (shared with the gateway)
def domain_separator(chain_id, address):
    return keccak(encode(["bytes32", "bytes32", "bytes32", "uint256", "address"],
                         [DOMAIN_TH, keccak(text="ModelRegistry"), keccak(text="4"), int(chain_id), address]))


def action_digest(chain_id, address, kind, payload_hash, epoch, deadline, nonce):
    s = keccak(encode(["bytes32", "uint8", "bytes32", "uint64", "uint64", "uint256"],
                      [ACTION_TH, kind, payload_hash, epoch, deadline, nonce]))
    return keccak(b"\x19\x01" + domain_separator(chain_id, address) + s)


def payload_release(track, version, mh, expires_at, activate):
    return keccak(encode(["bytes32", "uint64", "bytes32", "uint64", "bool"], [track, version, mh, expires_at, activate]))


def payload_activate(track, mh, version):
    return keccak(encode(["bytes32", "bytes32", "uint64"], [track, mh, version]))


def payload_revoke(mh, reason):
    return keccak(encode(["bytes32", "bytes32"], [mh, reason]))


def payload_clear(rid):
    return keccak(encode(["uint256"], [rid]))


def payload_assign(track, gateways):
    return keccak(encode(["bytes32", "bytes32"], [track, keccak(b"".join(bytes(g) for g in gateways))]))


def payload_rotate(addrs, k):
    return keccak(encode(["address[]", "uint8"], [list(addrs), k]))


def payload_cancel_rotation(next_epoch):
    return keccak(encode(["uint64"], [next_epoch]))


def payload_suspend(x, replacement):
    return keccak(encode(["address", "address"], [x, replacement]))


def b32(x):
    return x if isinstance(x, (bytes, bytearray)) else bytes.fromhex(x[2:] if x.startswith("0x") else x)


def reason32(r):
    return (r if isinstance(r, bytes) else r.encode()).ljust(32, b"\0")[:32]


class ChainV4(ChainV2):
    def __init__(self, backend, n_approvers=3, n_extra=3, url=None):
        super().__init__(backend, n_approvers, n_extra, url)
        self._use_artifact(ARTIFACT_V4)


class RegistryV4:
    def __init__(self, chain, address=None):
        self.ch = chain
        self.c = chain.w3.eth.contract(address=address, abi=chain.abi) if address else None

    @property
    def address(self):
        return self.c.address

    def deploy(self, approvers, k, suspect_ttl=600, rotation_delay=86_400, flag_window=86_400, flag_budget=3,
               flag_cooldown=86_400, proposal_window=86_400, proposal_budget=10, record=False, label=""):
        ch = self.ch
        addrs = [a if isinstance(a, str) else a.address for a in approvers]
        args = (addrs, k, suspect_ttl, rotation_delay, flag_window, flag_budget, flag_cooldown, proposal_window,
                proposal_budget)
        data = ch.c0.constructor(*args).build_transaction(
            {"from": ch.deployer.address, "gas": GAS_V4["deploy"], "gasPrice": 0, "nonce": 0,
             "chainId": ch.chain_id})["data"]
        rec = ch.tx(ch.deployer, {"data": data, "gas": GAS_V4["deploy"]}, "deploy")
        assert rec["ok"], f"deploy failed: {rec['revert']}"
        self.c = ch.w3.eth.contract(address=rec["contract"], abi=ch.abi)
        self.params = dict(zip(("approvers", "k", "suspect_ttl_s", "rotation_delay_s", "flag_window_s", "flag_budget",
                                "flag_cooldown_s", "proposal_window_s", "proposal_budget"), args))
        if record and ch.backend in ("purechain", "besu"):
            DEPLOYMENTS.mkdir(exist_ok=True)
            art = json.loads(ARTIFACT_V4.read_text())
            (DEPLOYMENTS / f"v4_{ch.backend}_{int(time.time())}.json").write_text(json.dumps({
                "contract": "ModelRegistryV4", "backend": ch.backend, "chain_id": ch.chain_id,
                "address": rec["contract"], "tx": rec["hash"], "block": rec["block"], "gas": rec["gas"],
                **self.params, "deployer": ch.deployer.address, "label": label,
                "artifact_source_sha256": art["source_sha256"], "runtime_code_keccak": art["runtime_code_keccak"],
                "deployed_at": time.strftime("%Y-%m-%d %H:%M:%S")}, indent=1))
        return rec

    # ------------------------------------------------------------------ raw
    def call_tx(self, acct, fn, args, gas=None, label=None):
        data = self.c.encode_abi(fn, args=args)
        return self.ch.tx(acct, {"to": self.c.address, "data": data, "gas": gas or GAS_V4[fn]}, label or fn)

    def build_raw(self, acct, fn, args, gas=None):
        data = self.c.encode_abi(fn, args=args)
        return self.ch.sign(acct, {"to": self.c.address, "data": data, "gas": gas or GAS_V4[fn]})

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

    # ------------------------------------------------------------------ signing
    def now(self):
        return max(int(time.time()), self.ch.now())

    def digest(self, kind, ph, epoch=None, deadline=None, nonce=None):
        epoch = self.view("epoch") if epoch is None else epoch
        return action_digest(self.ch.chain_id, self.c.address, kind, ph, epoch, deadline, nonce)

    def auth(self, signers, kind, ph, deadline=None, nonce=None, epoch=None):
        """(deadline, nonce, sorted signatures) of k approvers for one action."""
        nonce = secrets.randbits(256) if nonce is None else nonce
        deadline = (self.now() + 3600) if deadline is None else deadline
        d = self.digest(kind, ph, epoch, deadline, nonce)
        return deadline, nonce, [bytes(a.unsafe_sign_hash(d).signature) for a in _sorted(signers)]

    # ------------------------------------------------------------------ actions
    def register(self, relayer, signers, track, version, mh, expires_at, activate=True, deadline=None, nonce=None,
                 epoch=None, sigs=None):
        dl, nc, sg = self.auth(signers, K["Release"], payload_release(track, version, mh, expires_at, activate),
                               deadline, nonce, epoch)
        q = (track, version, mh, expires_at, activate, dl, nc)
        return self.call_tx(relayer, "registerSigned", [q, sigs if sigs is not None else sg])

    def release_bundle(self, signers, track, version, mh, expires_at, activate=True, deadline=None, nonce=None):
        dl, nc, sg = self.auth(signers, K["Release"], payload_release(track, version, mh, expires_at, activate),
                               deadline, nonce)
        return {"q": (track, version, mh, expires_at, activate, dl, nc), "sigs": sg}

    def relay(self, relayer, b):
        return self.call_tx(relayer, "registerSigned", [b["q"], b["sigs"]])

    def activate(self, relayer, signers, track, mh, version, deadline=None, nonce=None):
        dl, nc, sg = self.auth(signers, K["Activate"], payload_activate(track, mh, version), deadline, nonce)
        return self.call_tx(relayer, "activateSigned", [track, mh, version, dl, nc, sg])

    def revoke_bundle(self, signers, mh, reason=b"revoked", deadline=None, nonce=None):
        r = reason32(reason)
        dl, nc, sg = self.auth(signers, K["Revoke"], payload_revoke(mh, r), deadline, nonce)
        return {"mh": mh, "reason": r, "deadline": dl, "nonce": nc, "sigs": sg}

    def relay_revoke(self, relayer, b):
        return self.call_tx(relayer, "revokeSigned", [b["mh"], b["reason"], b["deadline"], b["nonce"], b["sigs"]])

    def revoke(self, relayer, signers, mh, reason=b"revoked", deadline=None, nonce=None):
        return self.relay_revoke(relayer, self.revoke_bundle(signers, mh, reason, deadline, nonce))

    def clear(self, relayer, signers, rid, deadline=None, nonce=None):
        dl, nc, sg = self.auth(signers, K["ClearSuspect"], payload_clear(rid), deadline, nonce)
        return self.call_tx(relayer, "clearSuspectSigned", [rid, dl, nc, sg])

    def assign(self, relayer, signers, track, gws, deadline=None, nonce=None):
        gws = [bytes(g) for g in gws]
        dl, nc, sg = self.auth(signers, K["AssignTrack"], payload_assign(track, gws), deadline, nonce)
        g = 400_000 + 90_000 * len(gws)
        return self.call_tx(relayer, "assignTrackSigned", [track, gws, dl, nc, sg], gas=g)

    def rotate(self, relayer, signers, addrs, k, deadline=None, nonce=None):
        dl, nc, sg = self.auth(signers, K["Rotate"], payload_rotate(addrs, k), deadline, nonce)
        return self.call_tx(relayer, "rotateSigned", [list(addrs), k, dl, nc, sg])

    def cancel_rotation(self, relayer, signers, deadline=None, nonce=None):
        dl, nc, sg = self.auth(signers, K["CancelRotation"], payload_cancel_rotation(self.view("epoch") + 1),
                               deadline, nonce)
        return self.call_tx(relayer, "cancelRotationSigned", [dl, nc, sg])

    def execute_rotation(self, acct):
        return self.call_tx(acct, "executeRotation", [])

    def suspend(self, relayer, signers, x, replacement=None, deadline=None, nonce=None):
        rep = replacement or "0x" + "00" * 20
        dl, nc, sg = self.auth(signers, K["Suspend"], payload_suspend(x, rep), deadline, nonce)
        return self.call_tx(relayer, "suspendSigned", [x, rep, dl, nc, sg])

    def propose(self, acct, kind, payload=b"", deadline=None, nonce=None):
        return self.call_tx(acct, "propose", [kind, payload, deadline or self.now() + 3600,
                                              secrets.randbits(256) if nonce is None else nonce])

    def cancel_nonce(self, acct, kind, nonce):
        return self.call_tx(acct, "cancelNonce", [kind, nonce])

    def flag(self, acct, rid, reason=b"suspect"):
        return self.call_tx(acct, "flagSuspect", [rid, reason32(reason)])

    def heartbeat(self, acct):
        return self.call_tx(acct, "heartbeat", [])

    # ------------------------------------------------------------------ views
    def verify(self, gw, mh, now_ts):
        d = dict(zip(RESULT_KEYS, self.view("verify", gw, mh, int(now_ts))))
        d["active_manifest"], d["track"] = bytes(d["active_manifest"]), bytes(d["track"])
        return d

    def release(self, rid):
        return dict(zip(("track", "mh", "version", "expires_at", "status", "activate_now", "activated_at"),
                        self.view("getRelease", rid)))

    def active_of(self, gw):
        return self.view("activeRelease", self.view("trackFor", gw))
