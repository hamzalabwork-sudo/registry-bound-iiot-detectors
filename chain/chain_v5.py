"""Client for ModelRegistryV5 (py-evm "local" / anvil / PureChain), reusing the v2 transport (chain_v2.ChainV2).

Differences from chain_v4: nonces of k-signed actions are the SIGNED per-epoch counters (actionSeq + 1 for enabling
actions, revSeq + 1 for revocations; read from the contract unless given); rotations sign executableAt and the
high-water marks; suspensions sign the high-water marks; withdraw(digest) replaces cancelNonce; no heartbeat() (the
freshness traffic is a plain 0-value transaction, `plain_tx`).

Keys: local / anvil = fresh random keys per run; PureChain = fresh v5 test keys generated once into
chain/.secrets/v5_keys.json (gas-free chain: no funding needed), never printed, never written to any output.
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
ARTIFACT_V5 = Path(os.environ.get("P4_ARTIFACT_V5") or HERE / "ModelRegistryV5.json")
DEPLOYMENTS = HERE / "deployments"
V5_KEYS = HERE / ".secrets" / "v5_keys.json"
K = {"Release": 1, "Activate": 2, "Revoke": 3, "ClearSuspect": 4, "Rotate": 5, "CancelRotation": 6, "Suspend": 7,
     "AssignTrack": 8}
GAS_V5 = {"deploy": 8_000_000, "registerSigned": 900_000, "activateSigned": 500_000, "revokeSigned": 700_000,
          "clearSuspectSigned": 300_000, "flagSuspect": 250_000, "rotateSigned": 1_600_000,
          "cancelRotationSigned": 600_000, "executeRotation": 1_500_000, "suspendSigned": 1_600_000,
          "propose": 300_000, "withdraw": 100_000}
CODES_V5 = {0: "OK", 1: "NO_ACTIVE", 2: "MISMATCH", 3: "EXPIRED", 4: "REVOKED", 5: "NOT_ACTIVE", 8: "SUSPECT",
            9: "BELOW_FLOOR"}
RESULT_KEYS = ("code", "track", "id", "version", "expires_at", "suspect_until", "active_id", "active_manifest",
               "active_version", "epoch", "block", "block_ts")
DOMAIN_TH = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
ACTION_TH = keccak(text="Action(uint8 kind,bytes32 payloadHash,uint64 epoch,uint64 deadline,uint256 nonce)")
ZERO = "0x" + "00" * 20


def domain_separator(chain_id, address):
    return keccak(encode(["bytes32", "bytes32", "bytes32", "uint256", "address"],
                         [DOMAIN_TH, keccak(text="ModelRegistry"), keccak(text="5"), int(chain_id), address]))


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


def payload_rotate(addrs, k, executable_at, hw_a, hw_r, c_a, c_r):
    return keccak(encode(["address[]", "uint8", "uint64", "uint64", "uint64", "bytes32", "bytes32"],
                         [list(addrs), k, executable_at, hw_a, hw_r, c_a, c_r]))


def payload_cancel_rotation(rotation_payload):
    return keccak(encode(["bytes32"], [rotation_payload]))


def payload_suspend(x, replacement, hw_a, hw_r, c_a, c_r):
    return keccak(encode(["address", "address", "uint64", "uint64", "bytes32", "bytes32"],
                         [x, replacement, hw_a, hw_r, c_a, c_r]))


def b32(x):
    return x if isinstance(x, (bytes, bytearray)) else bytes.fromhex(x[2:] if x.startswith("0x") else x)


def reason32(r):
    return (r if isinstance(r, bytes) else r.encode()).ljust(32, b"\0")[:32]


def v5_keys(n_approvers=3, n_extra=4):
    """Fresh v5 test keys for the gas-free PureChain (deployer, relayer, approvers, extra), created once."""
    from eth_account import Account
    if not V5_KEYS.exists():
        V5_KEYS.parent.mkdir(exist_ok=True)
        ks = [Account.create().key.hex() for _ in range(2 + n_approvers + n_extra)]
        V5_KEYS.write_text(json.dumps({"note": "v5 test keys (gas-free PureChain); never print", "keys": ks}))
    ks = [Account.from_key(k) for k in json.loads(V5_KEYS.read_text())["keys"]]
    return ks[0], ks[1], ks[2:2 + n_approvers], ks[2 + n_approvers:]


class ChainV5(ChainV2):
    def __init__(self, backend, n_approvers=3, n_extra=3, url=None, v5keys=False):
        if v5keys and backend == "purechain":          # never touch the v1-v4 PureChain key file
            import truststore
            from web3 import Web3
            from web3.middleware import ExtraDataToPOAMiddleware
            from chain import PURECHAIN_ID, PURECHAIN_RPC
            truststore.inject_into_ssl()
            self.backend, self.Web3 = backend, Web3
            self.w3 = Web3(Web3.HTTPProvider(PURECHAIN_RPC, request_kwargs={"timeout": 60}))
            self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
            self.chain_id = self.w3.eth.chain_id
            assert self.chain_id == PURECHAIN_ID, "unexpected PureChain chain id"
            self.url = PURECHAIN_RPC
            self.poll, self.nonce, self.last_block = 0.1, {}, 0
            self.deployer, self.relayer, self.approvers, self.extra = v5_keys(n_approvers, max(4, n_extra))
            self.outsider = self.extra[0]
            self._use_artifact(ARTIFACT_V5)
            return
        super().__init__(backend, n_approvers, n_extra, url)
        if v5keys:
            self.deployer, self.relayer, self.approvers, self.extra = v5_keys(n_approvers, max(4, n_extra))
            self.outsider = self.extra[0]
            self.nonce = {}
        self._use_artifact(ARTIFACT_V5)

    def plain_tx(self, acct, label="heartbeat"):
        """0-value self-transfer: produces a block on an on-demand clique chain, touches no contract storage."""
        return self.tx(acct, {"to": acct.address, "value": 0, "gas": 21_000, "data": b""}, label)


class RegistryV5:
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
            {"from": ch.deployer.address, "gas": GAS_V5["deploy"], "gasPrice": 0, "nonce": 0,
             "chainId": ch.chain_id})["data"]
        rec = ch.tx(ch.deployer, {"data": data, "gas": GAS_V5["deploy"]}, "deploy")
        assert rec["ok"], f"deploy failed: {rec['revert']}"
        self.c = ch.w3.eth.contract(address=rec["contract"], abi=ch.abi)
        self.params = dict(zip(("approvers", "k", "suspect_ttl_s", "rotation_delay_s", "flag_window_s", "flag_budget",
                                "flag_cooldown_s", "proposal_window_s", "proposal_budget"), args))
        if record and ch.backend in ("purechain", "besu"):
            DEPLOYMENTS.mkdir(exist_ok=True)
            art = json.loads(ARTIFACT_V5.read_text())
            (DEPLOYMENTS / f"v5_{ch.backend}_{int(time.time())}.json").write_text(json.dumps({
                "contract": "ModelRegistryV5", "backend": ch.backend, "chain_id": ch.chain_id,
                "address": rec["contract"], "tx": rec["hash"], "block": rec["block"], "gas": rec["gas"],
                **self.params, "deployer": ch.deployer.address, "label": label,
                "artifact_source_sha256": art["source_sha256"], "runtime_code_keccak": art["runtime_code_keccak"],
                "deployed_at": time.strftime("%Y-%m-%d %H:%M:%S")}, indent=1))
        return rec

    # ------------------------------------------------------------------ raw
    def call_tx(self, acct, fn, args, gas=None, label=None):
        data = self.c.encode_abi(fn, args=args)
        rec = self.ch.tx(acct, {"to": self.c.address, "data": data, "gas": gas or GAS_V5[fn]}, label or fn)
        cls = {"revokeSigned": "R"}.get(fn, "A" if fn in ("registerSigned", "activateSigned", "assignTrackSigned",
                                                            "rotateSigned", "suspendSigned", "cancelRotationSigned")
                                         else None)
        if rec["ok"] and cls and getattr(self, "_last_nonce", None) is not None:
            self._next = {**getattr(self, "_next", {}), cls: int(self._last_nonce) + 1}
        if rec["ok"] and fn in ("suspendSigned", "executeRotation"):
            self._next = {}                      # new epoch: both counters restart
        return rec

    def view(self, fn, *args):
        return getattr(self.c.functions, fn)(*args).call()

    @staticmethod
    def ev(rec, name, key=None):
        for n, a in rec.get("events", []):
            if n == name:
                return a if key is None else a[key]
        return None

    # ------------------------------------------------------------------ signing
    def now(self):
        return max(int(time.time()), self.ch.now())

    def seq(self, kind):
        """Next signed counter: max(contract view + 1, the next value after our own last successful action) - a
        load-balanced RPC node can answer a view from a state before our last transaction (PureChain)."""
        cls = "R" if kind == K["Revoke"] else "A"
        v = int(self.view("revSeq" if cls == "R" else "actionSeq")) + 1
        return max(v, getattr(self, "_next", {}).get(cls, 0))

    def digest(self, kind, ph, epoch=None, deadline=None, nonce=None):
        epoch = self.view("epoch") if epoch is None else epoch
        return action_digest(self.ch.chain_id, self.c.address, kind, ph, epoch, deadline, nonce)

    def auth(self, signers, kind, ph, deadline=None, nonce=None, epoch=None):
        """(deadline, nonce, sorted signatures) of k approvers; nonce = the signed counter (next seq by default)."""
        nonce = self.seq(kind) if nonce is None else nonce
        self._last_nonce = nonce
        deadline = (self.now() + 3600) if deadline is None else deadline
        d = self.digest(kind, ph, epoch, deadline, nonce)
        return deadline, nonce, [bytes(a.unsafe_sign_hash(d).signature) for a in _sorted(signers)]

    def bundle(self, signers, kind, ph, deadline=None, nonce=None, epoch=None):
        """A signed action as a self-authenticating message (for out-of-band channels)."""
        ep = self.view("epoch") if epoch is None else epoch
        dl, nc, sg = self.auth(signers, kind, ph, deadline, nonce, ep)
        return {"kind": kind, "payload_hash": ph, "epoch": ep, "deadline": dl, "nonce": nc, "sigs": sg}

    # ------------------------------------------------------------------ actions
    def register(self, relayer, signers, track, version, mh, expires_at, activate=True, deadline=None, nonce=None,
                 epoch=None, sigs=None):
        dl, nc, sg = self.auth(signers, K["Release"], payload_release(track, version, mh, expires_at, activate),
                               deadline, nonce, epoch)
        q = (track, version, mh, expires_at, activate, dl, nc)
        return self.call_tx(relayer, "registerSigned", [q, sigs if sigs is not None else sg])

    def activate(self, relayer, signers, track, mh, version, deadline=None, nonce=None):
        dl, nc, sg = self.auth(signers, K["Activate"], payload_activate(track, mh, version), deadline, nonce)
        return self.call_tx(relayer, "activateSigned", [track, mh, version, dl, nc, sg])

    def revoke_bundle(self, signers, mh, reason=b"revoked", deadline=None, nonce=None):
        r = reason32(reason)
        dl, nc, sg = self.auth(signers, K["Revoke"], payload_revoke(mh, r), deadline, nonce)
        return {"mh": mh, "reason": r, "deadline": dl, "nonce": nc, "sigs": sg, "epoch": self.view("epoch")}

    def relay_revoke(self, relayer, b):
        return self.call_tx(relayer, "revokeSigned", [b["mh"], b["reason"], b["deadline"], b["nonce"], b["sigs"]])

    def revoke(self, relayer, signers, mh, reason=b"revoked", deadline=None, nonce=None):
        return self.relay_revoke(relayer, self.revoke_bundle(signers, mh, reason, deadline, nonce))

    def clear(self, relayer, signers, rid, deadline=None, nonce=None):
        dl = (self.now() + 3600) if deadline is None else deadline
        nc = secrets.randbits(64) if nonce is None else nonce
        d = self.digest(K["ClearSuspect"], payload_clear(rid), None, dl, nc)
        sg = [bytes(a.unsafe_sign_hash(d).signature) for a in _sorted(signers)]
        return self.call_tx(relayer, "clearSuspectSigned", [rid, dl, nc, sg])

    def assign(self, relayer, signers, track, gws, deadline=None, nonce=None):
        gws = [bytes(g) for g in gws]
        dl, nc, sg = self.auth(signers, K["AssignTrack"], payload_assign(track, gws), deadline, nonce)
        g = 450_000 + 95_000 * len(gws)
        return self.call_tx(relayer, "assignTrackSigned", [track, gws, dl, nc, sg], gas=g)

    def hw(self):
        """(actionSeq, revSeq, chainA, chainR) of the current epoch (the marks a set record signs)."""
        return (int(self.view("actionSeq")), int(self.view("revSeq")), bytes(self.view("chainA")),
                bytes(self.view("chainR")))

    def rotate(self, relayer, signers, addrs, k, executable_at=None, deadline=None, nonce=None, hw=None):
        ex = (self.now() + int(self.view("rotationDelay")) + 5) if executable_at is None else executable_at
        ha, hr, ca, cr = self.hw() if hw is None else hw
        ph = payload_rotate(addrs, k, ex, ha, hr, ca, cr)
        dl, nc, sg = self.auth(signers, K["Rotate"], ph, deadline, nonce)
        r = self.call_tx(relayer, "rotateSigned", [(list(addrs), k, ex, ha, hr, ca, cr, dl, nc), sg])
        r["rotation_payload"] = ph
        return r

    def cancel_rotation(self, relayer, signers, rotation_payload, deadline=None, nonce=None):
        dl, nc, sg = self.auth(signers, K["CancelRotation"], payload_cancel_rotation(rotation_payload), deadline, nonce)
        return self.call_tx(relayer, "cancelRotationSigned", [dl, nc, sg])

    def execute_rotation(self, acct):
        return self.call_tx(acct, "executeRotation", [])

    def suspend(self, relayer, signers, x, replacement=None, deadline=None, nonce=None, hw=None):
        rep = replacement or ZERO
        ha, hr, ca, cr = self.hw() if hw is None else hw
        dl, nc, sg = self.auth(signers, K["Suspend"], payload_suspend(x, rep, ha, hr, ca, cr), deadline, nonce)
        return self.call_tx(relayer, "suspendSigned", [(x, rep, ha, hr, ca, cr, dl, nc), sg])

    def withdraw(self, acct, digest):
        return self.call_tx(acct, "withdraw", [digest])

    def propose(self, acct, kind, payload=b"", deadline=None, nonce=None):
        return self.call_tx(acct, "propose", [kind, payload, deadline or self.now() + 3600,
                                              secrets.randbits(64) if nonce is None else nonce])

    def flag(self, acct, rid, reason=b"suspect"):
        return self.call_tx(acct, "flagSuspect", [rid, reason32(reason)])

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
