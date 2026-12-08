"""Client for ModelRegistryV6 (anvil / PureChain), reusing the v2 transport (chain_v2.ChainV2).

V6 actions: registerSigned (release, active at once), revokeSigned, assignTrackSigned (GROUP name), rotateSigned
(immediate; signs the closing epoch's exact counters and digest chains), withdraw (relay stop only). Freshness traffic
is a plain 0-value transaction (`plain_tx`).
Keys: anvil = fresh random keys per run; PureChain = FRESH v6 test keys generated once into chain/.secrets/v6_keys.json
(gas-free chain), never printed, never written to any output.
"""
import json
import time
from pathlib import Path

from eth_abi import encode
from eth_utils import keccak

from chain_v2 import AnvilNode, ChainV2, _sorted, free_port  # noqa: F401

HERE = Path(__file__).resolve().parent
ARTIFACT_V6 = HERE / "ModelRegistryV6.json"
DEPLOYMENTS = HERE / "deployments"
V6_KEYS = HERE / ".secrets" / "v6_keys.json"
K = {"Release": 1, "Revoke": 2, "Assign": 3, "Rotate": 4}
GAS_V6 = {"deploy": 6_000_000, "registerSigned": 900_000, "revokeSigned": 700_000, "rotateSigned": 1_600_000,
          "withdraw": 100_000}
CODES_V6 = {0: "OK", 1: "NO_ACTIVE", 2: "MISMATCH", 3: "EXPIRED", 4: "REVOKED", 5: "NOT_ACTIVE"}
DOMAIN_TH = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
ACTION_TH = keccak(text="Action(uint8 kind,bytes32 payloadHash,uint64 epoch,uint64 deadline,uint256 nonce)")
OWN_TAG = b"p4-own-track".ljust(32, b"\0")
GROUP_TAG = b"p4-group-track".ljust(32, b"\0")


def own_track(gw):
    return keccak(OWN_TAG + bytes(gw))


def group_name(name):
    return name if isinstance(name, (bytes, bytearray)) and len(name) == 32 else keccak(text=str(name))


def group_track(name32):
    return keccak(GROUP_TAG + bytes(name32))


def domain_separator(chain_id, address):
    return keccak(encode(["bytes32", "bytes32", "bytes32", "uint256", "address"],
                         [DOMAIN_TH, keccak(text="ModelRegistry"), keccak(text="6"), int(chain_id), address]))


def action_digest(chain_id, address, kind, payload_hash, epoch, deadline, nonce):
    s = keccak(encode(["bytes32", "uint8", "bytes32", "uint64", "uint64", "uint256"],
                      [ACTION_TH, kind, payload_hash, epoch, deadline, nonce]))
    return keccak(b"\x19\x01" + domain_separator(chain_id, address) + s)


def payload_release(track, version, mh, expires_at):
    return keccak(encode(["bytes32", "uint64", "bytes32", "uint64"], [track, version, mh, expires_at]))


def payload_revoke(mh, reason):
    return keccak(encode(["bytes32", "bytes32"], [mh, reason]))


def payload_assign(group, gateways):
    return keccak(encode(["bytes32", "bytes32"], [group, keccak(b"".join(bytes(g) for g in gateways))]))


def payload_rotate(addrs, k, hw_a, hw_r, c_a, c_r):
    return keccak(encode(["address[]", "uint8", "uint64", "uint64", "bytes32", "bytes32"],
                         [list(addrs), k, hw_a, hw_r, c_a, c_r]))


def reason32(r):
    return (r if isinstance(r, bytes) else r.encode()).ljust(32, b"\0")[:32]


def v6_keys(n_approvers=3, n_extra=4):
    """Fresh v6 test keys for the gas-free PureChain (deployer, relayer, approvers, extra), created once."""
    from eth_account import Account
    if not V6_KEYS.exists():
        V6_KEYS.parent.mkdir(exist_ok=True)
        ks = [Account.create().key.hex() for _ in range(2 + n_approvers + n_extra)]
        V6_KEYS.write_text(json.dumps({"note": "v6 test keys (gas-free PureChain); never print", "keys": ks}))
    ks = [Account.from_key(k) for k in json.loads(V6_KEYS.read_text())["keys"]]
    return ks[0], ks[1], ks[2:2 + n_approvers], ks[2 + n_approvers:]


class ChainV6(ChainV2):
    def __init__(self, backend, n_approvers=3, n_extra=3, url=None, v6keys=False):
        if v6keys and backend == "purechain":            # never touch the v1-v5 PureChain key files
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
            self.deployer, self.relayer, self.approvers, self.extra = v6_keys(n_approvers, max(4, n_extra))
            self.outsider = self.extra[0]
            self._use_artifact(ARTIFACT_V6)
            return
        super().__init__(backend, n_approvers, n_extra, url)
        self._use_artifact(ARTIFACT_V6)

    def plain_tx(self, acct, label="heartbeat"):
        return self.tx(acct, {"to": acct.address, "value": 0, "gas": 21_000, "data": b""}, label)


class RegistryV6:
    def __init__(self, chain, address=None):
        self.ch = chain
        self.c = chain.w3.eth.contract(address=address, abi=chain.abi) if address else None
        self._next = {}

    @property
    def address(self):
        return self.c.address

    def deploy(self, approvers, k, withdraw_window=86_400, withdraw_budget=5, record=False, label=""):
        ch = self.ch
        addrs = [a if isinstance(a, str) else a.address for a in approvers]
        args = (addrs, k, withdraw_window, withdraw_budget)
        data = ch.c0.constructor(*args).build_transaction(
            {"from": ch.deployer.address, "gas": GAS_V6["deploy"], "gasPrice": 0, "nonce": 0,
             "chainId": ch.chain_id})["data"]
        rec = ch.tx(ch.deployer, {"data": data, "gas": GAS_V6["deploy"]}, "deploy")
        assert rec["ok"], f"deploy failed: {rec['revert']}"
        self.c = ch.w3.eth.contract(address=rec["contract"], abi=ch.abi)
        self.params = dict(zip(("approvers", "k", "withdraw_window_s", "withdraw_budget"), args))
        if record and ch.backend in ("purechain", "besu"):
            DEPLOYMENTS.mkdir(exist_ok=True)
            art = json.loads(ARTIFACT_V6.read_text())
            onchain = "0x" + keccak(bytes(ch.w3.eth.get_code(rec["contract"]))).hex()
            (DEPLOYMENTS / f"v6_{ch.backend}_{int(time.time())}.json").write_text(json.dumps({
                "contract": "ModelRegistryV6", "backend": ch.backend, "chain_id": ch.chain_id,
                "address": rec["contract"], "tx": rec["hash"], "block": rec["block"], "gas": rec["gas"],
                **self.params, "deployer": ch.deployer.address, "label": label,
                "artifact_source_sha256": art["source_sha256"], "runtime_code_keccak": art["runtime_code_keccak"],
                "onchain_runtime_code_keccak": onchain, "keccak_equal": onchain == art["runtime_code_keccak"],
                "deployed_at": time.strftime("%Y-%m-%d %H:%M:%S")}, indent=1))
        return rec

    def call_tx(self, acct, fn, args, gas=None, label=None):
        data = self.c.encode_abi(fn, args=args)
        rec = self.ch.tx(acct, {"to": self.c.address, "data": data, "gas": gas or GAS_V6.get(fn, 900_000)},
                         label or fn)
        cls = {"revokeSigned": "R"}.get(fn, "A" if fn in ("registerSigned", "assignTrackSigned", "rotateSigned")
                                         else None)
        if rec["ok"] and cls and getattr(self, "_last_nonce", None) is not None:
            self._next = {**self._next, cls: int(self._last_nonce) + 1}
        if rec["ok"] and fn == "rotateSigned":
            self._next = {}
        return rec

    def view(self, fn, *args):
        return getattr(self.c.functions, fn)(*args).call()

    @staticmethod
    def ev(rec, name, key=None):
        for n, a in rec.get("events", []):
            if n == name:
                return a if key is None else a[key]
        return None

    def now(self):
        return max(int(time.time()), self.ch.now())

    def seq(self, kind):
        cls = "R" if kind == K["Revoke"] else "A"
        v = int(self.view("revSeq" if cls == "R" else "actionSeq")) + 1
        return max(v, self._next.get(cls, 0))

    def digest(self, kind, ph, epoch=None, deadline=None, nonce=None):
        epoch = self.view("epoch") if epoch is None else epoch
        return action_digest(self.ch.chain_id, self.c.address, kind, ph, epoch, deadline, nonce)

    def auth(self, signers, kind, ph, deadline=None, nonce=None, epoch=None):
        nonce = self.seq(kind) if nonce is None else nonce
        self._last_nonce = nonce
        deadline = (self.now() + 3600) if deadline is None else deadline
        d = self.digest(kind, ph, epoch, deadline, nonce)
        return deadline, nonce, [bytes(a.unsafe_sign_hash(d).signature) for a in _sorted(signers)]

    # ------------------------------------------------------------------ actions
    def register(self, relayer, signers, subject, version, mh, expires_at, own=False, deadline=None, nonce=None,
                 epoch=None, sigs=None):
        """subject = gateway id (own=True) or group name (own=False); the contract derives the track."""
        subject = bytes(subject) if own else group_name(subject)
        track = own_track(subject) if own else group_track(subject)
        dl, nc, sg = self.auth(signers, K["Release"], payload_release(track, version, mh, expires_at), deadline,
                               nonce, epoch)
        q = (subject, version, mh, expires_at, dl, nc)
        return self.call_tx(relayer, "registerSigned", [q, bool(own), sigs if sigs is not None else sg])

    def register_own(self, relayer, signers, gw, version, mh, expires_at, **kw):
        return self.register(relayer, signers, gw, version, mh, expires_at, own=True, **kw)

    def register_group(self, relayer, signers, name, version, mh, expires_at, **kw):
        return self.register(relayer, signers, name, version, mh, expires_at, own=False, **kw)

    def revoke_bundle(self, signers, mh, reason=b"revoked", deadline=None, nonce=None):
        r = reason32(reason)
        dl, nc, sg = self.auth(signers, K["Revoke"], payload_revoke(mh, r), deadline, nonce)
        return {"mh": mh, "reason": r, "deadline": dl, "nonce": nc, "sigs": sg, "epoch": self.view("epoch")}

    def relay_revoke(self, relayer, b):
        return self.call_tx(relayer, "revokeSigned", [b["mh"], b["reason"], b["deadline"], b["nonce"], b["sigs"]])

    def revoke(self, relayer, signers, mh, reason=b"revoked", deadline=None, nonce=None):
        return self.relay_revoke(relayer, self.revoke_bundle(signers, mh, reason, deadline, nonce))

    def assign(self, relayer, signers, group, gws, deadline=None, nonce=None):
        gws = [bytes(g) for g in gws]
        g = group_name(group)
        dl, nc, sg = self.auth(signers, K["Assign"], payload_assign(g, gws), deadline, nonce)
        return self.call_tx(relayer, "assignTrackSigned", [g, gws, dl, nc, sg], gas=450_000 + 95_000 * len(gws))

    def hw(self):
        return (int(self.view("actionSeq")), int(self.view("revSeq")), bytes(self.view("chainA")),
                bytes(self.view("chainR")))

    def rotate(self, relayer, signers, addrs, k, deadline=None, nonce=None, hw=None):
        ha, hr, ca, cr = self.hw() if hw is None else hw
        ph = payload_rotate(addrs, k, ha, hr, ca, cr)
        dl, nc, sg = self.auth(signers, K["Rotate"], ph, deadline, nonce)
        r = self.call_tx(relayer, "rotateSigned", [(list(addrs), k, ha, hr, ca, cr, dl, nc), sg])
        r["rotation_payload"] = ph
        return r

    def withdraw(self, acct, digest):
        return self.call_tx(acct, "withdraw", [digest])

    # ------------------------------------------------------------------ views
    def verify(self, gw, mh, now_ts, group_mode=False):
        v = self.view("verify", gw, mh, int(now_ts), bool(group_mode))
        return dict(zip(("code", "track", "id", "version", "expires_at", "active_id", "active_manifest", "epoch"), v))
