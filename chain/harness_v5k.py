"""v5 harness, desktop: Part K (the reader as trust boundary: forged storage on anvil = colluding sealers; synthetic
clique chains; property-based fuzzing) and Part X (k-signed revocations over any channel, at gateway level).

  ANVIL=<anvil> python harness_v5k.py --part K|F|X
Every cell is pre-registered in runs/v5/EXPECTED_V5.json; result files runs/v5/harness_v5_<part>.json.
"""
import argparse
import base64
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import numpy as np  # noqa: E402
from eth_account import Account  # noqa: E402
from eth_utils import keccak  # noqa: E402

import harness_v5_common as H  # noqa: E402
import lightclient_v5 as LC  # noqa: E402
from attacks_v5 import ForgerV5, sign_action  # noqa: E402
from chain_v5 import K, AnvilNode, ChainV5, RegistryV5, payload_cancel_rotation, payload_release  # noqa: E402
from manifest import gateway_key, manifest_hash  # noqa: E402

TTL = 7 * 86400
SYNTH_SEEDS = [101, 102, 103, 104, 105]


def now(ch):
    return max(int(time.time()), ch.now())


def mh(i):
    return manifest_hash({"k5": i})


class Env:
    def __init__(self, rotation_delay=4):
        self.node = AnvilNode()
        self.ch = ChainV5("anvil", n_approvers=4, url=self.node.url)
        self.R = RegistryV5(self.ch)
        self.R.deploy(self.ch.approvers[:3], 2, 600, rotation_delay, 86400, 3, 86400, 86400, 10)
        self.A = sorted(self.ch.approvers[:3], key=lambda a: int(a.address, 16))
        self.F = ForgerV5(self.ch.w3, self.R.address)
        self.anchor = H.anchor_for_anvil(self.ch, self.R, self.ch.approvers[:3])

    def reader(self, **kw):
        kw.setdefault("future_tolerance_s", 7 * 86400)
        return LC.ProofReaderV5(self.anchor, self.node.url, mode="dev", confirmations=0, **kw)

    def close(self):
        self.node.stop()


def outcome(rd, gw, m):
    try:
        r = rd.verify(gw, m)
        return {0: "accepted", 3: "accepted_expired", 8: "accepted_suspect", 4: "revoked"}.get(r["code"],
                                                                                              f"code{r['code']}"), None
    except LC.ReadError as ex:
        return "refused", ex.code + (":" + ex.detail.split(":")[0] if "EQUIVOCATION" in ex.detail else "")


# ============================================================================ Part K
def part_k(rows):
    E = Env()
    ch, R, A, F = E.ch, E.R, E.A, E.F

    def k01():
        gw = gateway_key("k01")
        assert R.register(ch.relayer, A[:2], gw, 1, mh(1), now(ch) + TTL)["ok"]
        rd = E.reader()
        assert rd.verify(gw, mh(1))["code"] == 0
        F.release(90, gw, mh(2), 2, now(ch) + TTL, words=[], nonce=2)
        F.activate(gw, 90, mh(2))
        F.mine()
        o, c = outcome(rd, gw, mh(2))
        rows.add("K01_unsigned_active_record", o, c, contract_verify=R.verify(gw, mh(2), now(ch))["code"])
        dl = now(ch) + 3600
        F.release(91, gw, mh(3), 3, now(ch) + TTL, words=sign_action(A[:1], ch.chain_id, R.address, 1,
                                                                     payload_release(gw, 3, mh(3), now(ch) + TTL,
                                                                                     True), 0, dl, 2), nonce=2,
                  deadline=dl)
        F.activate(gw, 91, mh(3))
        F.mine()
        o, c = outcome(rd, gw, mh(3))
        rows.add("K02_one_key_record", o, c)
    H.cell(rows, "K01_unsigned_active_record", k01)

    def k03():
        gw = gateway_key("k03")
        rd = E.reader()
        assert R.register(ch.relayer, A[:2], gw, 1, mh(4), now(ch) + TTL)["ok"]
        assert rd.verify(gw, mh(4))["code"] == 0
        n = R.seq(K["Release"])
        exp, dl = now(ch) + TTL, now(ch) + 3600
        ph = payload_release(gw, 2, mh(5), exp, True)
        d = LC.action_digest(ch.chain_id, R.address, K["Release"], ph, 0, dl, n)
        assert R.withdraw(A[0], d)["ok"]
        F.release(80, gw, mh(5), 2, exp, words=sign_action([A[0], A[2]], ch.chain_id, R.address, 1, ph, 0, dl, n),
                  deadline=dl, nonce=n)
        F.activate(gw, 80, mh(5))
        F.mine()
        o, c = outcome(rd, gw, mh(5))
        rows.add("K03_withdrawn_signature_proven", o, c)
        F.hide_withdrawal(A[0].address, d)
        F.mine()
        rd4 = E.reader()
        w = A[0].unsafe_sign_hash(keccak(LC.WITHDRAW_TAG + ch.chain_id.to_bytes(32, "big") +
                                         bytes.fromhex(R.address[2:]) + d)).signature
        rd4.accept_external({"type": "withdrawal", "signer": A[0].address, "digest": d.hex(), "sig": bytes(w).hex()})
        o, c = outcome(rd4, gw, mh(5))
        rows.add("K04_withdrawn_hidden_external_withdrawal", o, c)
        o, c = outcome(E.reader(), gw, mh(5))
        rows.add("K05_withdrawn_hidden_no_channel", o, c)
    H.cell(rows, "K03_withdrawn_signature_proven", k03)

    def k06():
        gw = gateway_key("k06")
        rd = E.reader()
        assert R.register(ch.relayer, A[:2], gw, 1, mh(6), now(ch) + TTL)["ok"]
        assert rd.verify(gw, mh(6))["code"] == 0
        n = R.seq(K["Release"])
        exp, dl = now(ch) + TTL, now(ch) - 100
        ph = payload_release(gw, 2, mh(7), exp, True)
        F.release(81, gw, mh(7), 2, exp, words=sign_action(A[:2], ch.chain_id, R.address, 1, ph, 0, dl, n),
                  deadline=dl, nonce=n, recorded=now(ch))
        F.activate(gw, 81, mh(7))
        F.mine()
        o, c = outcome(rd, gw, mh(7))
        rows.add("K06_expired_signature", o, c)
        dl = now(ch) + 3600
        ph = payload_release(gw, 3, mh(8), exp, True)
        F.release(82, gw, mh(8), 3, exp, words=sign_action(A[:2], ch.chain_id, R.address, 1, ph, 0, dl, n),
                  deadline=dl, nonce=n, recorded=now(ch) - 3600)
        F.activate(gw, 82, mh(8))
        F.mine()
        o, c = outcome(rd, gw, mh(8))
        rows.add("K07_backdated_new_record", o, c)
    H.cell(rows, "K06_expired_signature", k06)

    def k11():
        g = gateway_key("k11")
        tA, tB = gateway_key("k11-trackA"), gateway_key("k11-trackB")
        assert R.register(ch.relayer, A[:2], tA, 1, mh(10), now(ch) + TTL)["ok"]
        assert R.register(ch.relayer, A[:2], tB, 2, mh(11), now(ch) + TTL)["ok"]
        r1 = R.assign(ch.relayer, A[:2], tA, [g])
        aid1 = R.ev(r1, "TrackAssigned", "assignmentId")
        rd = E.reader()
        assert rd.verify(g, mh(10))["code"] == 0
        assert R.assign(ch.relayer, A[:2], tB, [g])["ok"]
        assert rd.verify(g, mh(11))["code"] == 0
        L = F.L
        src, dst = L.mslot("assignments", aid1), L.mslot("assignments", 777)
        for f in ("track", "gateways"):
            F.put(dst + L.asg[f][0], F.get(src + L.asg[f][0]))
        F.put(L.arr(dst + L.asg["gateways"][0], 0), F.get(L.arr(src + L.asg["gateways"][0], 0)))
        F.copy_auth(src + L.asg["auth"][0], dst + L.asg["auth"][0])
        F.track_of(g, tA, 777)
        F.mine()
        o, c = outcome(rd, g, mh(10))
        rows.add("K11_assignment_rollback_old_signed_record", o, c)
        F.track_of(g, b"\0" * 32, 0)
        F.mine()
        o, c = outcome(rd, g, mh(10))
        rows.add("K12_trackof_reset_after_assignment", o, c)
        F.track_of(g, tB, int(R.view("assignmentOf", g)) or 2)
        F.mine()
    H.cell(rows, "K11_assignment_rollback_old_signed_record", k11)

    def k19():
        gw = gateway_key("k19")
        rd = E.reader()
        assert R.register(ch.relayer, A[:2], gw, 1, mh(19), now(ch) + TTL)["ok"]
        assert rd.verify(gw, mh(19))["code"] == 0
        rid = int(R.view("activeRelease", gw))
        L = F.L
        base = L.mslot("releases", rid) + L.rel["rel"][0]
        n = F.get(base + L.auth["nonce"][0])
        ep = 0
        exp, dl = now(ch) + TTL, now(ch) + 3600
        ph = payload_release(gw, 2, mh(20), exp, True)
        F.release(83, gw, mh(20), 2, exp, words=sign_action(A[:2], ch.chain_id, R.address, 1, ph, ep, dl, n),
                  deadline=dl, nonce=n)
        F.activate(gw, 83, mh(20))
        F.mine()
        o, c = outcome(rd, gw, mh(20))
        rows.add("K19_equivocation_same_counter", o, c, evidence=len(rd.evidence))
    H.cell(rows, "K19_equivocation_same_counter", k19)

    def k13():
        E2 = Env(rotation_delay=4)
        try:
            ch2, R2, A2, F2 = E2.ch, E2.R, E2.A, E2.F
            gw = gateway_key("k13")
            assert R2.register(ch2.relayer, A2[:2], gw, 1, mh(30), now(ch2) + TTL)["ok"]
            rd = E2.reader()
            assert rd.verify(gw, mh(30))["code"] == 0
            new = [a.address for a in ch2.approvers[1:4]]
            ex, dl = now(ch2) + 3600, now(ch2) + 7200
            hwv = R2.hw()
            rr = R2.rotate(ch2.relayer, A2[:2], new, 2, executable_at=ex, deadline=dl)
            assert rr["ok"]
            rp = rr["rotation_payload"]
            F2.set_epoch(1)
            F2.mine()
            o, c = outcome(rd, gw, mh(30))
            rows.add("K13_pending_rotation_adopted_early", o, c)
            F2.set_epoch(0)
            F2.mine()
            assert R2.cancel_rotation(ch2.relayer, A2[:2], rp)["ok"]
            ch2.time_travel(ex + 10)
            words = sign_action(A2[:2], ch2.chain_id, R2.address, K["Rotate"], rp, 0, dl, hwv[0] + 1)
            F2.approver_set(1, new, 2, words=words, executable_at=ex, hw_a=hwv[0], hw_r=hwv[1], chain_a=hwv[2],
                            chain_r=hwv[3], deadline=dl)
            F2.mine()
            o, c = outcome(E2.reader(), gw, mh(30))
            rows.add("K14_cancelled_rotation_resurrected_proven", o, c)
            F2.hide_rotation_cancel(rp)
            F2.mine()
            rd15 = E2.reader()
            cb = R2.bundle(A2[:2], K["CancelRotation"], payload_cancel_rotation(rp), epoch=0, nonce=hwv[0] + 2)
            rd15.accept_external({"type": "rotation_cancel", "rotation_payload": "0x" + rp.hex(), "epoch": 0,
                                  "deadline": cb["deadline"], "nonce": cb["nonce"],
                                  "sigs": [x.hex() for x in cb["sigs"]]})
            o, c = outcome(rd15, gw, mh(30))
            rows.add("K15_cancelled_rotation_hidden_external_cancel", o, c)
            o, c = outcome(E2.reader(), gw, mh(30))
            rows.add("K16_cancelled_rotation_hidden_no_channel", o, c)
            F2.approver_set(1, new[:2], 2, words=words, executable_at=ex, hw_a=hwv[0], hw_r=hwv[1], chain_a=hwv[2],
                            chain_r=hwv[3], deadline=dl)
            F2.mine()
            o, c = outcome(E2.reader(), gw, mh(30))
            rows.add("K17_set_record_k_equals_n", o, c)
        finally:
            E2.close()
    H.cell(rows, "K13_pending_rotation_adopted_early", k13)

    def k18():
        E3 = Env(rotation_delay=3)
        try:
            ch3, R3, A3 = E3.ch, E3.R, E3.A
            gw = gateway_key("k18")
            assert R3.register(ch3.relayer, A3[:2], gw, 1, mh(40), now(ch3) + TTL)["ok"]
            rd = E3.reader()
            assert rd.verify(gw, mh(40))["code"] == 0
            new = [a.address for a in ch3.approvers[1:4]]
            ex = now(ch3) + 4
            assert R3.rotate(ch3.relayer, A3[:2], new, 2, executable_at=ex)["ok"]
            ch3.time_travel(ex + 1)
            assert R3.execute_rotation(ch3.relayer)["ok"]
            o, c = outcome(E3.reader(), gw, mh(40))
            rows.add("K10_old_epoch_release_valid_fresh_gateway", o, c)
            B = sorted(ch3.approvers[1:4], key=lambda a: int(a.address, 16))[:2]
            assert R3.register(ch3.relayer, B, gw, 2, mh(41), now(ch3) + TTL)["ok"]
            o, c = outcome(rd, gw, mh(41))
            rows.add("K18_legit_rotation_followed", o, c)
            # rotated-out key (outside the new set) + one current key back-date a release to epoch 0
            x = [a for a in A3 if a.address not in new][0]
            b = B[0]
            F3 = E3.F
            hw = int(F3.L.field(F3.get(F3.L.mslot("approverSets", 1) + F3.L.set["executableAt"][0]),
                                F3.L.set["hwAction"][1], 8))
            exp, dl = now(ch3) + TTL, now(ch3) + 3600
            for nonce, cellname in ((hw + 1, "K08_rotated_out_set_new_counter"),
                                    (hw, "K09_rotated_out_set_reused_counter")):
                ph = payload_release(gw, 9, mh(42), exp, True)
                F3.release(60 + nonce, gw, mh(42), 9, exp, words=sign_action([x, b], ch3.chain_id, R3.address, 1, ph,
                                                                             0, dl, nonce), deadline=dl, nonce=nonce)
                F3.activate(gw, 60 + nonce, mh(42))
                F3.mine()
                o, c = outcome(E3.reader(), gw, mh(42))
                rows.add(cellname, o, c)
        finally:
            E3.close()
    H.cell(rows, "K18_legit_rotation_followed", k18)

    def k20():
        a = dict(E.anchor)
        a["sigs"] = a["sigs"][:1]
        try:
            LC.ProofReaderV5(a, E.node.url, mode="dev")
            o, c = "accepted", None
        except LC.ReadError as ex:
            o, c = "refused", ex.code
        rows.add("K20_anchor_k_minus_1_signatures", o, c)
        body = dict(E.anchor["body"])
        body["approvers"] = body["approvers"][:2]
        a2 = LC.make_anchor(body, E.ch.approvers[:2])
        try:
            LC.ProofReaderV5(a2, E.node.url, mode="dev")
            o, c = "accepted", None
        except LC.ReadError as ex:
            o, c = "refused", ex.code
        rows.add("K21_anchor_k_equals_n", o, c)
    H.cell(rows, "K20_anchor_k_minus_1_signatures", k20)
    E.close()

    # ------------------------------------------------ synthetic clique chains (full seal-checking reader)
    from attacks_v4 import FakeRpc, clique_chain, seal_block
    art = json.loads((HERE / "ModelRegistryV5.json").read_text())

    def synth(seed):
        S = sorted([Account.from_key(keccak(f"p4v5-sealer-{seed}-{i}".encode())) for i in range(4)],
                   key=lambda a: int(a.address, 16))
        appr = [Account.from_key(keccak(f"p4v5-appr-{seed}-{i}".encode())) for i in range(3)]
        return S, appr

    def anchor_synth(S, appr, ckpt):
        body = {"schema": "p4-trust-anchor/5", "backend": "ledger", "chain_id": 77, "registry": "0x" + "11" * 20,
                "code_keccak": art["runtime_code_keccak"], "sealers": [a.address for a in S],
                "approvers": [a.address for a in appr], "k": 2,
                "checkpoint": {"number": int(ckpt["number"], 16), "hash": ckpt["hash"],
                               "timestamp": int(ckpt["timestamp"], 16)}, "issued_at": 0}
        return LC.make_anchor(body, appr[:2])

    old = LC.EPOCH_LEN
    LC.EPOCH_LEN = 100
    try:
        res = {"K22": [], "K23": [], "K24": []}
        for seed in SYNTH_SEEDS:
            S, appr = synth(seed)
            t0 = int(time.time()) - 1000
            chain = clique_chain(S, 400, t0, epoch_len=100)
            rd = LC.ProofReaderV5(anchor_synth(S, appr, chain[10]), "http://127.0.0.1:1", mode="clique",
                                  confirmations=2, max_catchup=100)
            rd.rpc = FakeRpc(chain)
            try:
                T = rd.sync()
                o = "linked" if T.number == 397 and rd.resyncs == 1 else f"T={T.number}"
                c = None
            except LC.ReadError as ex:
                o, c = "refused", ex.code
            res["K22"].append(o)
            rows.rep("K22_long_gap_linked_to_checkpoint", seed, o, c, headers=rd.headers_linked)
            other = clique_chain(S, 400, t0 + 1, epoch_len=100)       # same sealers, different history
            rd2 = LC.ProofReaderV5(anchor_synth(S, appr, chain[10]), "http://127.0.0.1:1", mode="clique",
                                   confirmations=2, max_catchup=100)
            rd2.rpc = FakeRpc(other)
            try:
                rd2.sync()
                o, c = "accepted", None
            except LC.ReadError as ex:
                o, c = "refused", ex.code
            res["K23"].append((o, c))
            rows.rep("K23_head_not_descending_from_checkpoint", seed, o, c)
            bad = list(chain[:200])
            S2 = sorted(S[:3] + [Account.from_key(keccak(f"intruder-{seed}".encode()))], key=lambda a: int(a.address, 16))
            bad.append(seal_block(S, bytes.fromhex(bad[-1]["hash"][2:]), 200, S[200 % 4], keccak(b"x"), t0 + 200, S2))
            for n in range(201, 400):
                bad.append(seal_block(S, bytes.fromhex(bad[-1]["hash"][2:]), n, S[n % 4], keccak(str(n).encode()),
                                      t0 + n, S if n % 100 == 0 else None))
            rd3 = LC.ProofReaderV5(anchor_synth(S, appr, chain[10]), "http://127.0.0.1:1", mode="clique",
                                   confirmations=2, max_catchup=100)
            rd3.rpc = FakeRpc(bad)
            try:
                rd3.sync()
                o, c = "accepted", None
            except LC.ReadError as ex:
                o, c = "refused", ex.code
            res["K24"].append((o, c))
            rows.rep("K24_gap_epoch_header_other_sealer_set", seed, o, c)
        rows.add("K22_long_gap_linked_to_checkpoint", "linked" if all(x == "linked" for x in res["K22"]) else "mixed",
                 k_of_n=[sum(x == "linked" for x in res["K22"]), len(SYNTH_SEEDS)])
        rows.add("K23_head_not_descending_from_checkpoint", "refused",
                 k_of_n=[sum(o == "refused" and c == "FORK" for o, c in res["K23"]), len(SYNTH_SEEDS)])
        rows.add("K24_gap_epoch_header_other_sealer_set", "refused",
                 k_of_n=[sum(o == "refused" and c == "SIGNER_SET_CHANGED" for o, c in res["K24"]), len(SYNTH_SEEDS)])
    finally:
        LC.EPOCH_LEN = old


# ============================================================================ Part F (fuzzing)
FUZZ_SEEDS = [5, 6]


def part_f(rows, cases):
    for s in FUZZ_SEEDS:
        out = H.RUNS / f"fuzz_reader_v5_seed{s}.json"
        p = subprocess.run([sys.executable, str(HERE / "fuzz_reader_v5.py"), "--cases", str(cases), "--seed", str(s),
                            "--out", str(out)], capture_output=True, cwd=str(HERE), timeout=7200)
        if not out.exists():
            rows.add(f"KF_seed{s}_no_violation", "error", "no output", error=p.stderr.decode()[-1500:])
            continue
        d = json.loads(out.read_text())
        rows.add(f"KF_seed{s}_no_violation", "none" if d["n_violations"] == 0 else "violations",
                 value=d["n_violations"], cases=d["cases"], answers=d["answers"], ok_answers=d["ok_answers"],
                 rejected=d["rejected"], revoked=d["revoked_answers"], reject_codes=d["reject_codes"],
                 seconds=d["seconds"])
        rows.add(f"KF_seed{s}_honest_equals_contract", "equal" if not d["p4_mismatches"] else "differs",
                 value=len(d["p4_mismatches"]))


# ============================================================================ Part X (any channel, gateway level)
def https_feed(tmp, payload_box):
    """A local HTTPS server returning the JSON list in payload_box[0] (self-signed; the gateway pins its CA)."""
    import datetime
    import http.server
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "p4v5-feed")])
    now_ = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(1).not_valid_before(now_ - datetime.timedelta(days=1))
            .not_valid_after(now_ + datetime.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(k, hashes.SHA256()))
    cp, kp = Path(tmp) / "feed.crt", Path(tmp) / "feed.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))

    class Hd(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):
            b = json.dumps(payload_box[0]).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Hd)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cp), str(kp))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"https://127.0.0.1:{srv.server_address[1]}/feed.json", str(cp)


def part_x(rows, work):
    import channel_v5 as C
    import formats_v5 as F
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)            # freeze 8: the work dir was never created (harness defect)
    E = Env()
    ch, R, A = E.ch, E.R, E.A
    feed_box = [[]]
    srv, feed_url, feed_ca = https_feed(work, feed_box)
    kits, sinks, clients = {}, {}, {}
    names = None
    try:
        ports = {"g1": 48101, "g2": 48102, "g3": 48103}
        gports = {"g1": 48201, "g2": 48202, "g3": 48203}
        mhs = {}
        for g in ("g1", "g2", "g3"):
            kit = H.GatewayKit(work / g, f"x5-{g}")
            b, m = kit.bundle(work / g / "bundle", policy={"on_failure": "bounded", "registry_interval_s": 1.0,
                                                           "local_interval_s": 1.0})
            assert R.register(ch.relayer, A[:2], gateway_key(kit.gw), 1, m, now(ch) + TTL)["ok"]
            mhs[g] = m
            (work / g / "anchor.json").write_text(json.dumps(E.anchor))
            sink = C.SinkReceiver(0, {kit.gw: kit.pub}, host="127.0.0.1")
            names = [r["name"] for r in json.loads((b / "feature_schema.json").read_text())["raw_features"]]
            ex = kit.PV.extractor_xiiotid(names)
            cfg = {"bundle": str(b), "extractor": ex, "sinks": [["127.0.0.1", sink.port]],
                   "plant_address": ["127.0.0.1", ports[g]], "gossip_port": gports[g],
                   "gossip_peers": [["127.0.0.1", gports["g2"]]] if g == "g1" else [],
                   "revocation_feed": feed_url if g == "g3" else None, "feed_ca": feed_ca if g == "g3" else None,
                   "reader": {"kind": "proof", "anchor": str(work / g / "anchor.json"), "url": E.node.url,
                              "mode": "dev", "confirmations": 0, "future_tolerance_s": 7 * 86400}}
            kit.configure(cfg)
            kit.launch()
            kits[g], sinks[g] = kit, sink
            kit.ex_sha = F.extractor_sha256(ex)
        for g, kit in kits.items():
            assert H.wait_for(lambda: sinks[g].since(0, kit.gw, "load"), 120), kit.stderr_tail()
            clients[g] = C.PlantClient(("127.0.0.1", ports[g]), kit.plant_key)
        X = np.zeros((2, len(names)))

        def state(g):
            h, _ = clients[g].infer(X, kits[g].ex_sha)
            return h["st"], h.get("reason")

        def until_unavail(g, timeout):
            t0 = time.time()
            while time.time() - t0 < timeout:
                st, reason = state(g)
                if st != "ok":
                    return time.time() - t0, reason
                time.sleep(0.1)
            return None, None
        assert all(state(g)[0] == "ok" for g in kits)

        def bundle_msg(signers, m):
            b = R.revoke_bundle(signers, m)                       # signed, never relayed (censored by sealers)
            return {"type": "revocation", "mh": m.hex(), "reason": b["reason"].hex(), "epoch": b["epoch"],
                    "deadline": b["deadline"], "nonce": b["nonce"], "sigs": [s.hex() for s in b["sigs"]]}

        # X05 forged (one approver + one outsider) pushed -> rejected, keeps serving
        forged = bundle_msg([A[0], ch.extra[0]], mhs["g1"])
        h, _ = clients["g1"].call("push", msg=forged)
        time.sleep(1.5)
        rows.add("X05_forged_revocation_pushed", "rejected_serving" if not h.get("accepted") and state("g1")[0] == "ok"
                 else f"accepted={h.get('accepted')}/{state('g1')[0]}", h.get("detail", "")[:40])
        # X04 control: signed revocation exists but reaches no channel; registry hides it
        time.sleep(5)
        rows.add("X04_censored_revocation_no_channel", "serving" if state("g1")[0] == "ok" else "unavailable")
        # X01 push
        msg1 = bundle_msg(A[:2], mhs["g1"])
        t0 = time.time()
        h, _ = clients["g1"].call("push", msg=msg1)
        dt, reason = until_unavail("g1", 10)
        rows.add("X01_censored_revocation_via_push", "unavailable" if dt is not None else "serving", reason,
                 value=None if dt is None else round((time.time() - t0) * 1e3), accepted=h.get("accepted"))
        # X02 gossip: g2 receives g2's revocation via g1 (pushed to g1; g1 forwards to its peer g2)
        msg2 = bundle_msg(A[:2], mhs["g2"])
        t0 = time.time()
        clients["g1"].call("push", msg=msg2)
        dt, reason = until_unavail("g2", 10)
        rows.add("X02_censored_revocation_via_gossip_peer", "unavailable" if dt is not None else "serving", reason,
                 value=None if dt is None else round((time.time() - t0) * 1e3))
        # X03 feed (HTTPS mirror, e.g. the TUF host)
        msg3 = bundle_msg(A[:2], mhs["g3"])
        t0 = time.time()
        feed_box[0] = [msg3]
        dt, reason = until_unavail("g3", 15)
        rows.add("X03_censored_revocation_via_https_feed", "unavailable" if dt is not None else "serving", reason,
                 value=None if dt is None else round((time.time() - t0) * 1e3))
        evs = sinks["g1"].since(0, kits["g1"].gw)
        ok = sinks["g1"].rejected == 0 and any(e["code"] == "REVOKED" for e in evs)
        rows.add("X08_alerts_signed_at_external_sink", "verified" if ok else "missing", value=len(evs),
                 rejected=sinks["g1"].rejected)
        # X06 terminal across a restart (registry still hides the revocation)
        kits["g1"].stop()
        clients["g1"].close()
        t0 = time.time()
        kits["g1"].launch()
        ev = H.wait_for(lambda: [e for e in sinks["g1"].since(t0, kits["g1"].gw, "load")], 120)
        code = ev[0]["code"] if ev else None
        rows.add("X06_revocation_terminal_across_restart", "refused" if ev and not ev[0]["ok"] else "served", code)
    finally:
        for g, kit in kits.items():
            kit.stop()
        for s in sinks.values():
            s.close()
        srv.shutdown()
        E.close()
    # X07 TUF backend: the repository withholds a revocation; the signed metadata is pushed
    import http.server
    import socketserver

    import tuf_v5 as T

    class _Q(http.server.SimpleHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass
    repo = T.TufRepoV5(work / "tufrepo")
    qs = socketserver.ThreadingTCPServer(("127.0.0.1", 0), lambda *x, **k: _Q(*x, directory=str(repo.dir), **k))
    qs.daemon_threads = True
    threading.Thread(target=qs.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{qs.server_address[1]}/metadata/"
    kit = H.GatewayKit(work / "t1", "x5-tuf")
    try:
        b, m = kit.bundle(work / "t1" / "bundle", policy={"on_failure": "bounded", "registry_interval_s": 1.0})
        repo.release("tx", 1, m.hex(), int(time.time()) + 86400)
        repo.assign(gateway_key(kit.gw).hex(), "tx")
        (work / "t1" / "anchor.json").write_text(json.dumps(T.make_tuf_anchor(repo.root_bytes(1), url, b"")))
        sink = C.SinkReceiver(0, {kit.gw: kit.pub}, host="127.0.0.1")
        ex = kit.PV.extractor_xiiotid(names)
        kit.configure({"bundle": str(b), "extractor": ex, "sinks": [["127.0.0.1", sink.port]],
                       "plant_address": ["127.0.0.1", 48110],
                       "reader": {"kind": "tuf", "anchor": str(work / "t1" / "anchor.json"), "url": url}})
        kit.launch()
        assert H.wait_for(lambda: sink.since(0, kit.gw, "load"), 120), kit.stderr_tail()
        pc = C.PlantClient(("127.0.0.1", 48110), kit.plant_key)
        es = F.extractor_sha256(ex)
        assert pc.infer(np.zeros((2, len(names))), es)[0]["st"] == "ok"
        t0 = time.time()
        h, _ = pc.call("push", msg={"type": "tuf-revocations", "metadata_b64": base64.b64encode(
            repo.revocation_message(m.hex())).decode()})
        dt = H.wait_for(lambda: pc.infer(np.zeros((2, len(names))), es)[0]["st"] != "ok", 10)
        rows.add("X07_tuf_withheld_revocation_via_push", "unavailable" if dt else "serving",
                 value=round((time.time() - t0) * 1e3), accepted=h.get("accepted"))
        pc.close()
        sink.close()
    finally:
        kit.stop()
        qs.shutdown()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", required=True)
    ap.add_argument("--cases", type=int, default=400)
    ap.add_argument("--work", default=str(H.RUNS / "work"))
    a = ap.parse_args()
    t0, h0 = time.time(), H.host_info()
    rows = H.Rows()
    if a.part == "K":
        part_k(rows)
    elif a.part == "F":
        part_f(rows, a.cases)
    elif a.part == "X":
        part_x(rows, Path(a.work) / f"x_{int(t0)}")
    H.write(f"harness_v5_{a.part}", rows, {"part": a.part}, t0, h0)


if __name__ == "__main__":
    main()
