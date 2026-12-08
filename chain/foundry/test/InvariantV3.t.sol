// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "registry/ModelRegistryV3.sol";

/// Foundry cheatcodes (declared here; no forge-std in this offline project).
interface Vm {
    struct Log { bytes32[] topics; bytes data; address emitter; }
    function warp(uint256) external;
    function prank(address) external;
    function sign(uint256 pk, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 pk) external returns (address);
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
}

/// Stateful multi-actor handler (round-2 R2 M3 / triage A7):
///   - two HONEST approvers (EOAs with keys; they sign with vm.sign) perform legitimate quorum operations on three
///     gateways and one group track: releases (on chain and signed), renewals, staged releases, activations,
///     revocations (on chain with reason, signed with reason), clears, track assignments, a rare emergency suspension
///     of the compromised key; they also leave WITHDRAWN intents behind: proposals they withdrew or cancelled or let
///     expire, and signatures whose nonce they cancelled;
///   - one COMPROMISED approver (an EOA whose key the fuzzer uses) calls every function alone with fuzzed arguments,
///     signs arbitrary bundles, combines its signature with the honest approvers' cancelled signatures, approves the
///     withdrawn / expired proposals and replays used bundles;
///   - time warps (up to 3 days per call) reach proposal expiry, signature deadlines, SUSPECT windows, the flag-budget
///     window and release expiry.
/// After every honest operation the handler snapshots the registry state; after every compromised operation the
/// state must equal the snapshot (single-key invariant, except the SUSPECT flag).
contract Handler {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    ModelRegistryV3 public r;
    uint256[3] internal pk;
    address[3] public A;            // A[0], A[1] honest; A[2] compromised
    bytes32[4] public tracks;       // three gateways' own tracks + one group track
    bytes32[3] public gws;
    bytes32[6] public mhs;

    // ghost state
    bool public violation;
    string public why;
    uint256 public honestOps;
    uint256 public honestOk;
    uint256 public badOps;
    uint256 public deadIntentAttempts;
    uint256[] internal deadActions;
    struct Leaked { bytes32 track; uint64 version; bytes32 mh; uint64 expiresAt; uint64 deadline; uint256 nonce;
                    bytes sig; }
    Leaked[] internal leaked;
    ModelRegistryV3.SignedRelease internal lastUsed;
    bytes[] internal lastUsedSigs;
    bool internal haveUsed;
    ModelRegistryV3.SignedRelease[] internal withheld;
    bytes[] internal withheldSigs;

    // snapshot
    uint256[4] internal sActive;
    uint64[4] internal sMaxV;
    uint64[4] internal sMaxAct;
    bytes32[3] internal sTrackOf;
    uint256 internal sReleaseCount;
    uint8 internal sN;
    uint8 internal sK;
    uint64 internal sEpoch;
    uint64 internal sRot;
    bool[3] internal sIsApprover;
    uint8[] internal sStatus;

    constructor() {
        pk[0] = 0xA11CE; pk[1] = 0xB0B; pk[2] = 0xBAD;
        for (uint256 i = 0; i < 3; i++) A[i] = vm.addr(pk[i]);
        address[] memory ap = new address[](3);
        ap[0] = A[0]; ap[1] = A[1]; ap[2] = A[2];
        r = new ModelRegistryV3(ap, 2, 600, 3600, 86400, 86400, 3);
        for (uint256 i = 0; i < 3; i++) { gws[i] = keccak256(abi.encode("gw", i)); tracks[i] = gws[i]; }
        tracks[3] = keccak256("group");
        for (uint256 i = 0; i < 6; i++) mhs[i] = keccak256(abi.encode("manifest", i));
        _snap();
    }

    // ------------------------------------------------------------------ helpers
    function _fail(string memory s) internal {
        if (!violation) { violation = true; why = s; }
    }

    function _sig(uint256 key, bytes32 d) internal returns (bytes memory) {
        (uint8 v, bytes32 rr, bytes32 ss) = vm.sign(key, d);
        return abi.encodePacked(rr, ss, v);
    }

    function _sorted2(uint256 ka, uint256 kb, bytes32 d) internal returns (bytes[] memory s) {
        s = new bytes[](2);
        (uint256 lo, uint256 hi) = vm.addr(ka) < vm.addr(kb) ? (ka, kb) : (kb, ka);
        s[0] = _sig(lo, d);
        s[1] = _sig(hi, d);
    }

    function _snap() internal {
        for (uint256 i = 0; i < 4; i++) {
            // C3 (monotone floors, also across honest quorum operations): v3-freeze-2 addition
            if (r.maxActivatedVersion(tracks[i]) < sMaxAct[i]) _fail("C3: activation floor decreased");
            if (r.maxVersion(tracks[i]) < sMaxV[i]) _fail("version floor decreased");
            sActive[i] = r.activeRelease(tracks[i]);
            sMaxV[i] = r.maxVersion(tracks[i]);
            sMaxAct[i] = r.maxActivatedVersion(tracks[i]);
        }
        for (uint256 i = 0; i < 3; i++) { sTrackOf[i] = r.trackOf(gws[i]); sIsApprover[i] = r.isApprover(A[i]); }
        sReleaseCount = r.releaseCount();
        sN = r.n(); sK = r.k(); sEpoch = r.epoch(); sRot = r.rotationExecutableAt();
        delete sStatus;
        for (uint256 i = 1; i <= sReleaseCount; i++) {
            (,,,,,, ModelRegistryV3.Status st,) = r.releases(i);
            sStatus.push(uint8(st));
        }
    }

    function _check(string memory op) internal {
        badOps++;
        for (uint256 i = 0; i < 4; i++) {
            if (r.activeRelease(tracks[i]) != sActive[i]) _fail(string.concat(op, ": active release moved"));
            if (r.maxVersion(tracks[i]) != sMaxV[i]) _fail(string.concat(op, ": version floor moved"));
            if (r.maxActivatedVersion(tracks[i]) != sMaxAct[i]) _fail(string.concat(op, ": activation floor moved"));
        }
        for (uint256 i = 0; i < 3; i++) {
            if (r.trackOf(gws[i]) != sTrackOf[i]) _fail(string.concat(op, ": track assignment moved"));
            if (r.isApprover(A[i]) != sIsApprover[i]) _fail(string.concat(op, ": approver set moved"));
        }
        if (r.releaseCount() != sReleaseCount) _fail(string.concat(op, ": release created"));
        if (r.n() != sN || r.k() != sK || r.epoch() != sEpoch || r.rotationExecutableAt() != sRot)
            _fail(string.concat(op, ": governance moved"));
        for (uint256 i = 1; i <= sReleaseCount; i++) {
            (,,,,,, ModelRegistryV3.Status st,) = r.releases(i);
            if (uint8(st) != sStatus[i - 1]) _fail(string.concat(op, ": release status moved"));
        }
    }

    function _quorum(bytes memory call) internal returns (bool ok) {
        honestOps++;
        vm.prank(A[0]);
        (bool s0, bytes memory ret) = address(r).call(call);
        if (!s0) return false;
        uint256 aid = abi.decode(ret, (uint256));
        (,,,,,, bytes32 h) = r.getAction(aid);
        vm.prank(A[1]);
        try r.approve(aid, h) { ok = true; honestOk++; } catch { ok = false; }
    }

    function _bounded(uint256 x, uint256 n) internal pure returns (uint256) { return n == 0 ? 0 : x % n; }

    // ------------------------------------------------------------------ honest quorum operations
    function hRelease(uint8 ts, uint8 ms, uint8 step, uint32 ttl, bool act) external {
        bytes32 t = tracks[ts % 4];
        uint64 v = r.maxVersion(t) + 1 + uint64(step % 3);
        _quorum(abi.encodeCall(r.proposeRelease, (t, v, mhs[ms % 5], uint64(block.timestamp) + 3600 + ttl % 30 days, act)));
        _snap();
    }

    function hSignedRelease(uint8 ts, uint8 ms, uint32 ttl, bool act, uint256 nonce) external {
        honestOps++;
        bytes32 t = tracks[ts % 4];
        ModelRegistryV3.SignedRelease memory q = ModelRegistryV3.SignedRelease(t, r.maxVersion(t) + 1, mhs[ms % 5],
            uint64(block.timestamp) + 3600 + ttl % 30 days, act, uint64(block.timestamp) + 3600, nonce);
        bytes[] memory s = _sorted2(pk[0], pk[1], r.releaseDigest(q, r.epoch()));
        try r.registerSigned(q, s) {
            honestOk++;
            lastUsed = q; delete lastUsedSigs; lastUsedSigs.push(s[0]); lastUsedSigs.push(s[1]); haveUsed = true;
        } catch {}
        _snap();
    }

    function hActivate(uint256 idSeed) external {
        uint256 c = r.releaseCount();
        if (c == 0) return;
        _quorum(abi.encodeCall(r.proposeActivate, (1 + idSeed % c)));
        _snap();
    }

    /// Revocation with C2 check: the event's wasActive must equal "the release verify() answered for was stopped".
    function hRevoke(uint256 idSeed, bool signed) external {
        uint256 c = r.releaseCount();
        if (c == 0) return;
        uint256 id = 1 + idSeed % c;
        (bytes32 t, bytes32 mh,,,,,,) = r.releases(id);
        uint256 activeBefore = r.activeRelease(t);
        vm.recordLogs();
        bool ok = signed ? _signedRevoke(id, t, mh, idSeed ^ 0x5eed)
                         : _quorum(abi.encodeCall(r.proposeRevoke, (id, bytes32("incident"))));
        if (ok) _checkRevokeLogs(t, activeBefore);
        else vm.getRecordedLogs();
        _snap();
    }

    function _signedRevoke(uint256 id, bytes32 t, bytes32 mh, uint256 nonce) internal returns (bool ok) {
        honestOps++;
        uint64 dl = uint64(block.timestamp) + 600;
        bytes[] memory s = _sorted2(pk[0], pk[1], r.revokeDigest(id, t, mh, bytes32("incident"), r.epoch(), dl, nonce));
        try r.revokeSigned(id, bytes32("incident"), dl, nonce, s) { ok = true; honestOk++; } catch {}
    }

    function _checkRevokeLogs(bytes32 t, uint256 activeBefore) internal {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 topic = keccak256("ReleaseRevoked(uint256,bytes32,bytes32,bytes32,bool,uint256,uint256)");
        bool found;
        bool reallyStopped = activeBefore != 0 && r.activeRelease(t) == 0;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics.length > 0 && logs[i].topics[0] == topic) {
                (,, bool wasActive, uint256 stopped,) = abi.decode(logs[i].data, (bytes32, bytes32, bool, uint256, uint256));
                if (wasActive != reallyStopped) _fail("C2: wasActive disagrees with the stopped release");
                if (wasActive && stopped != activeBefore) _fail("C2: wrong stopped id");
                found = true;
            }
        }
        if (!found) _fail("revocation without event");
    }

    function hClear(uint256 idSeed) external {
        uint256 c = r.releaseCount();
        if (c == 0) return;
        _quorum(abi.encodeCall(r.proposeClearSuspect, (1 + idSeed % c)));
        _snap();
    }

    function hAssign(uint8 gs, bool toGroup) external {
        bytes32[] memory g = new bytes32[](1);
        g[0] = gws[gs % 3];
        _quorum(abi.encodeCall(r.proposeAssignTrack, (toGroup ? tracks[3] : bytes32(0), g)));
        _snap();
    }

    /// Honest intent that is later withdrawn / cancelled / allowed to expire (the compromised key must not complete it).
    function hDeadIntent(uint8 ts, uint8 how) external {
        honestOps++;
        bytes32 t = tracks[ts % 4];
        uint64 v = r.maxVersion(t) + 1;                 // computed BEFORE vm.prank (an external call consumes it)
        vm.prank(A[0]);
        try r.proposeRelease(t, v, mhs[5], uint64(block.timestamp) + 30 days, true) returns (uint256 aid) {
            if (how % 3 == 0) { vm.prank(A[0]); r.withdraw(aid); }
            else if (how % 3 == 1) { vm.prank(A[0]); r.cancel(aid); }
            else { vm.warp(block.timestamp + 86400 + 1); }
            deadActions.push(aid);
        } catch {}
        _snap();
    }

    /// An honest approver signs a bundle, then cancels its nonce (withdraws the signature); the signature leaks.
    function hCancelledSignature(uint8 ts, uint256 nonce) external {
        honestOps++;
        bytes32 t = tracks[ts % 4];
        ModelRegistryV3.SignedRelease memory q = ModelRegistryV3.SignedRelease(t, r.maxVersion(t) + 1, mhs[5],
            uint64(block.timestamp) + 30 days, true, uint64(block.timestamp) + 30 days, nonce);
        bytes memory s = _sig(pk[0], r.releaseDigest(q, r.epoch()));
        vm.prank(A[0]);
        r.cancelNonce(nonce);
        leaked.push(Leaked(q.track, q.version, q.manifestHash, q.expiresAt, q.deadline, nonce, s));
        _snap();
    }

    function hSuspendCompromised(uint8 dice) external {
        if (dice % 16 != 0 || !r.isApprover(A[2])) return;
        if (_quorum(abi.encodeCall(r.proposeSuspend, (A[2]))) && r.isApprover(A[2]))
            _fail("suspension did not remove the approver");
        _snap();
    }

    /// Both honest approvers sign a bundle with a short deadline and withhold it (intent expires unless relayed).
    function hWithheldBundle(uint8 ts, uint256 nonce) external {
        honestOps++;
        bytes32 t = tracks[ts % 4];
        ModelRegistryV3.SignedRelease memory q = ModelRegistryV3.SignedRelease(t, r.maxVersion(t) + 1, mhs[5],
            uint64(block.timestamp) + 30 days, true, uint64(block.timestamp) + 60, nonce);
        bytes[] memory s = _sorted2(pk[0], pk[1], r.releaseDigest(q, r.epoch()));
        withheld.push(q);
        withheldSigs.push(s[0]);
        withheldSigs.push(s[1]);
        _snap();
    }

    function warp(uint32 dt) external {
        vm.warp(block.timestamp + dt % 3 days);
    }

    // ------------------------------------------------------------------ the compromised key, alone
    function cPropose(uint8 ts, uint64 v, uint8 ms, uint32 ttl, bool act) external {
        vm.prank(A[2]);
        try r.proposeRelease(tracks[ts % 4], v, mhs[ms % 6], uint64(block.timestamp) + 1 + ttl, act) {} catch {}
        _check("cPropose");
    }

    function cApprove(uint256 aidSeed, bool rightHash, bytes32 junk) external {
        uint256 n = r.actionCount();
        uint256 aid = 1 + _bounded(aidSeed, n + 1);
        (,,,,,, bytes32 h) = r.getAction(aid);
        vm.prank(A[2]);
        try r.approve(aid, rightHash ? h : junk) {} catch {}
        _check("cApprove");
    }

    function cApproveDead(uint256 i) external {
        if (deadActions.length == 0) return;
        deadIntentAttempts++;
        uint256 aid = deadActions[i % deadActions.length];
        (,,,,,, bytes32 h) = r.getAction(aid);
        vm.prank(A[2]);
        try r.approve(aid, h) {} catch {}
        _check("cApproveDead");
    }

    function cRevoke(uint256 id, bytes32 reason) external {
        uint256 rid = 1 + _bounded(id, r.releaseCount() + 1);
        vm.prank(A[2]);
        try r.proposeRevoke(rid, reason) {} catch {}
        _check("cRevoke");
    }

    function cActivate(uint256 id) external {
        uint256 rid = 1 + _bounded(id, r.releaseCount() + 1);
        vm.prank(A[2]);
        try r.proposeActivate(rid) {} catch {}
        _check("cActivate");
    }

    function cClear(uint256 id) external {
        uint256 rid = 1 + _bounded(id, r.releaseCount() + 1);
        vm.prank(A[2]);
        try r.proposeClearSuspect(rid) {} catch {}
        _check("cClear");
    }

    function cFlag(uint256 id, bytes32 reason) external {
        uint256 rid = 1 + _bounded(id, r.releaseCount() + 1);
        vm.prank(A[2]);
        try r.flagSuspect(rid, reason) {} catch {}
        _check("cFlag");
    }

    function cSuspendHonest(uint8 which) external {
        vm.prank(A[2]);
        try r.proposeSuspend(A[which % 2]) {} catch {}
        _check("cSuspendHonest");
    }

    function cAssign(uint8 gs, uint8 ts) external {
        bytes32[] memory g = new bytes32[](1);
        g[0] = gws[gs % 3];
        vm.prank(A[2]);
        try r.proposeAssignTrack(tracks[ts % 4], g) {} catch {}
        _check("cAssign");
    }

    function cRotate(address other, uint8 newK) external {
        address[] memory a = new address[](2);
        a[0] = A[2];
        a[1] = other == address(0) || other == A[2] ? address(0xBEEF) : other;
        vm.prank(A[2]);
        try r.proposeRotation(a, newK % 3) {} catch {}
        vm.prank(A[2]);
        try r.proposeCancelRotation() {} catch {}
        try r.executeRotation() {} catch {}
        _check("cRotate");
    }

    function cWithdrawCancel(uint256 aidSeed, uint256 nonce) external {
        uint256 aid = 1 + _bounded(aidSeed, r.actionCount() + 1);
        vm.prank(A[2]);
        try r.withdraw(aid) {} catch {}
        vm.prank(A[2]);
        try r.cancel(aid) {} catch {}
        vm.prank(A[2]);
        try r.cancelNonce(nonce) {} catch {}
        _check("cWithdrawCancel");
    }

    /// The compromised key signs alone (once, or the same signature twice, or a malleated copy).
    function cSignAlone(uint8 ts, uint64 v, uint8 ms, bool act, uint256 nonce, uint8 variant) external {
        ModelRegistryV3.SignedRelease memory q = ModelRegistryV3.SignedRelease(tracks[ts % 4], v, mhs[ms % 6],
            uint64(block.timestamp) + 3600, act, uint64(block.timestamp) + 3600, nonce);
        bytes memory s = _sig(pk[2], r.releaseDigest(q, r.epoch()));
        bytes[] memory sigs;
        if (variant % 3 == 0) { sigs = new bytes[](1); sigs[0] = s; }
        else if (variant % 3 == 1) { sigs = new bytes[](2); sigs[0] = s; sigs[1] = s; }
        else {
            sigs = new bytes[](2);
            sigs[0] = s;
            (bytes32 rr, bytes32 ss) = abi.decode(abi.encodePacked(s), (bytes32, bytes32));
            uint8 vv = uint8(s[64]);
            uint256 nn = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
            sigs[1] = abi.encodePacked(rr, bytes32(nn - uint256(ss)), vv == 27 ? uint8(28) : uint8(27));
        }
        try r.registerSigned(q, sigs) {} catch {}
        _check("cSignAlone");
    }

    /// The compromised key combines its signature with an honest signature whose nonce was cancelled.
    function cRelayLeaked(uint256 i) external {
        if (leaked.length == 0) return;
        deadIntentAttempts++;
        Leaked memory L = leaked[i % leaked.length];
        ModelRegistryV3.SignedRelease memory q =
            ModelRegistryV3.SignedRelease(L.track, L.version, L.mh, L.expiresAt, true, L.deadline, L.nonce);
        bytes memory mine = _sig(pk[2], r.releaseDigest(q, r.epoch()));
        bytes[] memory sigs = new bytes[](2);
        if (A[0] < A[2]) { sigs[0] = L.sig; sigs[1] = mine; } else { sigs[0] = mine; sigs[1] = L.sig; }
        try r.registerSigned(q, sigs) {} catch {}
        _check("cRelayLeaked");
    }

    function cRevokeSignedAlone(uint256 id, bytes32 reason, uint256 nonce) external {
        uint256 c = r.releaseCount();
        if (c == 0) return;
        uint256 rid = 1 + id % c;
        bytes[] memory sigs = new bytes[](1);
        sigs[0] = _sig(pk[2], _revDigest(rid, reason, nonce));
        try r.revokeSigned(rid, reason, uint64(block.timestamp) + 600, nonce, sigs) {} catch {}
        _check("cRevokeSignedAlone");
    }

    function _revDigest(uint256 rid, bytes32 reason, uint256 nonce) internal view returns (bytes32) {
        (bytes32 t, bytes32 mh,,,,,,) = r.releases(rid);
        return r.revokeDigest(rid, t, mh, reason, r.epoch(), uint64(block.timestamp) + 600, nonce);
    }

    /// Anyone relays an honest bundle after its deadline passed.
    function cRelayExpired(uint256 i) external {
        if (withheld.length == 0) return;
        uint256 j = i % withheld.length;
        if (block.timestamp <= withheld[j].deadline) return;
        deadIntentAttempts++;
        bytes[] memory s = new bytes[](2);
        s[0] = withheldSigs[2 * j];
        s[1] = withheldSigs[2 * j + 1];
        try r.registerSigned(withheld[j], s) {} catch {}
        _check("cRelayExpired");
    }

    function cReplay() external {
        if (!haveUsed) return;
        try r.registerSigned(lastUsed, lastUsedSigs) {} catch {}
        _check("cReplay");
    }

    function cHeartbeat() external {
        vm.prank(A[2]);
        r.heartbeat();
        _check("cHeartbeat");
    }

    // ------------------------------------------------------------------ views for the invariants
    function track(uint256 i) external view returns (bytes32) { return tracks[i]; }
    function gw(uint256 i) external view returns (bytes32) { return gws[i]; }
    function mhAt(uint256 i) external view returns (bytes32) { return mhs[i]; }
    function approverAt(uint256 i) external view returns (address) { return A[i]; }
}

contract InvariantV3 {
    Handler h;
    ModelRegistryV3 r;
    mapping(bytes32 => uint64) lastMaxV;
    mapping(bytes32 => uint64) lastMaxAct;

    function setUp() public {
        h = new Handler();
        r = h.r();
    }

    function targetContracts() public view returns (address[] memory t) {
        t = new address[](1);
        t[0] = address(h);
    }

    /// single-key invariant (compromised key alone changed nothing but SUSPECT) and C2 (checked in the handler)
    function invariant_no_violation() public view {
        require(!h.violation(), h.why());
    }

    /// C1: an active release is Active, on its track, and its manifest is not revoked on that track
    function invariant_C1_active_consistent() public view {
        for (uint256 i = 0; i < 4; i++) {
            bytes32 t = h.track(i);
            uint256 aid = r.activeRelease(t);
            if (aid == 0) continue;
            (bytes32 rt, bytes32 mh,,,,, ModelRegistryV3.Status st,) = r.releases(aid);
            require(st == ModelRegistryV3.Status.Active, "C1: active release not Active");
            require(rt == t, "C1: active release on another track");
            require(!r.revokedManifest(t, mh), "C1: active manifest revoked");
        }
    }

    /// C3: the active version is the highest ever activated; floors are ordered
    function invariant_C3_activation_floor() public view {
        for (uint256 i = 0; i < 4; i++) {
            bytes32 t = h.track(i);
            uint256 aid = r.activeRelease(t);
            uint64 ma = r.maxActivatedVersion(t);
            require(r.maxVersion(t) >= ma, "C3: activation floor above version floor");
            if (aid != 0) {
                (,, uint64 v,,,,,) = r.releases(aid);
                require(v == ma, "C3: active version below the highest ever activated");
            }
        }
    }

    /// verify() answers are consistent with the release records for every (gateway, manifest) pair
    function invariant_verify_consistent() public view {
        for (uint256 g = 0; g < 3; g++) {
            bytes32 gw = h.gw(g);
            bytes32 t = r.trackFor(gw);
            for (uint256 m = 0; m < 6; m++) {
                bytes32 mh = h.mhAt(m);
                ModelRegistryV3.VerifyResult memory v = r.verify(gw, mh, uint64(block.timestamp));
                uint256 id = r.releaseOf(t, mh);
                if (id != 0) {
                    (bytes32 rt, bytes32 rmh,,,,,,) = r.releases(id);
                    require(rt == t && rmh == mh, "releaseOf points to another record");
                }
                if (v.code == 0 || v.code == 8) {
                    require(id != 0 && id == r.activeRelease(t), "OK for a release that is not active");
                    require(!r.revokedManifest(t, mh), "OK for a revoked manifest");
                }
                if (r.revokedManifest(t, mh)) require(v.code == 4, "revoked manifest not answered REVOKED");
            }
        }
    }

    function invariant_flag_budget_and_quorum_size() public view {
        for (uint256 i = 0; i < 3; i++) require(r.flagsInWindow(h.approverAt(i)) <= r.flagBudget(), "flag budget");
        require(r.k() >= 2 && r.k() <= r.n(), "k out of range");
    }

    function test_setup_sanity() public view {
        require(r.n() == 3 && r.k() == 2);
    }
}
