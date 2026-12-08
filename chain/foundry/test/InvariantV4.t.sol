// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "registry/ModelRegistryV4.sol";

/// Foundry cheatcodes (declared here; no forge-std in this offline project).
interface Vm {
    function warp(uint256) external;
    function prank(address) external;
    function sign(uint256 pk, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 pk) external returns (address);
}

/// Stateful multi-actor handler for ModelRegistryV4 (round-3 triage A1-A5):
///   - two HONEST approvers (keys; vm.sign) do quorum work on 3 gateways and 2 group tracks: releases (activated or
///     STAGED, incl. staged renewals of the active manifest), signed activations, GLOBAL revocations, SUSPECT clears,
///     track assignments of gateways between their own tracks and the groups (incl. attempts that would lower a
///     floor), cancelled signatures, and time warps up to 3 days;
///   - one COMPROMISED approver signs and relays every action alone, combines its signature with honest signatures
///     whose nonce was cancelled, replays used bundles across kinds, re-flags after a clear, and spams proposals.
/// Ghost checks in the handler: after every compromised operation the registry state equals the snapshot taken
/// after the last honest operation (except SUSPECT); the version a gateway is answered OK for never decreases;
/// the flag cooldown holds.
contract Handler {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    ModelRegistryV4 public r;
    uint256[3] internal pk;
    address[3] public A;            // A[0], A[1] honest; A[2] compromised
    bytes32[5] public tracks;       // 3 gateway own tracks + 2 group tracks
    bytes32[3] public gws;
    bytes32[6] public mhs;

    bool public violation;
    string public why;
    uint256 public honestOps;
    uint256 public honestOk;
    uint256 public badOps;
    uint256 public stagedRenewals;
    uint256 public crossTrackMoves;
    uint256 public floorRefusals;
    uint256 internal cancelledNonce;
    bool internal haveCancelled;
    ModelRegistryV4.SignedRelease internal lastUsed;
    bytes[] internal lastUsedSigs;
    bool internal haveUsed;

    // snapshot
    uint256[5] internal sActive;
    uint64[5] internal sMaxV;
    uint64[5] internal sMaxAct;
    bytes32[3] internal sTrackOf;
    uint64[3] internal sFloor;
    uint64[3] public okVersion;     // highest version each gateway was answered OK / SUSPECT for
    bool[6] internal sRevoked;
    uint256 internal sReleaseCount;
    uint256 internal sAssignCount;
    uint8 internal sN;
    uint8 internal sK;
    uint64 internal sEpoch;
    uint64 internal sRot;
    uint8[] internal sStatus;

    constructor() {
        pk[0] = 0xA11CE; pk[1] = 0xB0B; pk[2] = 0xBAD;
        for (uint256 i = 0; i < 3; i++) A[i] = vm.addr(pk[i]);
        address[] memory ap = new address[](3);
        ap[0] = A[0]; ap[1] = A[1]; ap[2] = A[2];
        r = new ModelRegistryV4(ap, 2, 600, 3600, 86400, 3, 86400, 86400, 10);
        for (uint256 i = 0; i < 3; i++) { gws[i] = keccak256(abi.encode("gw", i)); tracks[i] = gws[i]; }
        tracks[3] = keccak256("groupA");
        tracks[4] = keccak256("groupB");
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

    function _q(uint8 kind, bytes32 ph, uint64 dl, uint256 nonce) internal returns (bytes[] memory s) {
        bytes32 d = r.actionDigest(kind, ph, r.epoch(), dl, nonce);
        s = new bytes[](2);
        (uint256 lo, uint256 hi) = A[0] < A[1] ? (pk[0], pk[1]) : (pk[1], pk[0]);
        s[0] = _sig(lo, d);
        s[1] = _sig(hi, d);
    }

    function _one(uint8 kind, bytes32 ph, uint64 dl, uint256 nonce) internal returns (bytes[] memory s) {
        s = new bytes[](1);
        s[0] = _sig(pk[2], r.actionDigest(kind, ph, r.epoch(), dl, nonce));
    }

    function _withCancelled(uint8 kind, bytes32 ph, uint64 dl, uint256 nonce) internal returns (bytes[] memory s) {
        // compromised key + an honest signature whose (kind, nonce) the honest key cancelled
        bytes32 d = r.actionDigest(kind, ph, r.epoch(), dl, nonce);
        s = new bytes[](2);
        (uint256 lo, uint256 hi) = A[0] < A[2] ? (pk[0], pk[2]) : (pk[2], pk[0]);
        s[0] = _sig(lo, d);
        s[1] = _sig(hi, d);
    }

    function _activeMh(bytes32 t) internal view returns (bytes32 mh, uint64 v) {
        uint256 aid = r.activeRelease(t);
        if (aid == 0) return (bytes32(0), 0);
        (, mh, v,,,,) = r.getRelease(aid);
    }

    function _snap() internal {
        for (uint256 i = 0; i < 5; i++) {
            if (r.maxActivatedVersion(tracks[i]) < sMaxAct[i]) _fail("activation floor decreased");
            if (r.maxVersion(tracks[i]) < sMaxV[i]) _fail("version floor decreased");
            sActive[i] = r.activeRelease(tracks[i]);
            sMaxV[i] = r.maxVersion(tracks[i]);
            sMaxAct[i] = r.maxActivatedVersion(tracks[i]);
        }
        for (uint256 i = 0; i < 3; i++) {
            if (r.gwFloor(gws[i]) < sFloor[i]) _fail("gateway floor decreased");
            sTrackOf[i] = r.trackOf(gws[i]);
            sFloor[i] = r.gwFloor(gws[i]);
            // the version a gateway is answered OK for never decreases (no roll-back, also across tracks)
            (bytes32 mh, uint64 v) = _activeMh(r.trackFor(gws[i]));
            if (mh != bytes32(0)) {
                uint8 c = r.verify(gws[i], mh, uint64(block.timestamp)).code;
                if (c == 0 || c == 8) {
                    if (v < okVersion[i]) _fail("gateway answered OK for a lower version than before");
                    okVersion[i] = v;
                }
            }
        }
        for (uint256 m = 0; m < 6; m++) {
            if (sRevoked[m] && !r.revokedManifest(mhs[m])) _fail("revocation undone");
            sRevoked[m] = r.revokedManifest(mhs[m]);
        }
        sReleaseCount = r.releaseCount();
        sAssignCount = r.assignmentCount();
        sN = r.n(); sK = r.k(); sEpoch = r.epoch(); sRot = r.rotationExecutableAt();
        delete sStatus;
        for (uint256 i = 1; i <= sReleaseCount; i++) {
            (,,,, ModelRegistryV4.Status st,,) = r.getRelease(i);
            sStatus.push(uint8(st));
        }
    }

    function _check(string memory op) internal {
        badOps++;
        for (uint256 i = 0; i < 5; i++) {
            if (r.activeRelease(tracks[i]) != sActive[i]) _fail(string.concat(op, ": active release moved"));
            if (r.maxVersion(tracks[i]) != sMaxV[i]) _fail(string.concat(op, ": version floor moved"));
            if (r.maxActivatedVersion(tracks[i]) != sMaxAct[i]) _fail(string.concat(op, ": activation floor moved"));
        }
        for (uint256 i = 0; i < 3; i++) {
            if (r.trackOf(gws[i]) != sTrackOf[i]) _fail(string.concat(op, ": track assignment moved"));
            if (r.gwFloor(gws[i]) != sFloor[i]) _fail(string.concat(op, ": gateway floor moved"));
        }
        for (uint256 m = 0; m < 6; m++)
            if (r.revokedManifest(mhs[m]) != sRevoked[m]) _fail(string.concat(op, ": revocation moved"));
        if (r.releaseCount() != sReleaseCount || r.assignmentCount() != sAssignCount)
            _fail(string.concat(op, ": record created"));
        if (r.n() != sN || r.k() != sK || r.epoch() != sEpoch || r.rotationExecutableAt() != sRot)
            _fail(string.concat(op, ": governance moved"));
        for (uint256 i = 1; i <= sReleaseCount; i++) {
            (,,,, ModelRegistryV4.Status st,,) = r.getRelease(i);
            if (uint8(st) != sStatus[i - 1]) _fail(string.concat(op, ": release status moved"));
        }
    }

    // ------------------------------------------------------------------ honest quorum operations
    function hRelease(uint8 ts, uint8 ms, uint32 ttl, bool act, uint256 nonce) external {
        honestOps++;
        bytes32 t = tracks[ts % 5];
        (bytes32 amh,) = _activeMh(t);
        bytes32 mh = (ms % 4 == 0 && amh != bytes32(0)) ? amh : mhs[ms % 6];    // often a renewal of the active
        if (mh == amh && !act) stagedRenewals++;
        ModelRegistryV4.SignedRelease memory q = ModelRegistryV4.SignedRelease(t, r.maxVersion(t) + 1, mh,
            uint64(block.timestamp) + 3600 + ttl % 30 days, act, uint64(block.timestamp) + 3600, nonce);
        bytes[] memory s = _q(1, r.payloadRelease(q.track, q.version, q.manifestHash, q.expiresAt, q.activateNow),
                              q.deadline, q.nonce);
        try r.registerSigned(q, s) {
            honestOk++;
            lastUsed = q; delete lastUsedSigs; lastUsedSigs.push(s[0]); lastUsedSigs.push(s[1]); haveUsed = true;
        } catch {}
        _snap();
    }

    function hActivate(uint256 idSeed, uint256 nonce) external {
        honestOps++;
        uint256 c = r.releaseCount();
        if (c == 0) return;
        (bytes32 t, bytes32 mh, uint64 v,,,,) = r.getRelease(1 + idSeed % c);
        uint64 dl = uint64(block.timestamp) + 600;
        bytes[] memory s = _q(2, r.payloadActivate(t, mh, v), dl, nonce);
        try r.activateSigned(t, mh, v, dl, nonce, s) { honestOk++; } catch {}
        _snap();
    }

    function hRevoke(uint8 ms, uint256 nonce) external {
        honestOps++;
        bytes32 mh = mhs[ms % 6];
        uint64 dl = uint64(block.timestamp) + 600;
        bytes[] memory s = _q(3, r.payloadRevoke(mh, bytes32("incident")), dl, nonce);
        try r.revokeSigned(mh, bytes32("incident"), dl, nonce, s) { honestOk++; } catch {}
        _snap();
    }

    function hClear(uint256 idSeed, uint256 nonce) external {
        honestOps++;
        uint256 c = r.releaseCount();
        if (c == 0) return;
        uint256 id = 1 + idSeed % c;
        uint64 dl = uint64(block.timestamp) + 600;
        bytes[] memory s = _q(4, keccak256(abi.encode(id)), dl, nonce);
        try r.clearSuspectSigned(id, dl, nonce, s) {
            honestOk++;
            // A4: the compromised key cannot re-flag this release during the cooldown
            vm.prank(A[2]);
            try r.flagSuspect(id, "again") {
                if (r.flagCooldownUntil(id, A[2]) > block.timestamp) _fail("A4: re-flag during cooldown");
            } catch {}
        } catch {}
        _snap();
    }

    function hAssign(uint8 gs, uint8 ts, uint256 nonce) external {
        honestOps++;
        bytes32[] memory g = new bytes32[](1);
        uint256 gi = gs % 3;
        g[0] = gws[gi];
        bytes32 t = (ts % 3 == 0) ? gws[gi] : tracks[3 + ts % 2];
        uint64 dl = uint64(block.timestamp) + 600;
        bytes[] memory s = _q(8, r.payloadAssign(t, g), dl, nonce);
        try r.assignTrackSigned(t, g, dl, nonce, s) { honestOk++; crossTrackMoves++; } catch { floorRefusals++; }
        _snap();
    }

    function hFlag(uint256 idSeed, bool second) external {
        uint256 c = r.releaseCount();
        if (c == 0) return;
        vm.prank(second ? A[1] : A[0]);
        try r.flagSuspect(1 + idSeed % c, "honest") {} catch {}
        _snap();
    }

    function hCancelNonce(uint8 kind, uint256 nonce) external {
        uint8 kd = 1 + kind % 8;
        vm.prank(A[0]);
        r.cancelNonce(kd, nonce);
        if (kd == 1) {                    // the compromised key may later combine this cancelled honest signature
            cancelledNonce = nonce;
            haveCancelled = true;
        }
        _snap();
    }

    function hWarp(uint32 dt) external {
        vm.warp(block.timestamp + dt % 3 days);
        _snap();
    }

    // ------------------------------------------------------------------ compromised key (alone)
    function cRelease(uint8 ts, uint8 ms, uint64 version, bool act, uint256 nonce, bool useCancelled) external {
        bytes32 t = tracks[ts % 5];
        uint64 v = version % 3 == 0 ? r.maxVersion(t) + 1 : version;
        useCancelled = useCancelled && haveCancelled;     // an honest signature is used ONLY for a cancelled nonce
        uint256 n_ = useCancelled ? cancelledNonce : nonce;
        ModelRegistryV4.SignedRelease memory q = ModelRegistryV4.SignedRelease(t, v, mhs[ms % 6],
            uint64(block.timestamp) + 7 days, act, uint64(block.timestamp) + 600, n_);
        bytes[] memory s = _cSigs(q, useCancelled);
        vm.prank(A[2]);
        try r.registerSigned(q, s) {} catch {}
        _check("cRelease");
    }

    function _cSigs(ModelRegistryV4.SignedRelease memory q, bool useCancelled) internal returns (bytes[] memory) {
        bytes32 ph = r.payloadRelease(q.track, q.version, q.manifestHash, q.expiresAt, q.activateNow);
        return useCancelled ? _withCancelled(1, ph, q.deadline, q.nonce) : _one(1, ph, q.deadline, q.nonce);
    }

    function cRevoke(uint8 ms, uint256 nonce) external {
        uint64 dl = uint64(block.timestamp) + 600;
        bytes[] memory s = _one(3, r.payloadRevoke(mhs[ms % 6], "evil"), dl, nonce);
        vm.prank(A[2]);
        try r.revokeSigned(mhs[ms % 6], "evil", dl, nonce, s) {} catch {}
        _check("cRevoke");
    }

    function cActivate(uint256 idSeed, uint256 nonce) external {
        uint256 c = r.releaseCount();
        if (c == 0) return;
        (bytes32 t, bytes32 mh, uint64 v,,,,) = r.getRelease(1 + idSeed % c);
        uint64 dl = uint64(block.timestamp) + 600;
        bytes[] memory s = _one(2, r.payloadActivate(t, mh, v), dl, nonce);
        try r.activateSigned(t, mh, v, dl, nonce, s) {} catch {}
        _check("cActivate");
    }

    function cAssign(uint8 gs, uint8 ts, uint256 nonce) external {
        bytes32[] memory g = new bytes32[](1);
        g[0] = gws[gs % 3];
        bytes32 t = tracks[ts % 5];
        uint64 dl = uint64(block.timestamp) + 600;
        bytes[] memory s = _one(8, r.payloadAssign(t, g), dl, nonce);
        try r.assignTrackSigned(t, g, dl, nonce, s) {} catch {}
        _check("cAssign");
    }

    function cGovernance(uint8 which, uint256 nonce) external {
        uint64 dl = uint64(block.timestamp) + 600;
        if (which % 3 == 0) {
            address[] memory na = new address[](3);
            na[0] = A[2]; na[1] = address(0xBEEF); na[2] = address(0xCAFE);
            bytes[] memory s = _one(5, r.payloadRotate(na, 2), dl, nonce);
            try r.rotateSigned(na, 2, dl, nonce, s) {} catch {}
        } else if (which % 3 == 1) {
            bytes[] memory s = _one(7, r.payloadSuspend(A[0], address(0xBEEF)), dl, nonce);
            try r.suspendSigned(A[0], address(0xBEEF), dl, nonce, s) {} catch {}
        } else {
            try r.executeRotation() {} catch {}
        }
        _check("cGovernance");
    }

    function cReplay(uint8 kind) external {
        if (!haveUsed) return;
        try r.registerSigned(lastUsed, lastUsedSigs) {} catch {}
        // the same signatures presented as another action kind must not verify
        uint8 kd = 2 + kind % 7;
        if (kd == 3) {
            try r.revokeSigned(lastUsed.manifestHash, bytes32(0), lastUsed.deadline, lastUsed.nonce, lastUsedSigs) {}
            catch {}
        }
        _check("cReplay");
    }

    function cFlagAndPropose(uint256 idSeed, uint8 kind) external {
        uint256 c = r.releaseCount();
        vm.prank(A[2]);
        try r.propose(1 + kind % 8, "spam", uint64(block.timestamp) + 60, idSeed) {} catch {}
        if (c != 0) {
            vm.prank(A[2]);
            try r.flagSuspect(1 + idSeed % c, "evil") {} catch {}
        }
        _check("cFlagAndPropose");
        if (r.proposalsInWindow(A[2]) > r.proposalBudget()) _fail("proposal budget exceeded");
        if (r.flagsInWindow(A[2]) > r.flagBudget()) _fail("flag budget exceeded");
    }

    // ------------------------------------------------------------------ views for the invariants
    function track(uint256 i) external view returns (bytes32) { return tracks[i]; }
    function gw(uint256 i) external view returns (bytes32) { return gws[i]; }
    function mhAt(uint256 i) external view returns (bytes32) { return mhs[i]; }
    function approverAt(uint256 i) external view returns (address) { return A[i]; }
}

contract InvariantV4 {
    Handler internal h;
    ModelRegistryV4 internal r;

    function setUp() public {
        h = new Handler();
        r = h.r();
    }

    function targetContracts() public view returns (address[] memory t) {
        t = new address[](1);
        t[0] = address(h);
    }

    /// single-key invariant, monotone floors, no roll-back of a gateway's OK version, flag cooldown (handler ghosts)
    function invariant_no_violation() public view {
        require(!h.violation(), h.why());
    }

    /// C1: an active release is Active, on its track, its manifest is not revoked, it is listed among the manifest's
    /// active tracks, and its version is the highest ever activated on the track
    function invariant_C1_active_consistent() public view {
        for (uint256 i = 0; i < 5; i++) {
            bytes32 t = h.track(i);
            uint256 aid = r.activeRelease(t);
            if (aid == 0) continue;
            (bytes32 rt, bytes32 mh, uint64 v,, ModelRegistryV4.Status st,,) = r.getRelease(aid);
            require(st == ModelRegistryV4.Status.Active, "C1: active release not Active");
            require(rt == t, "C1: active release on another track");
            require(!r.revokedManifest(mh), "C1: active manifest revoked");
            require(v == r.maxActivatedVersion(t), "C3: active version below the highest ever activated");
            bytes32[] memory at = r.activeTracks(mh);
            bool listed = false;
            for (uint256 j = 0; j < at.length; j++) if (at[j] == t) listed = true;
            require(listed, "active track not listed for its manifest");
        }
    }

    /// two-directional: (a) active and unexpired => OK or SUSPECT (A1 completeness); (b) OK/SUSPECT => active, not
    /// revoked, not below the gateway's floor (soundness); for every gateway and manifest
    function invariant_verify_both_directions() public view {
        uint64 now_ = uint64(block.timestamp);
        for (uint256 g = 0; g < 3; g++) {
            bytes32 gw = h.gw(g);
            bytes32 t = r.trackFor(gw);
            uint256 aid = r.activeRelease(t);
            if (aid != 0) {
                (, bytes32 amh, uint64 av, uint64 aexp,,,) = r.getRelease(aid);
                uint8 c = r.verify(gw, amh, now_).code;
                if (now_ < aexp) require(c == 0 || c == 8, "A1: active unexpired release not answered OK/SUSPECT");
                else require(c == 3, "active expired release not answered EXPIRED");
                require(av >= r.gwFloor(gw), "active version below the gateway floor");
            }
            for (uint256 m = 0; m < 6; m++) {
                bytes32 mh = h.mhAt(m);
                ModelRegistryV4.VerifyResult memory v = r.verify(gw, mh, now_);
                if (v.code == 0 || v.code == 8) {
                    require(aid != 0 && v.id == aid, "OK for a release that is not active");
                    require(v.activeManifest == mh, "OK for another manifest");
                    require(!r.revokedManifest(mh), "OK for a revoked manifest");
                }
            }
        }
    }

    /// cross-track: a revoked manifest is REVOKED for every gateway on every track and active nowhere
    function invariant_revocation_global() public view {
        for (uint256 m = 0; m < 6; m++) {
            bytes32 mh = h.mhAt(m);
            if (!r.revokedManifest(mh)) continue;
            require(r.activeTracks(mh).length == 0, "revoked manifest still listed active");
            for (uint256 g = 0; g < 3; g++)
                require(r.verify(h.gw(g), mh, uint64(block.timestamp)).code == 4, "revoked manifest not REVOKED");
            for (uint256 i = 0; i < 5; i++) {
                uint256 aid = r.activeRelease(h.track(i));
                if (aid != 0) {
                    (, bytes32 amh,,,,,) = r.getRelease(aid);
                    require(amh != mh, "revoked manifest active on a track");
                }
            }
        }
    }

    /// every release record carries k stored signatures that recover to approvers of its epoch (epoch 0 here)
    function invariant_stored_signatures_valid() public view {
        uint256 c = r.releaseCount();
        for (uint256 id = 1; id <= c; id++) {
            (bytes32 t, bytes32 mh, uint64 v, uint64 exp,, bool an,) = r.getRelease(id);
            (uint64 ep, uint64 dl, uint256 nonce, bytes32[] memory w) = r.getReleaseAuth(id, false);
            require(w.length >= 2 * r.k(), "release without k stored signatures");
            bytes32 d = r.actionDigest(1, r.payloadRelease(t, v, mh, exp, an), ep, dl, nonce);
            address last = address(0);
            for (uint256 i = 0; i + 1 < w.length; i += 2) {
                address s = _rec(d, w[i], w[i + 1]);
                require(s > last, "stored signatures not distinct");
                require(s == h.approverAt(0) || s == h.approverAt(1) || s == h.approverAt(2), "signer not approver");
                last = s;
            }
        }
    }

    function invariant_budgets_and_quorum_size() public view {
        for (uint256 i = 0; i < 3; i++) {
            require(r.flagsInWindow(h.approverAt(i)) <= r.flagBudget(), "flag budget");
            require(r.proposalsInWindow(h.approverAt(i)) <= r.proposalBudget(), "proposal budget");
        }
        require(r.k() >= 2 && uint256(r.k()) + 1 <= r.n(), "k out of range or n < k + 1");
    }

    function _rec(bytes32 d, bytes32 rr, bytes32 vs) internal pure returns (address) {
        uint8 v = uint8(uint256(vs) >> 255) + 27;
        bytes32 s = bytes32(uint256(vs) & ((1 << 255) - 1));
        return ecrecover(d, v, rr, s);
    }

    function test_setup_sanity() public view {
        require(r.n() == 3 && r.k() == 2);
    }
}
