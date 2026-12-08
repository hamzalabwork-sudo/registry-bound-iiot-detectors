// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "registry/ModelRegistryV6.sol";

/// Foundry cheatcodes (declared here; no forge-std in this offline project).
interface Vm {
    function warp(uint256) external;
    function prank(address) external;
    function sign(uint256 pk, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 pk) external returns (address);
    function load(address target, bytes32 slot) external view returns (bytes32);
}

/// v8 (round-7 TRIAGE A6, R2 M6): the InvariantV7 suite with ONE addition: an adversarial selector aVersionNotIncreasing
/// (20 selectors) that relays an otherwise honest, k-signed release whose version is EQUAL to or LOWER than the track's
/// current floor. The v7 suite never relayed such a release, so removing the contract's VersionNotIncreasing check was
/// not detected (runs/v7/PROGRESS_verif_v7.md, RESULTS_V7.md 3.6). The frozen contract must reject it (the ghost then
/// sees no state change); a contract that accepts it breaks I3 (floor not increased, handler check in _apply) and I1.
/// A deterministic test FixedV8VersionNotIncreasing asserts the exact revert. Contracts renamed V7 -> V8; everything
/// else is the v7 text unchanged. Every contract in this file is expected to pass on the frozen contract.
///
/// v7 (round-6 R2 M6 (e)/(f)): the InvariantV6 suite (same handler, ghost model, invariants I1-I8 and the 18 v6
/// selectors) run against the FROZEN ModelRegistryV6.sol, with three changes only:
///   - contracts renamed (HandlerV8, InvariantV8) so they do not clash with InvariantV6.t.sol;
///   - the v6 probe selector xOwnTrackBypass is now an ordinary ADVERSARIAL selector, aOwnTrackRelabel (19 selectors):
///     honest k signatures over an own-track release of an assigned gateway, relayed with own = false; the frozen
///     contract derives groupTrack(subject), so the call must be rejected. The probe contract (InvariantV6BypassProbe,
///     expected to fail on the pre-fix contract) is not carried over;
///   - the stale deterministic test FindingV6OwnTrackBypass (which asserted that the bypass EXISTS and therefore fails
///     on the frozen contract) is replaced by FixedV8OwnTrackRejected, which asserts the FIXED behaviour.
/// Every contract in this file is expected to pass on the frozen contract.
///
/// Stateful handler for ModelRegistryV6 (round-5 R2 M3 (a)). A pool of 6 keys; the approver set of each epoch is a
/// subset of the pool (epoch 0: P0..P2, k = 2). The handler drives random sequences of k-signed registerSigned (own
/// and group tracks), revokeSigned, assignTrackSigned, rotateSigned (immediate, random new sets of 3..6 keys with
/// 2 <= k <= n - 1), withdraw and time warps, each either HONEST (k distinct current approvers, right counter,
/// live deadline) or ADVERSARIAL: too few keys, rotated-out / never-approver keys, wrong counter, expired deadline,
/// a signature withdrawn before relay, a signature over another epoch, a duplicated signer, a signature over another
/// action kind, an own-track release of an assigned gateway, a re-release of a revoked manifest, a rotation with stale
/// counters / chains, a rotation to a bad configuration.
/// GHOST MODEL (never read back from the registry): current set / k / epoch, per-class counters, digest chains,
/// every relayed digest, the counters and chains each rotation closed, successful withdrawals. A call is
/// GHOST-AUTHORISED iff its counter is the ghost's next one, its deadline is live, and >= k distinct members of the
/// ghost's current set signed exactly the digest the ghost computes for the relayed arguments, none of them withdrawn.
/// Handler checks after every call: (I1) a call that succeeded is ghost-authorised, and the protected state (active
/// releases, version floors, trackOf / assignmentOf, revokedManifest, approver list, k, n, epoch, counters, chains,
/// record counts, isApprover of the pool) is unchanged unless the call succeeded and was ghost-authorised; (I3) version
/// floors never decrease; (I4) revocations never cleared; (I6) the approver list / k never change within an epoch;
/// (I7) no own-track release of an assigned gateway is ever relayed.
/// Adversarial selectors REVERT when the registry rejects the call (so the forge metrics count rejections); honest
/// selectors revert when an honest call fails a business rule (revoked manifest, version step, ...).
contract HandlerV8 {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint8 constant K_RELEASE = 1;
    uint8 constant K_REVOKE = 2;
    uint8 constant K_ASSIGN = 3;
    uint8 constant K_ROTATE = 4;

    ModelRegistryV6 public r;
    uint256[6] internal pk;
    address[6] public P;
    bytes32[3] public gws;
    bytes32[2] public groups;
    uint256 constant NM = 32;                          // manifest pool
    bytes32[32] public mhs;

    // ------------------------------------------------------------------ ghost model
    uint64 public gEpoch;
    uint8 public gK;
    address[] internal gSet;
    mapping(uint64 => address[]) internal gSetOf;
    mapping(uint64 => uint8) public gKOf;
    uint64 public gActionSeq;
    uint64 public gRevSeq;
    bytes32 public gChainA;
    bytes32 public gChainR;
    mapping(uint64 => mapping(uint8 => mapping(uint256 => bytes32))) public gDigest;
    struct Close { uint64 hwA; uint64 hwR; bytes32 cA; bytes32 cR; bytes32 rotDigest; }
    mapping(uint64 => Close) internal gClose;       // epoch e -> what the rotation to e + 1 closed
    mapping(address => mapping(bytes32 => bool)) internal gWithdrawn;
    bool[3] public gAssigned;
    uint64[3] public gOwnMaxAtAssign;
    uint64[5] public gMaxV;                            // version floor per track (3 own + 2 group)
    bool[32] public gRevoked;

    bool public violation;
    string public why;
    uint256 public ok;                                 // successful registry calls (all selectors)
    uint256 public rejected;                           // rejected adversarial calls (also visible as reverts)

    struct Plan {
        uint64 deadline;
        uint256 nonce;
        uint64 epochSigned;
        uint8 kindSigned;
        uint256[] keys;
        bool dup;
        int256 withdrawIdx;                            // -1: none
    }

    struct Args {
        uint8 kind;
        bytes32 track;
        uint64 version;
        bytes32 mh;
        uint64 exp;
        bytes32 ownOf;
        bytes32 subject;           // v6 fix: the contract derives the track from (subject, own)
        bytes32 reason;
        bytes32 group;
        bytes32[] gwl;
        address[] newSet;
        uint8 newK;
        uint64 hwA;
        uint64 hwR;
        bytes32 cA;
        bytes32 cR;
        bytes32 ph;
    }

    constructor() {
        vm.warp(1_700_000_000);
        for (uint256 i = 0; i < 6; i++) {
            pk[i] = uint256(keccak256(abi.encode("p4-v6-approver", i))) % 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140 + 1;
            P[i] = vm.addr(pk[i]);
        }
        address[] memory a0 = new address[](3);
        for (uint256 i = 0; i < 3; i++) a0[i] = P[i];
        r = new ModelRegistryV6(a0, 2, 86400, 3);
        for (uint256 i = 0; i < 3; i++) { gSet.push(P[i]); gSetOf[0].push(P[i]); }
        gK = 2;
        gKOf[0] = 2;
        for (uint256 i = 0; i < 3; i++) gws[i] = keccak256(abi.encode("gw", i));
        groups[0] = bytes32("groupA");
        groups[1] = bytes32("groupB");
        for (uint256 i = 0; i < NM; i++) mhs[i] = keccak256(abi.encode("manifest", i));
    }

    // ------------------------------------------------------------------ independent re-implementation of the encoding
    function ownTrack(bytes32 g) public pure returns (bytes32) {
        return keccak256(abi.encode(bytes32("p4-own-track"), g));
    }

    function groupTrack(bytes32 name) public pure returns (bytes32) {
        return keccak256(abi.encode(bytes32("p4-group-track"), name));
    }

    function trackAt(uint256 i) public view returns (bytes32) {
        return i < 3 ? ownTrack(gws[i]) : groupTrack(groups[i - 3]);
    }

    function digest(uint8 kind, bytes32 ph, uint64 ep, uint64 dl, uint256 nonce) public view returns (bytes32) {
        bytes32 dom = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256("ModelRegistry"), keccak256("6"), block.chainid, address(r)));
        bytes32 s = keccak256(abi.encode(
            keccak256("Action(uint8 kind,bytes32 payloadHash,uint64 epoch,uint64 deadline,uint256 nonce)"),
            kind, ph, ep, dl, nonce));
        return keccak256(abi.encodePacked("\x19\x01", dom, s));
    }

    function phRotate(address[] memory a, uint8 k_, uint64 hA, uint64 hR, bytes32 cA, bytes32 cR)
        public pure returns (bytes32)
    {
        return keccak256(abi.encode(a, k_, hA, hR, cA, cR));
    }

    // ------------------------------------------------------------------ ghost views for the invariants
    function setOf(uint64 e) external view returns (address[] memory) { return gSetOf[e]; }
    function closeOf(uint64 e) external view returns (Close memory) { return gClose[e]; }
    function pool(uint256 i) external view returns (address) { return P[i]; }

    // ------------------------------------------------------------------ helpers
    function _fail(string memory s) internal {
        if (!violation) { violation = true; why = s; }
    }

    function _inSet(address a) internal view returns (bool) {
        for (uint256 i = 0; i < gSet.length; i++) if (gSet[i] == a) return true;
        return false;
    }

    function _seq(uint8 kind) internal view returns (uint64) {
        return kind == K_REVOKE ? gRevSeq : gActionSeq;
    }

    /// k (or `cnt`) current approvers starting at a seed-chosen offset
    function _current(uint256 seed, uint256 cnt) internal view returns (uint256[] memory keys) {
        keys = new uint256[](cnt);
        uint256 n_ = gSet.length;
        uint256 off = seed % n_;
        for (uint256 j = 0; j < cnt; j++) keys[j] = _keyOf(gSet[(off + j) % n_]);
    }

    function _keyOf(address a) internal view returns (uint256) {
        for (uint256 i = 0; i < 6; i++) if (P[i] == a) return i;
        revert("unknown key");
    }

    function _sign(uint256[] memory keys, bytes32 d, bool dup) internal returns (bytes[] memory s) {
        // ascending by address (the contract requires strictly ascending signers); `dup` repeats the first one
        uint256[] memory ks = new uint256[](keys.length + (dup ? 1 : 0));
        for (uint256 i = 0; i < keys.length; i++) ks[i] = keys[i];
        for (uint256 i = 1; i < keys.length; i++)
            for (uint256 j = i; j > 0 && P[ks[j]] < P[ks[j - 1]]; j--) (ks[j], ks[j - 1]) = (ks[j - 1], ks[j]);
        if (dup) {
            for (uint256 i = ks.length - 1; i > 1; i--) ks[i] = ks[i - 1];
            if (keys.length > 0) ks[1] = ks[0];
        }
        s = new bytes[](ks.length);
        for (uint256 i = 0; i < ks.length; i++) {
            (uint8 v, bytes32 rr, bytes32 ss) = vm.sign(pk[ks[i]], d);
            s[i] = abi.encodePacked(rr, ss, v);
        }
    }

    /// ghost authorisation (independent of the registry's own bookkeeping)
    function _gAuth(Args memory a, Plan memory p, bytes32 signed) internal view returns (bool) {
        if (p.nonce != uint256(_seq(a.kind)) + 1 || block.timestamp > p.deadline) return false;
        bytes32 exp = digest(a.kind, a.ph, gEpoch, p.deadline, p.nonce);
        if (signed != exp) return false;
        uint256 good = 0;
        for (uint256 i = 0; i < p.keys.length; i++) {
            address s = P[p.keys[i]];
            bool seen = false;
            for (uint256 j = 0; j < i; j++) if (P[p.keys[j]] == s) seen = true;
            if (!seen && _inSet(s) && !gWithdrawn[s][exp]) good++;
        }
        return good >= gK;
    }

    function _protHash() internal view returns (bytes32 h) {
        for (uint256 i = 0; i < 5; i++) {
            bytes32 t = trackAt(i);
            h = keccak256(abi.encode(h, r.activeRelease(t), r.maxVersion(t)));
        }
        for (uint256 i = 0; i < 3; i++) h = keccak256(abi.encode(h, r.trackOf(gws[i]), r.assignmentOf(gws[i])));
        for (uint256 i = 0; i < NM; i++) h = keccak256(abi.encode(h, r.revokedManifest(mhs[i])));
        for (uint256 i = 0; i < 6; i++) h = keccak256(abi.encode(h, r.isApprover(P[i])));
        h = keccak256(abi.encode(h, r.approvers(), r.k(), r.n(), r.epoch(), r.actionSeq(), r.revSeq(), r.chainA(),
                                 r.chainR(), r.releaseCount(), r.assignmentCount()));
    }

    function _govHash() internal view returns (bytes32) {
        return keccak256(abi.encode(r.approvers(), r.k(), r.n()));
    }

    // ------------------------------------------------------------------ building one action
    function _args(uint8 kind, uint256 seed) internal view returns (Args memory a) {
        a.kind = kind;
        if (kind == K_RELEASE) {
            uint256 ti = seed % 5;
            if (ti < 3 && gAssigned[ti]) ti = 3 + (seed >> 4) % 2;       // honest relayers skip the guarded path
            a.track = trackAt(ti);
            a.ownOf = ti < 3 ? gws[ti] : bytes32(0);
            a.subject = ti < 3 ? gws[ti] : groups[ti - 3];
            a.mh = _liveMh(seed >> 8);
            a.version = r.maxVersion(a.track) + 1 + uint64((seed >> 16) % 3);
            a.exp = uint64(block.timestamp) + 1 days + uint64((seed >> 24) % 7 days);
            a.ph = keccak256(abi.encode(a.track, a.version, a.mh, a.exp));
        } else if (kind == K_REVOKE) {
            a.mh = _liveMh(seed);
            a.reason = bytes32(seed >> 8);
            a.ph = keccak256(abi.encode(a.mh, a.reason));
        } else if (kind == K_ASSIGN) {
            a.group = groups[seed % 2];
            uint256 mask = 1 + (seed >> 8) % 7;
            uint256 c = 0;
            for (uint256 i = 0; i < 3; i++) if (mask & (1 << i) != 0) c++;
            a.gwl = new bytes32[](c);
            c = 0;
            for (uint256 i = 0; i < 3; i++) if (mask & (1 << i) != 0) a.gwl[c++] = gws[i];
            a.ph = keccak256(abi.encode(a.group, keccak256(abi.encodePacked(a.gwl))));
        } else {
            uint256 mask = (seed >> 16) % 64;
            if (_pop(mask) < 3) mask |= 7 << ((seed >> 24) % 4);
            uint256 n_ = _pop(mask);
            a.newSet = new address[](n_);
            uint256 c = 0;
            for (uint256 i = 0; i < 6; i++) if (mask & (1 << i) != 0) a.newSet[c++] = P[i];
            a.newK = uint8(2 + (seed >> 8) % (n_ - 2));
            (a.hwA, a.hwR, a.cA, a.cR) = (gActionSeq, gRevSeq, gChainA, gChainR);
            a.ph = phRotate(a.newSet, a.newK, a.hwA, a.hwR, a.cA, a.cR);
        }
    }

    function _pop(uint256 m) internal pure returns (uint256 c) {
        for (uint256 i = 0; i < 6; i++) if (m & (1 << i) != 0) c++;
    }

    function _liveMh(uint256 seed) internal view returns (bytes32) {
        for (uint256 j = 0; j < NM; j++) {
            uint256 m = (seed + j) % NM;
            if (!r.revokedManifest(mhs[m])) return mhs[m];
        }
        return mhs[seed % NM];
    }

    function _honestPlan(uint8 kind, uint256 seed) internal view returns (Plan memory p) {
        p.deadline = uint64(block.timestamp) + 600;
        p.nonce = uint256(_seq(kind)) + 1;
        p.epochSigned = gEpoch;
        p.kindSigned = kind;
        p.keys = _current(seed, gK);
        p.withdrawIdx = -1;
    }

    function _data(Args memory a, Plan memory p, bytes[] memory s) internal view returns (bytes memory) {
        if (a.kind == K_RELEASE)
            return abi.encodeCall(r.registerSigned,
                (ModelRegistryV6.SignedRelease(a.subject, a.version, a.mh, a.exp, p.deadline, p.nonce), a.ownOf != bytes32(0), s));
        if (a.kind == K_REVOKE) return abi.encodeCall(r.revokeSigned, (a.mh, a.reason, p.deadline, p.nonce, s));
        if (a.kind == K_ASSIGN) return abi.encodeCall(r.assignTrackSigned, (a.group, a.gwl, p.deadline, p.nonce, s));
        return abi.encodeCall(r.rotateSigned, (ModelRegistryV6.RotateArgs(a.newSet, a.newK, a.hwA, a.hwR, a.cA, a.cR,
                                                                         p.deadline, p.nonce), s));
    }

    /// relay one action and check I1 / I3 / I4 / I6 / I7 against the ghost; returns whether the registry accepted it
    function _relay(Args memory a, Plan memory p) internal returns (bool success) {
        bytes32 signed = digest(p.kindSigned, a.ph, p.epochSigned, p.deadline, p.nonce);
        if (p.withdrawIdx >= 0) {
            address w = P[p.keys[uint256(p.withdrawIdx)]];
            bytes32 exp = digest(a.kind, a.ph, gEpoch, p.deadline, p.nonce);
            vm.prank(w);
            try r.withdraw(exp) { gWithdrawn[w][exp] = true; } catch { revert("withdraw budget"); }
        }
        bytes[] memory s = _sign(p.keys, signed, p.dup);
        bool gauth = _gAuth(a, p, signed);
        bytes32 before = _protHash();
        bytes32 gov0 = _govHash();
        uint64 ep0 = r.epoch();
        (success,) = address(r).call(_data(a, p, s));
        bytes32 after_ = _protHash();
        if (success && !gauth) _fail("I1: a call without k current-approver signatures succeeded");
        if (after_ != before && !(success && gauth)) _fail("I1: protected state changed without an authorised call");
        if (r.epoch() == ep0 && _govHash() != gov0) _fail("I6: approver set changed within an epoch");
        if (success) {
            ok++;
            _apply(a, p);
        }
        _post();
    }

    function _apply(Args memory a, Plan memory p) internal {
        bytes32 ed = digest(a.kind, a.ph, gEpoch, p.deadline, p.nonce);
        if (a.kind == K_ROTATE) {
            gClose[gEpoch] = Close(gActionSeq, gRevSeq, gChainA, gChainR, ed);
            if (a.hwA != gActionSeq || a.hwR != gRevSeq || a.cA != gChainA || a.cR != gChainR)
                _fail("I5: rotation accepted with counters / chains other than the closed epoch's");
            gDigest[gEpoch][0][gActionSeq + 1] = ed;
            gEpoch += 1;
            delete gSet;
            for (uint256 i = 0; i < a.newSet.length; i++) { gSet.push(a.newSet[i]); gSetOf[gEpoch].push(a.newSet[i]); }
            gK = a.newK;
            gKOf[gEpoch] = a.newK;
            (gActionSeq, gRevSeq, gChainA, gChainR) = (0, 0, bytes32(0), bytes32(0));
            return;
        }
        if (a.kind == K_REVOKE) {
            gRevSeq += 1;
            gChainR = keccak256(abi.encode(gChainR, ed));
            gDigest[gEpoch][1][gRevSeq] = ed;
            for (uint256 i = 0; i < NM; i++) if (mhs[i] == a.mh) gRevoked[i] = true;
            return;
        }
        gActionSeq += 1;
        gChainA = keccak256(abi.encode(gChainA, ed));
        gDigest[gEpoch][0][gActionSeq] = ed;
        if (a.kind == K_RELEASE) {
            for (uint256 i = 0; i < 5; i++) {
                if (trackAt(i) != a.track) continue;
                if (a.version <= gMaxV[i]) _fail("I3: version floor not increased by a release");
                gMaxV[i] = a.version;
                if (i < 3 && gAssigned[i]) _fail("I7: own-track release of an assigned gateway relayed");
            }
            if (r.activeRelease(a.track) != r.releaseCount()) _fail("release not active after relay");
        } else {
            for (uint256 j = 0; j < a.gwl.length; j++)
                for (uint256 i = 0; i < 3; i++)
                    if (a.gwl[j] == gws[i] && !gAssigned[i]) {
                        gAssigned[i] = true;
                        gOwnMaxAtAssign[i] = r.maxVersion(ownTrack(gws[i]));
                    }
        }
    }

    function _post() internal {
        for (uint256 i = 0; i < 5; i++)
            if (r.maxVersion(trackAt(i)) != gMaxV[i]) _fail("I3: version floor differs from the ghost (moved)");
        for (uint256 i = 0; i < NM; i++) {
            if (gRevoked[i] && !r.revokedManifest(mhs[i])) _fail("I4: revocation cleared");
            if (!gRevoked[i] && r.revokedManifest(mhs[i])) _fail("I4: revocation without an authorised call");
        }
    }

    // ------------------------------------------------------------------ honest selectors
    function hRegister(uint256 seed) external { _honest(K_RELEASE, seed); }
    function hRevoke(uint256 seed) external { _honest(K_REVOKE, seed); }
    function hAssign(uint256 seed) external { _honest(K_ASSIGN, seed); }
    function hRotate(uint256 seed) external { _honest(K_ROTATE, seed); }

    function _honest(uint8 kind, uint256 seed) internal {
        Args memory a = _args(kind, seed);
        if (!_relay(a, _honestPlan(kind, seed >> 32))) revert("honest call rejected (business rule)");
    }

    function hWithdraw(uint256 seed, bytes32 d) external {
        bytes32 before = _protHash();
        address w = P[seed % 6];
        if (seed % 3 == 0) d = digest(K_RELEASE, d, gEpoch, uint64(block.timestamp) + 600, gActionSeq + 1);
        vm.prank(w);
        try r.withdraw(d) { gWithdrawn[w][d] = true; } catch {}
        if (_protHash() != before) _fail("I1: withdraw changed protected state");
        _post();
    }

    function hWarp(uint32 dt) external {
        vm.warp(block.timestamp + dt % 2 days);
        _post();
    }

    // ------------------------------------------------------------------ adversarial selectors
    function _adv(Args memory a, Plan memory p) internal {
        if (_relay(a, p)) return;
        rejected++;
        revert("rejected");
    }

    function aTooFew(uint8 kind, uint256 seed) external {
        uint8 kd = 1 + kind % 4;
        Plan memory p = _honestPlan(kd, seed);
        p.keys = _current(seed, gK - 1);
        _adv(_args(kd, seed), p);
    }

    function aRotatedOut(uint8 kind, uint256 seed) external {
        uint8 kd = 1 + kind % 4;
        Plan memory p = _honestPlan(kd, seed);
        uint256[] memory ks = new uint256[](gK);
        uint256 c = 0;
        for (uint256 i = 0; i < 6 && c < gK; i++) if (!_inSet(P[(seed + i) % 6])) ks[c++] = (seed + i) % 6;
        uint256[] memory cur = _current(seed, gK - 1);
        for (uint256 j = 0; c < gK && j < cur.length; j++) ks[c++] = cur[j];
        assembly { mstore(ks, c) }
        p.keys = ks;
        _adv(_args(kd, seed), p);
    }

    function aWrongCounter(uint8 kind, uint256 seed) external {
        uint8 kd = 1 + kind % 4;
        Plan memory p = _honestPlan(kd, seed);
        uint256 s = _seq(kd);
        p.nonce = seed % 3 == 0 && s > 0 ? s : s + 2 + seed % 5;     // a used counter or a skipped one
        _adv(_args(kd, seed), p);
    }

    function aExpired(uint8 kind, uint256 seed) external {
        uint8 kd = 1 + kind % 4;
        Plan memory p = _honestPlan(kd, seed);
        p.deadline = uint64(block.timestamp) - 1 - uint64(seed % 86400);
        _adv(_args(kd, seed), p);
    }

    function aWithdrawn(uint8 kind, uint256 seed) external {
        uint8 kd = 1 + kind % 4;
        Plan memory p = _honestPlan(kd, seed);
        p.withdrawIdx = int256(seed % p.keys.length);
        _adv(_args(kd, seed), p);
    }

    function aWrongEpoch(uint8 kind, uint256 seed) external {
        uint8 kd = 1 + kind % 4;
        Plan memory p = _honestPlan(kd, seed);
        p.epochSigned = (seed % 2 == 0 || gEpoch == 0) ? gEpoch + 1 : gEpoch - 1;
        _adv(_args(kd, seed), p);
    }

    function aDuplicate(uint8 kind, uint256 seed) external {
        uint8 kd = 1 + kind % 4;
        Plan memory p = _honestPlan(kd, seed);
        p.keys = _current(seed, gK - 1);
        p.dup = true;                                                 // k signatures, k - 1 distinct signers
        _adv(_args(kd, seed), p);
    }

    function aCrossKind(uint8 kind, uint256 seed) external {
        uint8 kd = 1 + kind % 4;
        Plan memory p = _honestPlan(kd, seed);
        p.kindSigned = 1 + (kd + uint8(seed % 3)) % 4;                // another kind, same payload / counter
        _adv(_args(kd, seed), p);
    }

    /// an own-track release (ownOf = the gateway) of an ASSIGNED gateway, honest k signatures
    function aOwnOfAssigned(uint256 seed) external {
        uint256 i = seed % 3;
        if (!gAssigned[i]) i = (i + 1) % 3;
        if (!gAssigned[i]) i = (i + 1) % 3;
        if (!gAssigned[i]) revert("no assigned gateway yet");
        Args memory a = _args(K_RELEASE, seed);
        a.track = ownTrack(gws[i]);
        a.ownOf = gws[i];
        a.subject = gws[i];
        a.version = r.maxVersion(a.track) + 1;
        a.ph = keccak256(abi.encode(a.track, a.version, a.mh, a.exp));
        _adv(a, _honestPlan(K_RELEASE, seed));
    }

    /// an honest k-signed release of a manifest that is already REVOKED (revocation is terminal)
    function aReReleaseRevoked(uint256 seed) external {
        uint256 m = NM;
        for (uint256 j = 0; j < NM; j++) if (gRevoked[(seed + j) % NM]) { m = (seed + j) % NM; break; }
        if (m == NM) revert("no revoked manifest yet");
        Args memory a = _args(K_RELEASE, seed);
        a.mh = mhs[m];
        a.ph = keccak256(abi.encode(a.track, a.version, a.mh, a.exp));
        _adv(a, _honestPlan(K_RELEASE, seed));
    }

    /// a rotation signing stale or wrong counters / chains of the closing epoch, honest k signatures
    function aStaleRotation(uint256 seed) external {
        Args memory a = _args(K_ROTATE, seed);
        uint256 w = seed % 4;
        if (w == 0) a.hwA = gActionSeq + 1;
        else if (w == 1) a.hwR = gRevSeq + 1;
        else if (w == 2) a.cA = keccak256(abi.encode(seed));
        else a.cR = keccak256(abi.encode(seed));
        a.ph = phRotate(a.newSet, a.newK, a.hwA, a.hwR, a.cA, a.cR);
        _adv(a, _honestPlan(K_ROTATE, seed));
    }

    /// a rotation to a bad configuration (n = k, k < 2, duplicate or zero approver), honest k signatures
    function aBadConfigRotation(uint256 seed) external {
        Args memory a = _args(K_ROTATE, seed);
        uint256 w = seed % 4;
        if (w == 0) a.newK = uint8(a.newSet.length);
        else if (w == 1) a.newK = 1;
        else if (w == 2) a.newSet[1] = a.newSet[0];
        else a.newSet[2] = address(0);
        a.ph = phRotate(a.newSet, a.newK, a.hwA, a.hwR, a.cA, a.cR);
        _adv(a, _honestPlan(K_ROTATE, seed));
    }

    /// (v7: was the v6 probe selector xOwnTrackBypass) honest k signatures over a release on the OWN track of an
    /// assigned gateway, relayed with own = false (ownOf = 0) and subject = the gateway. The frozen contract derives
    /// groupTrack(subject) for own = false, so the signed payload does not match and the call must be rejected.
    function aOwnTrackRelabel(uint256 seed) external {
        uint256 i = seed % 3;
        if (!gAssigned[i]) i = (i + 1) % 3;
        if (!gAssigned[i]) i = (i + 1) % 3;
        if (!gAssigned[i]) revert("no assigned gateway yet");
        Args memory a = _args(K_RELEASE, seed);
        a.track = ownTrack(gws[i]);
        a.ownOf = bytes32(0);
        a.subject = gws[i];                              // own = false -> the contract derives groupTrack(gw)
        a.version = r.maxVersion(a.track) + 1;
        a.ph = keccak256(abi.encode(a.track, a.version, a.mh, a.exp));
        _adv(a, _honestPlan(K_RELEASE, seed));
    }

    /// (v8, TRIAGE A6) honest k current-approver signatures, right counter, live deadline, live manifest, but the
    /// version is EQUAL to the track's floor (even seeds) or LOWER than it (odd seeds, when the floor is > 0). The
    /// frozen contract reverts VersionNotIncreasing; a contract without that check accepts the equal version (a lower
    /// one then underflows in the step check), which _apply reports as "I3: version floor not increased by a release".
    function aVersionNotIncreasing(uint256 seed) external {
        Args memory a = _args(K_RELEASE, seed);
        uint64 fl = r.maxVersion(a.track);
        uint64 dec = (seed % 2 == 1 && fl > 0) ? 1 + uint64((seed >> 1) % fl) : 0;
        a.version = fl - dec;
        a.ph = keccak256(abi.encode(a.track, a.version, a.mh, a.exp));
        _adv(a, _honestPlan(K_RELEASE, seed));
    }
}

struct FuzzSelector {
    address addr;
    bytes4[] selectors;
}

contract InvariantV8 {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 constant SLOT_APPROVER_SETS = 18;          // storage layout of ModelRegistryV6 (ModelRegistryV6.json)
    HandlerV8 internal h;
    ModelRegistryV6 internal r;

    function setUp() public virtual {
        h = new HandlerV8();
        r = h.r();
    }

    function targetContracts() public view returns (address[] memory t) {
        t = new address[](1);
        t[0] = address(h);
    }

    function targetSelectors() public view virtual returns (FuzzSelector[] memory t) {
        bytes4[] memory s = new bytes4[](20);
        s[0] = HandlerV8.hRegister.selector;
        s[1] = HandlerV8.hRevoke.selector;
        s[2] = HandlerV8.hAssign.selector;
        s[3] = HandlerV8.hRotate.selector;
        s[4] = HandlerV8.hWithdraw.selector;
        s[5] = HandlerV8.hWarp.selector;
        s[6] = HandlerV8.aTooFew.selector;
        s[7] = HandlerV8.aRotatedOut.selector;
        s[8] = HandlerV8.aWrongCounter.selector;
        s[9] = HandlerV8.aExpired.selector;
        s[10] = HandlerV8.aWithdrawn.selector;
        s[11] = HandlerV8.aWrongEpoch.selector;
        s[12] = HandlerV8.aDuplicate.selector;
        s[13] = HandlerV8.aCrossKind.selector;
        s[14] = HandlerV8.aOwnOfAssigned.selector;
        s[15] = HandlerV8.aStaleRotation.selector;
        s[16] = HandlerV8.aBadConfigRotation.selector;
        s[17] = HandlerV8.aReReleaseRevoked.selector;
        s[18] = HandlerV8.aOwnTrackRelabel.selector;
        s[19] = HandlerV8.aVersionNotIncreasing.selector;
        t = new FuzzSelector[](1);
        t[0] = FuzzSelector(address(h), s);
    }

    // ------------------------------------------------------------------ storage reads (approverSets is internal)
    function _ld(uint256 slot) internal view returns (uint256) {
        return uint256(vm.load(address(r), bytes32(slot)));
    }

    function _arr(uint256 slot, uint256 i) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(slot))) + i;
    }

    function _fold(uint64 e, uint8 cls, uint256 upto) internal view returns (bytes32 c) {
        for (uint256 i = 1; i <= upto; i++) c = keccak256(abi.encode(c, r.digestAt(e, cls, i)));
    }

    function _rec(bytes32 d, bytes32 rr, bytes32 vs) internal pure returns (address) {
        uint8 v = uint8(uint256(vs) >> 255) + 27;
        bytes32 s = bytes32(uint256(vs) & ((1 << 255) - 1));
        return ecrecover(d, v, rr, s);
    }

    // ------------------------------------------------------------------ invariants
    /// I1 (+ handler-side I3, I4, I6, I7): every successful call was ghost-authorised; protected state changes only
    /// through ghost-authorised calls; floors monotone; revocations terminal; set fixed within an epoch
    function invariant_I1_ghost_accounting() public view {
        require(!h.violation(), h.why());
    }

    /// I2: chainA / chainR equal the keccak fold of digestAt[epoch][class][1..seq] (current epoch), the stored
    /// digests are exactly the ghost's relayed digests, and nothing is stored beyond the counter
    function invariant_I2_digest_chains() public view {
        uint64 E = r.epoch();
        require(E == h.gEpoch(), "I2: epoch differs from the ghost");
        require(r.actionSeq() == h.gActionSeq() && r.revSeq() == h.gRevSeq(), "I2: counters differ from the ghost");
        require(_fold(E, 0, r.actionSeq()) == r.chainA(), "I2: chainA != fold(digestAt[E][0])");
        require(_fold(E, 1, r.revSeq()) == r.chainR(), "I2: chainR != fold(digestAt[E][1])");
        require(r.chainA() == h.gChainA() && r.chainR() == h.gChainR(), "I2: chains differ from the ghost");
        for (uint256 i = 1; i <= r.actionSeq(); i++)
            require(r.digestAt(E, 0, i) == h.gDigest(E, 0, i), "I2: stored action digest is not the relayed one");
        for (uint256 i = 1; i <= r.revSeq(); i++)
            require(r.digestAt(E, 1, i) == h.gDigest(E, 1, i), "I2: stored revocation digest is not the relayed one");
        require(r.digestAt(E, 0, uint256(r.actionSeq()) + 1) == 0, "I2: action digest beyond the counter");
        require(r.digestAt(E, 1, uint256(r.revSeq()) + 1) == 0, "I2: revocation digest beyond the counter");
    }

    /// I3: version floor per track equals the ghost's (which only ever increases, checked in the handler)
    function invariant_I3_version_floor_monotone() public view {
        for (uint256 i = 0; i < 5; i++) require(r.maxVersion(h.trackAt(i)) == h.gMaxV(i), "I3: floor moved");
    }

    /// I4: a revoked manifest stays revoked
    function invariant_I4_revocation_terminal() public view {
        for (uint256 i = 0; i < 32; i++) if (h.gRevoked(i)) require(r.revokedManifest(h.mhs(i)), "I4: cleared");
    }

    /// I5: for every closed epoch e - 1 (e = 1..epoch): the stored set record e carries the ghost's set and k, the
    /// closed epoch's exact counters and digest chains (EXCLUDING the rotation itself, which the contract counts at
    /// hwA + 1 of epoch e - 1), its auth is (epoch e - 1, counter hwA + 1, deadline >= recordedAt), the rotation's
    /// digest sits at digestAt[e-1][0][hwA+1] and nothing after it, the closed epoch's digestAt folds to the signed
    /// chains, and >= k_{e-1} distinct members of set e - 1 signed the stored digest (strictly ascending signers)
    function invariant_I5_set_records() public view {
        uint64 E = r.epoch();
        for (uint64 e = 1; e <= E; e++) _checkRecord(e);
    }

    struct Rec {
        uint256 b;
        uint8 k;
        address[] appr;
        uint64 hwA;
        uint64 hwR;
        bytes32 cA;
        bytes32 cR;
        uint64 aep;
        uint64 adl;
        uint64 arec;
        uint256 anonce;
    }

    function _readRecord(uint64 e) internal view returns (Rec memory x) {
        x.b = uint256(keccak256(abi.encode(uint256(e), SLOT_APPROVER_SETS)));
        x.k = uint8(_ld(x.b));
        uint256 na = _ld(x.b + 1);
        x.appr = new address[](na);
        for (uint256 i = 0; i < na; i++) x.appr[i] = address(uint160(_ld(_arr(x.b + 1, i))));
        uint256 w2 = _ld(x.b + 2);
        (x.hwA, x.hwR) = (uint64(w2), uint64(w2 >> 64));
        (x.cA, x.cR) = (bytes32(_ld(x.b + 3)), bytes32(_ld(x.b + 4)));
        uint256 aw = _ld(x.b + 5);
        (x.aep, x.adl, x.arec) = (uint64(aw), uint64(aw >> 64), uint64(aw >> 128));
        x.anonce = _ld(x.b + 6);
    }

    function _checkRecord(uint64 e) internal view {
        Rec memory x = _readRecord(e);
        address[] memory gs = h.setOf(e);
        require(x.appr.length == gs.length && x.k == h.gKOf(e), "I5: stored set / k differ from the rotated-to set");
        for (uint256 i = 0; i < gs.length; i++) require(x.appr[i] == gs[i], "I5: stored approver differs");
        HandlerV8.Close memory c = h.closeOf(e - 1);
        require(x.hwA == c.hwA && x.hwR == c.hwR && x.cA == c.cA && x.cR == c.cR,
                "I5: record counters / chains != closed epoch");
        require(_fold(e - 1, 0, x.hwA) == x.cA && _fold(e - 1, 1, x.hwR) == x.cR,
                "I5: closed epoch digestAt != signed chains");
        require(x.aep == e - 1 && x.anonce == uint256(x.hwA) + 1 && x.adl >= x.arec,
                "I5: record auth epoch / counter / time");
        bytes32 d = h.digest(4, h.phRotate(x.appr, x.k, x.hwA, x.hwR, x.cA, x.cR), e - 1, x.adl, x.anonce);
        require(d == c.rotDigest, "I5: stored rotation is not the relayed one");
        require(r.digestAt(e - 1, 0, x.anonce) == d, "I5: rotation digest not at hwA + 1 of the closed epoch");
        require(r.digestAt(e - 1, 0, x.anonce + 1) == 0, "I5: action recorded after the rotation in a closed epoch");
        require(r.digestAt(e - 1, 1, uint256(x.hwR) + 1) == 0, "I5: revocation recorded after the rotation");
        _checkSigs(x.b + 7, d, h.setOf(e - 1), h.gKOf(e - 1));
    }

    function _checkSigs(uint256 sl, bytes32 d, address[] memory set_, uint8 kPrev) internal view {
        uint256 nw = _ld(sl);
        require(nw % 2 == 0 && nw >= 2 * uint256(kPrev), "I5: record carries fewer than k signatures");
        address last = address(0);
        uint256 good = 0;
        for (uint256 i = 0; i < nw; i += 2) {
            address s = _rec(d, bytes32(_ld(_arr(sl, i))), bytes32(_ld(_arr(sl, i + 1))));
            require(s > last, "I5: stored signers not strictly ascending");
            last = s;
            for (uint256 j = 0; j < set_.length; j++) if (set_[j] == s) good++;
        }
        require(good >= kPrev, "I5: record not k-signed by the previous set");
    }

    /// I6: no pending state exists in V6; the installed set always equals the stored k-signed record of the current
    /// epoch (epoch 0: the constructor's record), so the set cannot differ from a stored k-signed set record;
    /// isApprover agrees with the installed list for every pool key
    function invariant_I6_installed_set_is_recorded() public view {
        uint64 E = r.epoch();
        (uint8 k_, address[] memory appr,,) = r.getApproverSet(E);
        address[] memory cur = r.approvers();
        require(k_ == r.k() && appr.length == cur.length && cur.length == r.n(), "I6: installed set != record");
        for (uint256 i = 0; i < cur.length; i++) require(appr[i] == cur[i], "I6: installed approver != record");
        address[] memory gs = h.setOf(E);
        require(gs.length == cur.length && h.gK() == k_, "I6: installed set != ghost");
        for (uint256 i = 0; i < 6; i++) {
            address p = h.pool(i);
            bool inCur = false;
            for (uint256 j = 0; j < cur.length; j++) if (cur[j] == p) inCur = true;
            require(r.isApprover(p) == inCur, "I6: isApprover disagrees with the installed list");
        }
    }

    /// I7: an assigned gateway never gets an own-track release relayed (its own-track floor is frozen at assignment)
    function invariant_I7_assigned_no_own_release() public view {
        for (uint256 i = 0; i < 3; i++)
            if (h.gAssigned(i))
                require(r.maxVersion(h.ownTrack(h.gws(i))) == h.gOwnMaxAtAssign(i),
                        "I7: own-track release of an assigned gateway");
    }

    /// I8: n >= k + 1 and k >= 2 always (n <= 32)
    function invariant_I8_quorum_config() public view {
        require(r.k() >= 2 && uint256(r.k()) + 1 <= r.n() && r.n() <= 32, "I8: k / n out of range");
        require(r.approvers().length == r.n(), "I8: n != approver list length");
    }

    function test_setup_sanity() public view {
        require(r.n() == 3 && r.k() == 2 && r.epoch() == 0);
    }
}

/// Deterministic check of the FIXED behaviour (replaces the stale v6 test FindingV6OwnTrackBypass, which asserted that
/// the bypass exists and therefore fails on the frozen contract). On the frozen ModelRegistryV6.sol an own-track
/// release of an ASSIGNED gateway is REJECTED on both relay paths: the guarded path (own = true) reverts with
/// OwnTrackOfAssignedGateway(gateway), and the relabelled path of the v6 probe (own = false, subject = gateway, k
/// signatures over the OWN-track payload) reverts because the contract derives groupTrack(subject), so the signatures
/// do not recover to approvers. Controls: the same own-track release is ACCEPTED before the assignment (so the
/// rejection is caused by the assignment, not by a broken signing harness), and a correctly signed group-namespace
/// release with subject = gateway lands on groupTrack(gateway), never on the gateway's own track.
contract FixedV8OwnTrackRejected {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint8 constant K_RELEASE = 1;
    uint8 constant K_ASSIGN = 3;
    bytes32 constant GW = keccak256("fixed-v7-gateway");
    bytes32 constant GROUP = bytes32("groupA");

    ModelRegistryV6 internal r;
    uint256[3] internal pk;                            // sorted so that vm.addr(pk[i]) is strictly ascending

    function setUp() public {
        vm.warp(1_700_000_000);
        for (uint256 i = 0; i < 3; i++)
            pk[i] = uint256(keccak256(abi.encode("p4-v7-fixed-approver", i))) % 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140 + 1;
        for (uint256 i = 1; i < 3; i++)
            for (uint256 j = i; j > 0 && vm.addr(pk[j]) < vm.addr(pk[j - 1]); j--) (pk[j], pk[j - 1]) = (pk[j - 1], pk[j]);
        address[] memory a = new address[](3);
        for (uint256 i = 0; i < 3; i++) a[i] = vm.addr(pk[i]);
        r = new ModelRegistryV6(a, 2, 86400, 3);
    }

    function _sigs(bytes32 d) internal returns (bytes[] memory s) {
        s = new bytes[](2);                            // k = 2 current approvers, ascending
        for (uint256 i = 0; i < 2; i++) {
            (uint8 v, bytes32 rr, bytes32 ss) = vm.sign(pk[i], d);
            s[i] = abi.encodePacked(rr, ss, v);
        }
    }

    /// relay a k-signed release whose SIGNED payload names `signedTrack`, with (subject, own) as relayed arguments
    function _release(bytes32 subject, bool own, bytes32 signedTrack, uint64 version, bytes32 mh)
        internal returns (bool ok, bytes memory ret)
    {
        uint64 exp = uint64(block.timestamp) + 1 days;
        uint64 dl = uint64(block.timestamp) + 600;
        uint256 nonce = uint256(r.actionSeq()) + 1;
        bytes32 d = r.actionDigest(K_RELEASE, r.payloadRelease(signedTrack, version, mh, exp), r.epoch(), dl, nonce);
        (ok, ret) = address(r).call(abi.encodeCall(r.registerSigned,
            (ModelRegistryV6.SignedRelease(subject, version, mh, exp, dl, nonce), own, _sigs(d))));
    }

    function _assign(bytes32 gw) internal {
        bytes32[] memory g = new bytes32[](1);
        g[0] = gw;
        uint64 dl = uint64(block.timestamp) + 600;
        uint256 nonce = uint256(r.actionSeq()) + 1;
        bytes32 d = r.actionDigest(K_ASSIGN, r.payloadAssign(GROUP, g), r.epoch(), dl, nonce);
        r.assignTrackSigned(GROUP, g, dl, nonce, _sigs(d));
    }

    function _sel(bytes memory ret) internal pure returns (bytes4 s) {
        require(ret.length >= 4, "no custom error returned");
        assembly { s := mload(add(ret, 32)) }
    }

    function test_FIXED_ownTrack_release_of_assigned_gateway_rejected() public {
        bytes32 own = r.ownTrack(GW);
        // control: before the assignment, the k-signed own-track release is accepted
        (bool ok, bytes memory ret) = _release(GW, true, own, 1, keccak256("m1"));
        require(ok, "control: own-track release before assignment rejected");
        uint256 id1 = r.activeRelease(own);
        require(r.maxVersion(own) == 1 && id1 == 1, "control: own track not set");
        _assign(GW);
        require(r.trackOf(GW) == r.groupTrack(GROUP), "setup: gateway not assigned");
        uint64 seq0 = r.actionSeq();

        // (1) guarded path: own = true -> OwnTrackOfAssignedGateway(GW)
        (ok, ret) = _release(GW, true, own, 2, keccak256("m2"));
        require(!ok, "FIXED (1): own-track release of an assigned gateway accepted (own = true)");
        require(keccak256(ret) == keccak256(abi.encodeWithSelector(ModelRegistryV6.OwnTrackOfAssignedGateway.selector, GW)),
                "FIXED (1): wrong revert reason");

        // (2) relabelled path (the v6 probe): own = false, subject = GW, k signatures over the OWN-track payload
        (ok, ret) = _release(GW, false, own, 2, keccak256("m2"));
        require(!ok, "FIXED (2): own-track release of an assigned gateway accepted (own = false relabel)");
        bytes4 e = _sel(ret);
        require(e == ModelRegistryV6.SignerNotApprover.selector || e == ModelRegistryV6.BadSignatureOrder.selector
                || e == ModelRegistryV6.InvalidSignature.selector, "FIXED (2): rejected for an unexpected reason");

        // the gateway's own track is untouched by both attempts
        require(r.maxVersion(own) == 1 && r.activeRelease(own) == id1 && r.releaseCount() == 1 && r.actionSeq() == seq0,
                "FIXED: own track or counters changed by a rejected attempt");

        // (3) a correctly signed group-namespace release with subject = GW lands on groupTrack(GW), not on ownTrack(GW)
        bytes32 gt = r.groupTrack(GW);
        (ok, ret) = _release(GW, false, gt, 1, keccak256("m3"));
        require(ok, "control (3): group-namespace release rejected");
        require(r.maxVersion(gt) == 1 && r.activeRelease(gt) == 2, "control (3): group track not set");
        require(r.maxVersion(own) == 1 && r.activeRelease(own) == id1, "FIXED (3): group-namespace release moved the own track");
    }

    /// the exact call sequence of the stale v6 test, through the v7 handler: both relay paths are rejected, the own
    /// track keeps floor 0 and the handler's ghost model flags no violation
    function test_FIXED_handler_sequence_rejected() public {
        HandlerV8 h = new HandlerV8();
        ModelRegistryV6 hr = h.r();
        h.hAssign(0);                                   // seed 0: groupA, mask 1 -> gws[0] assigned
        require(h.gAssigned(0), "setup: gateway 0 not assigned");
        bytes32 own = h.ownTrack(h.gws(0));
        bool accepted1 = true;
        try h.aOwnOfAssigned(0) {} catch { accepted1 = false; }
        require(!accepted1, "FIXED: guarded path accepted");
        bool accepted2 = true;
        try h.aOwnTrackRelabel(0) {} catch { accepted2 = false; }
        require(!accepted2, "FIXED: relabelled path (v6 probe bypass) accepted");
        require(hr.maxVersion(own) == 0 && hr.activeRelease(own) == 0, "FIXED: own track of the assigned gateway moved");
        require(hr.trackOf(h.gws(0)) != bytes32(0), "gateway no longer assigned");
        require(!h.violation(), h.why());
    }
}

/// (v8, TRIAGE A6) Deterministic check of the anti-rollback rule on the frozen contract: after a release of version 5
/// on an own track, k-signed releases of version 5 (equal) and 3 (lower) with the right counter and a live deadline are
/// REJECTED with VersionNotIncreasing(version, 5); the floor, the active release and the counters do not move.
/// Control: version 6 is accepted (so the rejection is caused by the version, not by a broken signing harness).
contract FixedV8VersionNotIncreasing {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint8 constant K_RELEASE = 1;
    bytes32 constant GW = keccak256("fixed-v8-gateway");

    ModelRegistryV6 internal r;
    uint256[3] internal pk;

    function setUp() public {
        vm.warp(1_700_000_000);
        for (uint256 i = 0; i < 3; i++)
            pk[i] = uint256(keccak256(abi.encode("p4-v8-fixed-approver", i))) % 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140 + 1;
        for (uint256 i = 1; i < 3; i++)
            for (uint256 j = i; j > 0 && vm.addr(pk[j]) < vm.addr(pk[j - 1]); j--) (pk[j], pk[j - 1]) = (pk[j - 1], pk[j]);
        address[] memory a = new address[](3);
        for (uint256 i = 0; i < 3; i++) a[i] = vm.addr(pk[i]);
        r = new ModelRegistryV6(a, 2, 86400, 3);
    }

    function _release(uint64 version, bytes32 mh) internal returns (bool ok, bytes memory ret) {
        bytes32 own = r.ownTrack(GW);
        uint64 exp = uint64(block.timestamp) + 1 days;
        uint64 dl = uint64(block.timestamp) + 600;
        uint256 nonce = uint256(r.actionSeq()) + 1;
        bytes32 d = r.actionDigest(K_RELEASE, r.payloadRelease(own, version, mh, exp), r.epoch(), dl, nonce);
        bytes[] memory s = new bytes[](2);
        for (uint256 i = 0; i < 2; i++) {
            (uint8 v, bytes32 rr, bytes32 ss) = vm.sign(pk[i], d);
            s[i] = abi.encodePacked(rr, ss, v);
        }
        (ok, ret) = address(r).call(abi.encodeCall(r.registerSigned,
            (ModelRegistryV6.SignedRelease(GW, version, mh, exp, dl, nonce), true, s)));
    }

    function test_FIXED_equal_and_lower_version_rejected() public {
        bytes32 own = r.ownTrack(GW);
        (bool ok,) = _release(5, keccak256("m5"));
        require(ok, "control: first release rejected");
        uint256 id = r.activeRelease(own);
        uint64 seq0 = r.actionSeq();
        bytes memory ret;
        (ok, ret) = _release(5, keccak256("m5b"));
        require(!ok, "FIXED: equal version accepted");
        require(keccak256(ret) == keccak256(abi.encodeWithSelector(ModelRegistryV6.VersionNotIncreasing.selector,
                                                                   uint64(5), uint64(5))), "FIXED: equal: wrong reason");
        (ok, ret) = _release(3, keccak256("m3"));
        require(!ok, "FIXED: lower version accepted");
        require(keccak256(ret) == keccak256(abi.encodeWithSelector(ModelRegistryV6.VersionNotIncreasing.selector,
                                                                   uint64(3), uint64(5))), "FIXED: lower: wrong reason");
        require(r.maxVersion(own) == 5 && r.activeRelease(own) == id && r.actionSeq() == seq0 && r.releaseCount() == 1,
                "FIXED: floor / active release / counter moved by a rejected release");
        (ok,) = _release(6, keccak256("m6"));
        require(ok && r.maxVersion(own) == 6, "control: higher version rejected");
    }
}
