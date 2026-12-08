// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "registry/ModelRegistryV4.sol";

interface HVm {
    function warp(uint256) external;
    function sign(uint256 pk, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 pk) external returns (address);
    function assume(bool) external;
}

/// Bounded symbolic checks (Halmos) of the round-3 contract findings on ModelRegistryV4. Each check_ function is a
/// fixed action sequence whose ARGUMENTS (tracks, gateways, manifests, versions, expiry times, nonces, time) are
/// symbolic: Halmos proves the assertions for all argument values (within the loop bound), or returns a counterexample.
/// Not a proof of the contract over arbitrary action sequences (stated limit).
contract HalmosV4 {
    HVm constant vm = HVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    ModelRegistryV4 r;
    uint256 constant P0 = 0xA11CE;
    uint256 constant P1 = 0xB0B;
    uint256 constant P2 = 0xBAD;
    address a0;
    address a1;
    address a2;

    function setUp() public {
        a0 = 0xe05fcC23807536bEe418f142D19fa0d21BB0cfF7; a1 = 0x0376AAc07Ad725E01357B1725B5ceC61aE10473c;
        a2 = 0x63f98F6e9Cc0cA72E9e88d559A1fe7070d03A869;                      // addresses of P0, P1, P2
        address[] memory ap = new address[](3);
        ap[0] = a0; ap[1] = a1; ap[2] = a2;
        r = new ModelRegistryV4(ap, 2, 600, 3600, 86400, 3, 86400, 86400, 10);
        vm.warp(1_700_000_000);
    }

    function _sigs(uint8 kind, bytes32 ph, uint64 dl, uint256 nonce) internal returns (bytes[] memory s) {
        bytes32 d = r.actionDigest(kind, ph, r.epoch(), dl, nonce);
        (uint256 lo, uint256 hi) = a0 < a1 ? (P0, P1) : (P1, P0);
        s = new bytes[](2);
        (uint8 v, bytes32 rr, bytes32 ss) = vm.sign(lo, d);
        s[0] = abi.encodePacked(rr, ss, v);
        (v, rr, ss) = vm.sign(hi, d);
        s[1] = abi.encodePacked(rr, ss, v);
    }

    function _release(bytes32 t, uint64 v, bytes32 mh, uint64 exp, bool act, uint256 nonce) internal returns (bool) {
        uint64 dl = uint64(block.timestamp) + 600;
        ModelRegistryV4.SignedRelease memory q = ModelRegistryV4.SignedRelease(t, v, mh, exp, act, dl, nonce);
        bytes[] memory s = _sigs(1, r.payloadRelease(t, v, mh, exp, act), dl, nonce);
        try r.registerSigned(q, s) { return true; } catch { return false; }
    }

    /// A1: staging a renewal of the active manifest never turns the active release into NOT_ACTIVE
    function check_A1_staged_renewal(bytes32 gw, bytes32 mh, uint64 exp1, uint64 exp2, uint64 t) public {
        vm.assume(gw != bytes32(0) && mh != bytes32(0));
        vm.assume(exp1 > block.timestamp && exp2 > block.timestamp);
        vm.assume(_release(gw, 1, mh, exp1, true, 1));
        vm.assume(_release(gw, 2, mh, exp2, false, 2));
        uint8 c = r.verify(gw, mh, t).code;
        uint64 tn = t > uint64(block.timestamp) ? t : uint64(block.timestamp);
        assert(tn >= exp1 ? c == 3 : (c == 0 || c == 8));
    }

    /// A2a: a revocation is global: the manifest is REVOKED for any gateway, active on no track, never re-released
    function check_A2_revocation_global(bytes32 t1, bytes32 t2, bytes32 gwx, bytes32 mh, uint64 exp, uint64 v3)
        public
    {
        vm.assume(t1 != t2 && t1 != bytes32(0) && t2 != bytes32(0) && mh != bytes32(0));
        vm.assume(exp > block.timestamp);
        vm.assume(_release(t1, 1, mh, exp, true, 1));
        vm.assume(_release(t2, 1, mh, exp, true, 2));
        uint64 dl = uint64(block.timestamp) + 600;
        bytes[] memory s = _sigs(3, r.payloadRevoke(mh, "x"), dl, 3);
        r.revokeSigned(mh, "x", dl, 3, s);
        assert(r.activeRelease(t1) == 0 && r.activeRelease(t2) == 0);
        assert(r.verify(gwx, mh, uint64(block.timestamp)).code == 4);
        assert(!_release(t1, v3, mh, exp, false, 4));
    }

    /// A2b: an assignment never moves a gateway to a lower active version
    function check_A2_assignment_floor(bytes32 gw, bytes32 g, bytes32 m1, bytes32 m2, uint64 v1, uint64 v2,
                                       uint64 exp) public
    {
        vm.assume(gw != g && gw != bytes32(0) && g != bytes32(0) && m1 != bytes32(0) && m2 != bytes32(0));
        vm.assume(exp > block.timestamp);
        vm.assume(_release(gw, v1, m1, exp, true, 1));
        vm.assume(_release(g, v2, m2, exp, true, 2));
        bytes32[] memory gws = new bytes32[](1);
        gws[0] = gw;
        uint64 dl = uint64(block.timestamp) + 600;
        bytes[] memory s = _sigs(8, r.payloadAssign(g, gws), dl, 3);
        try r.assignTrackSigned(g, gws, dl, 3, s) {
            ModelRegistryV4.VerifyResult memory v = r.verify(gw, m2, uint64(block.timestamp));
            assert(v.activeVersion >= v1);
        } catch {}
    }

    /// A3: a release bundle with nonce n never blocks a revocation bundle with the same nonce
    function check_A3_nonce_spaces(bytes32 gw, bytes32 mh, uint256 n, uint64 exp) public {
        vm.assume(gw != bytes32(0) && mh != bytes32(0) && exp > block.timestamp);
        vm.assume(_release(gw, 1, mh, exp, true, n));
        uint64 dl = uint64(block.timestamp) + 600;
        bytes[] memory s = _sigs(3, r.payloadRevoke(mh, "y"), dl, n);
        r.revokeSigned(mh, "y", dl, n, s);
        assert(r.revokedManifest(mh));
    }

    /// single key: one approver's signature never authorises a release, whatever the arguments
    function check_single_signature_never_releases(bytes32 t, uint64 v, bytes32 mh, uint64 exp, bool act,
                                                   uint256 nonce) public
    {
        uint64 dl = uint64(block.timestamp) + 600;
        bytes32 d = r.actionDigest(1, r.payloadRelease(t, v, mh, exp, act), r.epoch(), dl, nonce);
        (uint8 vv, bytes32 rr, bytes32 ss) = vm.sign(P2, d);
        bytes[] memory s = new bytes[](1);
        s[0] = abi.encodePacked(rr, ss, vv);
        ModelRegistryV4.SignedRelease memory q = ModelRegistryV4.SignedRelease(t, v, mh, exp, act, dl, nonce);
        try r.registerSigned(q, s) { assert(false); } catch {}
    }
}
