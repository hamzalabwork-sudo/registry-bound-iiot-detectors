// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "registry/ModelRegistryV2.sol";

/// An approver key that the test controls (an honest approver in setUp, never targeted by the fuzzer).
contract Approver {
    function proposeRelease(ModelRegistryV2 r, bytes32 gw, uint64 v, bytes32 mh, uint64 exp) external returns (uint256) {
        return r.proposeRelease(gw, v, mh, exp, true);
    }
    function approve(ModelRegistryV2 r, uint256 id) external { r.approve(id); }
}

/// The single compromised approver: every external function is a fuzzer action with arbitrary arguments.
contract Compromised {
    ModelRegistryV2 public r;
    bytes32 public gw;
    uint256 public calls;
    constructor(bytes32 gw_) { gw = gw_; }
    function setRegistry(ModelRegistryV2 r_) external { require(address(r) == address(0)); r = r_; }
    function propose(uint64 v, bytes32 mh, uint64 dt, bool act) external {
        calls++;
        try r.proposeRelease(gw, v, mh == bytes32(0) ? bytes32(uint256(7)) : mh, uint64(block.timestamp) + 1 + dt % 1e6, act) {} catch {}
    }
    function proposeMax(bytes32 mh) external {
        calls++;
        try r.proposeRelease(gw, type(uint64).max, mh == bytes32(0) ? bytes32(uint256(9)) : mh, uint64(block.timestamp) + 100, true) {} catch {}
    }
    function approveAny(uint256 id) external { calls++; try r.approve(id % (r.actionCount() + 2)) {} catch {} }
    function revoke(uint256 id) external { calls++; try r.proposeRevoke(id % 4, bytes32(0)) {} catch {} }
    function activate(uint256 id) external { calls++; try r.proposeActivate(id % 4) {} catch {} }
    function clear(uint256 id) external { calls++; try r.proposeClearSuspect(id % 4) {} catch {} }
    function flag(uint256 id) external { calls++; try r.flagSuspect(id % 4, bytes32(0)) {} catch {} }
    function rotate(address other, uint8 k) external {
        calls++;
        address[] memory a = new address[](2);
        a[0] = address(this); a[1] = other == address(0) || other == address(this) ? address(0xBEEF) : other;
        try r.proposeRotation(a, k % 3) {} catch {}
    }
    function cancel() external { calls++; try r.proposeCancelRotation() {} catch {} }
    function execRotation() external { calls++; try r.executeRotation() {} catch {} }
    function heartbeat() external { calls++; r.heartbeat(); }
    function signedAlone(uint64 v, bytes32 mh, uint256 nonce, bytes calldata sig) external {
        calls++;
        bytes[] memory s = new bytes[](1);
        s[0] = sig;
        try r.registerSigned(gw, v, mh, uint64(block.timestamp) + 100, true, nonce, s) {} catch {}
    }
}

contract InvariantV2 {
    ModelRegistryV2 r;
    Approver a0;
    Approver a1;
    Compromised bad;
    bytes32 constant GW = keccak256("gw");
    bytes32 constant MH = keccak256("manifest-1");
    uint256 rid;

    function setUp() public {
        a0 = new Approver();
        a1 = new Approver();
        bad = new Compromised(GW);
        address[] memory ap = new address[](3);
        ap[0] = address(a0); ap[1] = address(a1); ap[2] = address(bad);
        r = new ModelRegistryV2(ap, 2, 600, 3600);
        bad.setRegistry(r);
        uint256 aid = a0.proposeRelease(r, GW, 1, MH, uint64(block.timestamp) + 30 days);
        a1.approve(r, aid);
        rid = r.activeRelease(GW);
        require(rid != 0, "setup");
    }

    function targetContracts() public view returns (address[] memory t) {
        t = new address[](1);
        t[0] = address(bad);
    }

    function invariant_active_release_unchanged() public view {
        require(r.activeRelease(GW) == rid, "active release changed by one key");
    }

    function invariant_version_floor_unchanged() public view {
        require(r.maxVersion(GW) == 1, "version floor moved by one key");
    }

    function invariant_verify_ok_or_suspect() public view {
        uint8 c = r.verify(GW, MH, uint64(block.timestamp)).code;
        require(c == 0 || c == 8, "verify changed by one key");
    }

    function invariant_no_rotation() public view {
        require(r.epoch() == 0 && r.rotationExecutableAt() == 0 && r.isApprover(address(a0)) && r.n() == 3,
                "approver set changed by one key");
    }

    function invariant_manifest_not_revoked() public view {
        require(!r.revokedManifest(GW, MH), "revoked by one key");
    }

    function test_setup_sanity() public view {
        require(r.verify(GW, MH, uint64(block.timestamp)).code == 0);
    }
}
