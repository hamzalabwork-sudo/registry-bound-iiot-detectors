// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title ModelRegistryV2 - quorum-governed model releases per IIoT gateway (revision of ModelRegistry v1)
/// @notice A release binds one gateway (bytes32 id) to one manifest hash (SHA-256 of the canonical manifest).
///
/// Invariant (the design goal of v2, tested in tests/test_registry_v2.py):
///   no single approver key can change what verify() answers for any gateway, except raising a
///   time-bounded SUSPECT flag (an alert, not a stop) once per release.
///
/// Every state change that decides what a gateway may run needs k distinct approvals, given either
/// on chain (propose*/approve: one transaction per approver, each approval emits ActionApproved) or as
/// k EIP-712 signatures relayed in one transaction (registerSigned / revokeSigned: each valid signer is
/// emitted in ReleaseApprovedBy / ReleaseRevokedBy). Nothing is reserved before the quorum is reached:
///   - the per-gateway version floor (maxVersion) and the manifest record are written only when a release
///     reaches k approvals (v1: at a single approver's proposal -> version burn and manifest squatting);
///   - versions may advance by at most MAX_VERSION_STEP per approved release;
///   - a manifest that was approved before and is not revoked can be approved again under a new version
///     and expiry (renewal / deliberate roll-back with k approvals; v1 forbade any re-use);
///   - revocation (of any release, in particular the active one) needs k approvals and is terminal for that
///     (gateway, manifest) pair; a single approver can only flag a release SUSPECT for suspectTtl seconds
///     (once per approver and release); k approvals clear the flag;
///   - activation is part of what the quorum approves: activateNow is signed / proposed, a staged release
///     is activated by a separate k-approved Activate action (v1: any relayer chose activateNow);
///   - approver rotation (new set, new k) needs k approvals of the current set and takes effect after
///     rotationDelay seconds (anyone may execute it then; k approvals may cancel it before). Rotation bumps
///     `epoch`; pending actions and signatures of an older epoch are void.
/// Signatures: EIP-712 typed data, domain {name "ModelRegistry", version "2", chainId, verifyingContract};
/// the struct covers gateway, version, manifest hash, expiry, activateNow, epoch and a one-time nonce.
/// heartbeat(): anyone may send it; on a chain that mints blocks on demand (PureChain) periodic heartbeats
/// make block.timestamp a freshness signal the loader can check (max block age).
contract ModelRegistryV2 {
    // ------------------------------------------------------------------ types
    enum Status { None, Approved, Active, Superseded, Revoked }
    enum Kind { None, Release, Activate, Revoke, ClearSuspect, Rotate, CancelRotation }

    struct Release {
        bytes32 gateway;
        bytes32 manifestHash;
        uint64 version;
        uint64 expiresAt;
        uint64 approvedAt;
        uint64 activatedAt;
        Status status;
        uint8 approvals;
    }

    struct Action {
        Kind kind;
        uint64 epoch;
        uint8 approvals;
        bool done;
        address proposer;
        bytes payload;
        address[] approvedBy;
    }

    struct VerifyResult {
        uint8 code;
        uint256 id;               // release of this manifest (latest record), 0 = none
        uint64 version;
        uint64 expiresAt;
        uint64 suspectUntil;
        uint256 activeId;
        bytes32 activeManifest;
        uint64 activeVersion;
        uint64 epoch;
        uint256 blockNumber;
        uint256 blockTimestamp;
    }

    // verify() result codes (6 STALE and 7 LOG_INVALID are client-side codes)
    uint8 public constant OK = 0;
    uint8 public constant NO_ACTIVE = 1;
    uint8 public constant MISMATCH = 2;
    uint8 public constant EXPIRED = 3;
    uint8 public constant REVOKED = 4;
    uint8 public constant NOT_ACTIVE = 5;
    uint8 public constant SUSPECT = 8;

    uint64 public constant MAX_VERSION_STEP = 1000;

    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant RELEASE_TYPEHASH = keccak256(
        "Release(bytes32 gateway,uint64 version,bytes32 manifestHash,uint64 expiresAt,bool activateNow,uint64 epoch,uint256 nonce)");
    bytes32 public constant REVOKE_TYPEHASH =
        keccak256("Revoke(uint256 releaseId,bytes32 gateway,bytes32 manifestHash,uint64 epoch,uint256 nonce)");

    // ------------------------------------------------------------------ state
    uint8 public k;
    uint8 public n;
    uint64 public epoch;
    uint64 public immutable suspectTtl;
    uint64 public immutable rotationDelay;
    mapping(address => bool) public isApprover;
    address[] private approverList;

    uint256 public releaseCount;
    mapping(uint256 => Release) public releases;
    mapping(bytes32 => uint256) public activeRelease;                          // gateway -> release id
    mapping(bytes32 => uint64) public maxVersion;                              // highest APPROVED version
    mapping(bytes32 => mapping(bytes32 => uint256)) public releaseOf;          // latest release of a manifest
    mapping(bytes32 => mapping(bytes32 => bool)) public revokedManifest;
    mapping(uint256 => mapping(address => bool)) public releaseApprovedBy;
    mapping(uint256 => uint64) public suspectUntil;
    mapping(uint256 => mapping(address => bool)) public hasFlagged;

    uint256 public actionCount;
    mapping(uint256 => Action) private actions;
    mapping(uint256 => mapping(address => bool)) public hasApprovedAction;
    mapping(uint256 => bool) public nonceUsed;

    address[] private pendingApprovers;
    uint8 public pendingK;
    uint64 public rotationExecutableAt;          // 0 = no rotation pending

    uint64 public lastHeartbeat;

    // ------------------------------------------------------------------ events
    event ActionProposed(uint256 indexed actionId, Kind kind, address indexed proposer, uint64 epoch, bytes payload);
    event ActionApproved(uint256 indexed actionId, address indexed approver, uint8 approvals);
    event ActionExecuted(uint256 indexed actionId, Kind kind);
    event ReleaseCreated(uint256 indexed id, bytes32 indexed gateway, uint64 version, bytes32 manifestHash,
                         uint64 expiresAt, bool activateNow, uint256 actionId);
    event ReleaseApprovedBy(uint256 indexed id, address indexed approver);
    event ReleaseActivated(uint256 indexed id, bytes32 indexed gateway, uint64 version, bytes32 manifestHash,
                           uint256 previousId);
    event ReleaseSuperseded(uint256 indexed id, bytes32 indexed gateway, uint256 byId);
    event ReleaseRevoked(uint256 indexed id, bytes32 indexed gateway, bytes32 reason, bool wasActive, uint256 actionId);
    event ReleaseRevokedBy(uint256 indexed id, address indexed approver);
    event SuspectRaised(uint256 indexed id, bytes32 indexed gateway, address indexed approver, bytes32 reason,
                        uint64 until);
    event SuspectCleared(uint256 indexed id, uint256 actionId);
    event RotationScheduled(uint256 indexed actionId, address[] approvers, uint8 k, uint64 executableAt);
    event RotationCancelled(uint256 indexed actionId);
    event RotationExecuted(uint64 epoch, address[] approvers, uint8 k);
    event Heartbeat(address indexed from, uint64 timestamp);

    // ------------------------------------------------------------------ errors
    error NotApprover();
    error BadConfig();
    error ZeroHash();
    error VersionNotIncreasing(uint64 version, uint64 maxSoFar);
    error VersionStepTooLarge(uint64 version, uint64 maxSoFar);
    error AlreadyExpired();
    error ManifestRevoked();
    error WrongStatus(Status status);
    error UnknownRelease();
    error UnknownAction();
    error ActionDone();
    error StaleEpoch(uint64 actionEpoch, uint64 epoch);
    error AlreadyApproved();
    error AlreadyFlagged();
    error NotNewerThanActive(uint64 version, uint64 activeVersion);
    error TooFewSignatures(uint256 valid, uint8 k);
    error BadSignatureOrder();
    error InvalidSignature(uint256 index);
    error SignerNotApprover(address signer);
    error NonceUsed(uint256 nonce);
    error RotationPending();
    error NoRotationPending();
    error RotationNotReady(uint64 executableAt);
    error BadKind();

    modifier onlyApprover() {
        if (!isApprover[msg.sender]) revert NotApprover();
        _;
    }

    constructor(address[] memory approvers_, uint8 k_, uint64 suspectTtl_, uint64 rotationDelay_) {
        _setApprovers(approvers_, k_);
        suspectTtl = suspectTtl_;
        rotationDelay = rotationDelay_;
    }

    // ================================================================== on-chain approval path
    function proposeRelease(bytes32 gateway, uint64 version, bytes32 manifestHash, uint64 expiresAt, bool activateNow)
        external onlyApprover returns (uint256)
    {
        if (manifestHash == bytes32(0)) revert ZeroHash();
        if (expiresAt <= block.timestamp) revert AlreadyExpired();
        return _propose(Kind.Release, abi.encode(gateway, version, manifestHash, expiresAt, activateNow));
    }

    function proposeActivate(uint256 releaseId) external onlyApprover returns (uint256) {
        if (releases[releaseId].status == Status.None) revert UnknownRelease();
        return _propose(Kind.Activate, abi.encode(releaseId));
    }

    function proposeRevoke(uint256 releaseId, bytes32 reason) external onlyApprover returns (uint256) {
        if (releases[releaseId].status == Status.None) revert UnknownRelease();
        return _propose(Kind.Revoke, abi.encode(releaseId, reason));
    }

    function proposeClearSuspect(uint256 releaseId) external onlyApprover returns (uint256) {
        if (releases[releaseId].status == Status.None) revert UnknownRelease();
        return _propose(Kind.ClearSuspect, abi.encode(releaseId));
    }

    function proposeRotation(address[] calldata newApprovers, uint8 newK) external onlyApprover returns (uint256) {
        _checkConfig(newApprovers, newK);
        return _propose(Kind.Rotate, abi.encode(newApprovers, newK));
    }

    function proposeCancelRotation() external onlyApprover returns (uint256) {
        if (rotationExecutableAt == 0) revert NoRotationPending();
        return _propose(Kind.CancelRotation, "");
    }

    /// @notice Approve a pending action of the current epoch; the k-th approval executes it (and reverts
    ///         with the execution error if the action is no longer valid, e.g. a newer release was approved).
    function approve(uint256 actionId) external onlyApprover {
        Action storage a = actions[actionId];
        if (a.kind == Kind.None) revert UnknownAction();
        if (a.done) revert ActionDone();
        if (a.epoch != epoch) revert StaleEpoch(a.epoch, epoch);
        if (hasApprovedAction[actionId][msg.sender]) revert AlreadyApproved();
        _approveAction(actionId, a);
    }

    // ================================================================== signature path (EIP-712)
    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("ModelRegistry"), keccak256("2"), block.chainid,
                                    address(this)));
    }

    function releaseDigest(bytes32 gateway, uint64 version, bytes32 manifestHash, uint64 expiresAt, bool activateNow,
                           uint64 epoch_, uint256 nonce) public view returns (bytes32)
    {
        bytes32 s = keccak256(abi.encode(RELEASE_TYPEHASH, gateway, version, manifestHash, expiresAt, activateNow,
                                         epoch_, nonce));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), s));
    }

    function revokeDigest(uint256 releaseId, bytes32 gateway, bytes32 manifestHash, uint64 epoch_, uint256 nonce)
        public view returns (bytes32)
    {
        bytes32 s = keccak256(abi.encode(REVOKE_TYPEHASH, releaseId, gateway, manifestHash, epoch_, nonce));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), s));
    }

    /// @notice Register (and, if signed so, activate) a release with k approver signatures. Anyone may relay;
    ///         the relayer cannot change any field (all are signed) and the nonce makes the bundle one-time.
    function registerSigned(bytes32 gateway, uint64 version, bytes32 manifestHash, uint64 expiresAt, bool activateNow,
                            uint256 nonce, bytes[] calldata sigs) external returns (uint256 id)
    {
        if (nonceUsed[nonce]) revert NonceUsed(nonce);
        nonceUsed[nonce] = true;
        if (manifestHash == bytes32(0)) revert ZeroHash();
        if (expiresAt <= block.timestamp) revert AlreadyExpired();
        address[] memory signers =
            _checkSigs(releaseDigest(gateway, version, manifestHash, expiresAt, activateNow, epoch, nonce), sigs);
        id = _materialize(gateway, version, manifestHash, expiresAt, activateNow, 0, signers);
    }

    function revokeSigned(uint256 releaseId, bytes32 reason, uint256 nonce, bytes[] calldata sigs) external {
        if (nonceUsed[nonce]) revert NonceUsed(nonce);
        nonceUsed[nonce] = true;
        Release storage r = releases[releaseId];
        if (r.status == Status.None) revert UnknownRelease();
        address[] memory signers = _checkSigs(revokeDigest(releaseId, r.gateway, r.manifestHash, epoch, nonce), sigs);
        _revoke(releaseId, reason, 0);
        for (uint256 i = 0; i < signers.length; i++) emit ReleaseRevokedBy(releaseId, signers[i]);
    }

    // ================================================================== single-approver actions
    /// @notice One approver raises a time-bounded alert on a release (the loader alerts the operator but keeps
    ///         running). Once per approver and release, so a stolen key can cause at most n * suspectTtl of
    ///         alert time per release and never a stop.
    function flagSuspect(uint256 releaseId, bytes32 reason) external onlyApprover {
        Release storage r = releases[releaseId];
        if (r.status == Status.None) revert UnknownRelease();
        if (r.status == Status.Revoked) revert WrongStatus(r.status);
        if (hasFlagged[releaseId][msg.sender]) revert AlreadyFlagged();
        hasFlagged[releaseId][msg.sender] = true;
        uint64 until = uint64(block.timestamp) + suspectTtl;
        if (until > suspectUntil[releaseId]) suspectUntil[releaseId] = until;
        emit SuspectRaised(releaseId, r.gateway, msg.sender, reason, suspectUntil[releaseId]);
    }

    function heartbeat() external {
        lastHeartbeat = uint64(block.timestamp);
        emit Heartbeat(msg.sender, lastHeartbeat);
    }

    function executeRotation() external {
        if (rotationExecutableAt == 0) revert NoRotationPending();
        if (block.timestamp < rotationExecutableAt) revert RotationNotReady(rotationExecutableAt);
        address[] memory na = pendingApprovers;
        uint8 nk = pendingK;
        for (uint256 i = 0; i < approverList.length; i++) isApprover[approverList[i]] = false;
        delete approverList;
        _setApprovers(na, nk);
        delete pendingApprovers;
        pendingK = 0;
        rotationExecutableAt = 0;
        epoch += 1;
        emit RotationExecuted(epoch, na, nk);
    }

    // ================================================================== views (loader)
    /// @notice One-call check used by the loader. `nowTs` is the loader's clock; the later of nowTs and
    ///         block.timestamp is used for expiry and for the SUSPECT window. Also returns the block number and
    ///         timestamp the answer was computed at (freshness / stale-node checks are client-side).
    function verify(bytes32 gateway, bytes32 manifestHash, uint64 nowTs) external view returns (VerifyResult memory v) {
        v.blockNumber = block.number;
        v.blockTimestamp = block.timestamp;
        v.epoch = epoch;
        uint256 aid = activeRelease[gateway];
        v.activeId = aid;
        if (aid != 0) {
            v.activeManifest = releases[aid].manifestHash;
            v.activeVersion = releases[aid].version;
        }
        uint256 id = releaseOf[gateway][manifestHash];
        v.id = id;
        if (id != 0) {
            Release storage r = releases[id];
            (v.version, v.expiresAt, v.suspectUntil) = (r.version, r.expiresAt, suspectUntil[id]);
        }
        if (revokedManifest[gateway][manifestHash]) { v.code = REVOKED; return v; }
        if (id == 0) { v.code = aid == 0 ? NO_ACTIVE : MISMATCH; return v; }
        if (id != aid) { v.code = NOT_ACTIVE; return v; }
        uint64 t = nowTs > uint64(block.timestamp) ? nowTs : uint64(block.timestamp);
        if (t >= v.expiresAt) { v.code = EXPIRED; return v; }
        v.code = v.suspectUntil > t ? SUSPECT : OK;
    }

    function approvers() external view returns (address[] memory) {
        return approverList;
    }

    function getPendingRotation() external view returns (address[] memory, uint8, uint64) {
        return (pendingApprovers, pendingK, rotationExecutableAt);
    }

    function getAction(uint256 actionId) external view returns (Kind kind, uint64 epoch_, uint8 approvals, bool done,
                                                                address proposer, bytes memory payload,
                                                                address[] memory approvedBy)
    {
        Action storage a = actions[actionId];
        return (a.kind, a.epoch, a.approvals, a.done, a.proposer, a.payload, a.approvedBy);
    }

    // ================================================================== internals
    function _setApprovers(address[] memory approvers_, uint8 k_) internal {
        _checkConfig(approvers_, k_);
        for (uint256 i = 0; i < approvers_.length; i++) {
            isApprover[approvers_[i]] = true;
            approverList.push(approvers_[i]);
        }
        k = k_;
        n = uint8(approvers_.length);
    }

    function _checkConfig(address[] memory a, uint8 k_) internal pure {
        if (k_ == 0 || a.length == 0 || a.length > 32 || k_ > a.length) revert BadConfig();
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i] == address(0)) revert BadConfig();
            for (uint256 j = 0; j < i; j++) if (a[j] == a[i]) revert BadConfig();
        }
    }

    function _propose(Kind kind, bytes memory payload) internal returns (uint256 actionId) {
        actionId = ++actionCount;
        Action storage a = actions[actionId];
        a.kind = kind;
        a.epoch = epoch;
        a.proposer = msg.sender;
        a.payload = payload;
        emit ActionProposed(actionId, kind, msg.sender, epoch, payload);
        _approveAction(actionId, a);
    }

    function _approveAction(uint256 actionId, Action storage a) internal {
        hasApprovedAction[actionId][msg.sender] = true;
        a.approvals += 1;
        a.approvedBy.push(msg.sender);
        emit ActionApproved(actionId, msg.sender, a.approvals);
        if (a.approvals >= k) {
            a.done = true;
            _execute(actionId, a);
            emit ActionExecuted(actionId, a.kind);
        }
    }

    function _execute(uint256 actionId, Action storage a) internal {
        Kind kind = a.kind;
        if (kind == Kind.Release) {
            (bytes32 gw, uint64 v, bytes32 mh, uint64 exp, bool act) =
                abi.decode(a.payload, (bytes32, uint64, bytes32, uint64, bool));
            if (exp <= block.timestamp) revert AlreadyExpired();
            _materialize(gw, v, mh, exp, act, actionId, a.approvedBy);
        } else if (kind == Kind.Activate) {
            _activate(abi.decode(a.payload, (uint256)));
        } else if (kind == Kind.Revoke) {
            (uint256 id, bytes32 reason) = abi.decode(a.payload, (uint256, bytes32));
            _revoke(id, reason, actionId);
        } else if (kind == Kind.ClearSuspect) {
            uint256 id = abi.decode(a.payload, (uint256));
            suspectUntil[id] = 0;
            emit SuspectCleared(id, actionId);
        } else if (kind == Kind.Rotate) {
            if (rotationExecutableAt != 0) revert RotationPending();
            (address[] memory na, uint8 nk) = abi.decode(a.payload, (address[], uint8));
            for (uint256 i = 0; i < na.length; i++) pendingApprovers.push(na[i]);
            pendingK = nk;
            rotationExecutableAt = uint64(block.timestamp) + rotationDelay;
            emit RotationScheduled(actionId, na, nk, rotationExecutableAt);
        } else if (kind == Kind.CancelRotation) {
            if (rotationExecutableAt == 0) revert NoRotationPending();
            delete pendingApprovers;
            pendingK = 0;
            rotationExecutableAt = 0;
            emit RotationCancelled(actionId);
        } else {
            revert BadKind();
        }
    }

    function _materialize(bytes32 gw, uint64 version, bytes32 mh, uint64 exp, bool activateNow, uint256 actionId,
                          address[] memory approvedBy) internal returns (uint256 id)
    {
        uint64 maxV = maxVersion[gw];
        if (version <= maxV) revert VersionNotIncreasing(version, maxV);
        if (version - maxV > MAX_VERSION_STEP) revert VersionStepTooLarge(version, maxV);
        if (revokedManifest[gw][mh]) revert ManifestRevoked();
        maxVersion[gw] = version;
        id = ++releaseCount;
        releases[id] = Release({gateway: gw, manifestHash: mh, version: version, expiresAt: exp,
                                approvedAt: uint64(block.timestamp), activatedAt: 0, status: Status.Approved,
                                approvals: uint8(approvedBy.length)});
        releaseOf[gw][mh] = id;
        emit ReleaseCreated(id, gw, version, mh, exp, activateNow, actionId);
        for (uint256 i = 0; i < approvedBy.length; i++) {
            releaseApprovedBy[id][approvedBy[i]] = true;
            emit ReleaseApprovedBy(id, approvedBy[i]);
        }
        if (activateNow) _activate(id);
    }

    function _activate(uint256 id) internal {
        Release storage r = releases[id];
        if (r.status != Status.Approved) revert WrongStatus(r.status);
        if (block.timestamp >= r.expiresAt) revert AlreadyExpired();
        uint256 prevId = activeRelease[r.gateway];
        uint64 activeVersion = prevId == 0 ? 0 : releases[prevId].version;
        if (r.version <= activeVersion) revert NotNewerThanActive(r.version, activeVersion);
        if (prevId != 0) {
            releases[prevId].status = Status.Superseded;
            emit ReleaseSuperseded(prevId, r.gateway, id);
        }
        r.status = Status.Active;
        r.activatedAt = uint64(block.timestamp);
        activeRelease[r.gateway] = id;
        emit ReleaseActivated(id, r.gateway, r.version, r.manifestHash, prevId);
    }

    function _revoke(uint256 id, bytes32 reason, uint256 actionId) internal {
        Release storage r = releases[id];
        if (r.status == Status.None) revert UnknownRelease();
        if (r.status == Status.Revoked) revert WrongStatus(r.status);
        bool wasActive = r.status == Status.Active;
        r.status = Status.Revoked;
        revokedManifest[r.gateway][r.manifestHash] = true;
        if (wasActive) activeRelease[r.gateway] = 0;
        emit ReleaseRevoked(id, r.gateway, reason, wasActive, actionId);
    }

    function _checkSigs(bytes32 digest, bytes[] calldata sigs) internal view returns (address[] memory signers) {
        signers = new address[](sigs.length);
        address last = address(0);
        for (uint256 i = 0; i < sigs.length; i++) {
            address s = _recover(digest, sigs[i]);
            if (s == address(0)) revert InvalidSignature(i);
            if (s <= last) revert BadSignatureOrder();
            if (!isApprover[s]) revert SignerNotApprover(s);
            last = s;
            signers[i] = s;
        }
        if (sigs.length < k) revert TooFewSignatures(sigs.length, k);
    }

    function _recover(bytes32 h, bytes calldata sig) internal pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r_;
        bytes32 s_;
        uint8 v;
        assembly {
            r_ := calldataload(sig.offset)
            s_ := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return address(0);
        if (uint256(s_) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) return address(0);
        return ecrecover(h, v, r_, s_);
    }
}
