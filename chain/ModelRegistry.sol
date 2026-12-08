// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title ModelRegistry - k-of-n approved, versioned, revocable model releases per IIoT gateway
/// @notice A release binds one gateway (bytes32 id) to one manifest hash (SHA-256 of the canonical
///         JSON manifest, see MANIFEST.md). The manifest pins the weights, feature schema,
///         preprocessing, alarm threshold, metrics and data split. The gateway loader runs a model
///         only if the SHA-256 of what it actually loaded equals the active manifest hash.
///
/// Life cycle of a release:   Proposed --(k approvals)--> Approved --activate--> Active
///                            Active --activate(newer)--> Superseded
///                            any non-revoked state --revoke--> Revoked   (terminal)
///
/// Rules (all enforced on-chain):
///  - approvers and k are fixed at deployment (rotation = redeploy; keeps the contract small);
///  - versions are strictly increasing per gateway at proposal time (no re-use, no rollback);
///  - activation needs status Approved, an unexpired release and a version above the active one;
///  - a revoked release can never become active again; revoking the active release leaves the
///    gateway with no active release (the loader then refuses to run);
///  - revocation needs one approver (it can only make the system safer: fail closed);
///  - registerSigned accepts k EIP-191 signatures over a digest bound to chain id + this contract,
///    so a bundle cannot be replayed on another chain/deployment, and the monotonic version rule
///    stops a replay on this one.
contract ModelRegistry {
    // ------------------------------------------------------------------ types
    enum Status { None, Proposed, Approved, Active, Superseded, Revoked }

    struct Release {
        bytes32 gateway;
        bytes32 manifestHash;
        uint64 version;
        uint64 expiresAt;    // unix seconds (block.timestamp domain); the loader also checks its clock
        uint64 proposedAt;
        uint8 approvals;
        Status status;
        address proposer;
    }

    // verify() result codes
    uint8 public constant OK = 0;
    uint8 public constant NO_ACTIVE = 1;       // gateway has no active release
    uint8 public constant MISMATCH = 2;        // hash never registered for this gateway
    uint8 public constant EXPIRED = 3;         // hash is the active release but it has expired
    uint8 public constant REVOKED = 4;         // hash belongs to a revoked release of this gateway
    uint8 public constant NOT_ACTIVE = 5;      // hash registered for this gateway but not active
                                               // (proposed / approved / superseded = rollback)

    bytes32 public constant DOMAIN_TAG = keccak256("ModelRegistry.v1.release");

    // ------------------------------------------------------------------ state
    uint8 public immutable k;
    uint8 public immutable n;
    mapping(address => bool) public isApprover;
    address[] private approverList;

    uint256 public releaseCount;                                   // ids start at 1
    mapping(uint256 => Release) public releases;
    mapping(uint256 => mapping(address => bool)) public hasApproved;
    mapping(bytes32 => uint256) public activeRelease;              // gateway -> release id (0 = none)
    mapping(bytes32 => uint64) public maxVersion;                  // gateway -> highest proposed version
    mapping(bytes32 => mapping(bytes32 => uint256)) public releaseOf; // gateway -> manifest -> id

    // ------------------------------------------------------------------ events
    event ReleaseProposed(uint256 indexed id, bytes32 indexed gateway, uint64 version, bytes32 manifestHash,
                          uint64 expiresAt, address indexed proposer);
    event ReleaseApproved(uint256 indexed id, address indexed approver, uint8 approvals);
    event ReleaseThresholdReached(uint256 indexed id, uint8 approvals);
    event ReleaseActivated(uint256 indexed id, bytes32 indexed gateway, uint64 version, bytes32 manifestHash,
                           uint256 previousId);
    event ReleaseSuperseded(uint256 indexed id, bytes32 indexed gateway, uint256 byId);
    event ReleaseRevoked(uint256 indexed id, bytes32 indexed gateway, bytes32 reason, address indexed by,
                         bool wasActive);

    // ------------------------------------------------------------------ errors
    error NotApprover();
    error BadConfig();
    error ZeroHash();
    error VersionNotIncreasing(uint64 version, uint64 maxSoFar);
    error AlreadyExpired();
    error ManifestReused(uint256 existingId);
    error WrongStatus(Status status);
    error AlreadyApproved();
    error Expired();
    error NotNewerThanActive(uint64 version, uint64 activeVersion);
    error TooFewSignatures(uint256 valid, uint8 k);
    error BadSignatureOrder();
    error UnknownRelease();

    modifier onlyApprover() {
        if (!isApprover[msg.sender]) revert NotApprover();
        _;
    }

    constructor(address[] memory approvers, uint8 k_) {
        if (k_ == 0 || approvers.length == 0 || approvers.length > 32 || k_ > approvers.length) revert BadConfig();
        for (uint256 i = 0; i < approvers.length; i++) {
            address a = approvers[i];
            if (a == address(0) || isApprover[a]) revert BadConfig();
            isApprover[a] = true;
            approverList.push(a);
        }
        k = k_;
        n = uint8(approvers.length);
    }

    // ------------------------------------------------------------------ on-chain approval path
    /// @notice Propose a release; the proposer's approval is counted.
    function propose(bytes32 gateway, uint64 version, bytes32 manifestHash, uint64 expiresAt)
        external onlyApprover returns (uint256 id)
    {
        id = _create(gateway, version, manifestHash, expiresAt, msg.sender);
        _approve(id, msg.sender);
    }

    function approve(uint256 id) external onlyApprover {
        Release storage r = releases[id];
        if (r.status != Status.Proposed) revert WrongStatus(r.status);
        if (block.timestamp >= r.expiresAt) revert Expired();
        if (hasApproved[id][msg.sender]) revert AlreadyApproved();
        _approve(id, msg.sender);
    }

    function activate(uint256 id) external onlyApprover {
        _activate(id);
    }

    // ------------------------------------------------------------------ off-chain signature path
    /// @notice Digest the approvers sign (EIP-191 personal_sign over this 32-byte value).
    function releaseDigest(bytes32 gateway, uint64 version, bytes32 manifestHash, uint64 expiresAt)
        public view returns (bytes32)
    {
        return keccak256(abi.encode(DOMAIN_TAG, block.chainid, address(this), gateway, version, manifestHash,
                                    expiresAt));
    }

    /// @notice Register (and optionally activate) a release with k approver signatures in one
    ///         transaction. Anyone may relay it; signers must be distinct approvers in strictly
    ///         increasing address order.
    function registerSigned(bytes32 gateway, uint64 version, bytes32 manifestHash, uint64 expiresAt,
                            bytes[] calldata sigs, bool activateNow) external returns (uint256 id)
    {
        bytes32 d = releaseDigest(gateway, version, manifestHash, expiresAt);
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", d));
        address last = address(0);
        uint256 valid = 0;
        for (uint256 i = 0; i < sigs.length; i++) {
            address s = _recover(ethHash, sigs[i]);
            if (s <= last) revert BadSignatureOrder();
            last = s;
            if (isApprover[s]) valid++;
        }
        if (valid < k) revert TooFewSignatures(valid, k);
        id = _create(gateway, version, manifestHash, expiresAt, msg.sender);
        Release storage r = releases[id];
        r.approvals = uint8(valid);
        r.status = Status.Approved;
        emit ReleaseThresholdReached(id, uint8(valid));
        if (activateNow) _activate(id);
    }

    // ------------------------------------------------------------------ revocation
    function revoke(uint256 id, bytes32 reason) external onlyApprover {
        Release storage r = releases[id];
        if (r.status == Status.None) revert UnknownRelease();
        if (r.status == Status.Revoked) revert WrongStatus(r.status);
        bool wasActive = r.status == Status.Active;
        r.status = Status.Revoked;
        if (wasActive) activeRelease[r.gateway] = 0;
        emit ReleaseRevoked(id, r.gateway, reason, msg.sender, wasActive);
    }

    // ------------------------------------------------------------------ views (loader)
    /// @notice Active release of a gateway plus the block it was read at (lets a client reject a
    ///         read served by a lagging RPC node: block number must not go backwards).
    function activeManifest(bytes32 gateway) external view returns (
        bytes32 manifestHash, uint64 version, uint64 expiresAt, uint256 id, uint256 blockNumber,
        uint256 blockTime)
    {
        id = activeRelease[gateway];
        if (id != 0) {
            Release storage r = releases[id];
            (manifestHash, version, expiresAt) = (r.manifestHash, r.version, r.expiresAt);
        }
        return (manifestHash, version, expiresAt, id, block.number, block.timestamp);
    }

    /// @notice One-call check used by the loader. `nowTs` is the loader's clock (PureChain mints
    ///         blocks on demand, so block.timestamp can lag wall time while the chain is idle);
    ///         the stricter of the two is applied.
    function verify(bytes32 gateway, bytes32 manifestHash, uint64 nowTs) external view returns (
        uint8 code, uint256 id, uint64 version, uint64 expiresAt, uint256 blockNumber)
    {
        blockNumber = block.number;
        uint256 aid = activeRelease[gateway];
        id = releaseOf[gateway][manifestHash];
        if (id != 0) {
            Release storage r = releases[id];
            (version, expiresAt) = (r.version, r.expiresAt);
            if (r.status == Status.Revoked) return (REVOKED, id, version, expiresAt, blockNumber);
            if (id != aid) return (NOT_ACTIVE, id, version, expiresAt, blockNumber);
            uint64 t = nowTs > uint64(block.timestamp) ? nowTs : uint64(block.timestamp);
            if (t >= expiresAt) return (EXPIRED, id, version, expiresAt, blockNumber);
            return (OK, id, version, expiresAt, blockNumber);
        }
        if (aid == 0) return (NO_ACTIVE, 0, 0, 0, blockNumber);
        return (MISMATCH, 0, 0, 0, blockNumber);
    }

    function approvers() external view returns (address[] memory) {
        return approverList;
    }

    // ------------------------------------------------------------------ internals
    function _create(bytes32 gateway, uint64 version, bytes32 manifestHash, uint64 expiresAt, address proposer)
        internal returns (uint256 id)
    {
        if (manifestHash == bytes32(0)) revert ZeroHash();
        if (version <= maxVersion[gateway]) revert VersionNotIncreasing(version, maxVersion[gateway]);
        if (expiresAt <= block.timestamp) revert AlreadyExpired();
        uint256 prev = releaseOf[gateway][manifestHash];
        if (prev != 0) revert ManifestReused(prev);   // a revoked/old manifest cannot be re-registered
        maxVersion[gateway] = version;
        id = ++releaseCount;
        releases[id] = Release({gateway: gateway, manifestHash: manifestHash, version: version,
                                expiresAt: expiresAt, proposedAt: uint64(block.timestamp), approvals: 0,
                                status: Status.Proposed, proposer: proposer});
        releaseOf[gateway][manifestHash] = id;
        emit ReleaseProposed(id, gateway, version, manifestHash, expiresAt, proposer);
    }

    function _approve(uint256 id, address who) internal {
        Release storage r = releases[id];
        hasApproved[id][who] = true;
        r.approvals += 1;
        emit ReleaseApproved(id, who, r.approvals);
        if (r.approvals >= k) {
            r.status = Status.Approved;
            emit ReleaseThresholdReached(id, r.approvals);
        }
    }

    function _activate(uint256 id) internal {
        Release storage r = releases[id];
        if (r.status != Status.Approved) revert WrongStatus(r.status);
        if (block.timestamp >= r.expiresAt) revert Expired();
        uint256 prevId = activeRelease[r.gateway];
        uint64 activeVersion = prevId == 0 ? 0 : releases[prevId].version;
        if (r.version <= activeVersion) revert NotNewerThanActive(r.version, activeVersion);
        if (prevId != 0) {
            releases[prevId].status = Status.Superseded;
            emit ReleaseSuperseded(prevId, r.gateway, id);
        }
        r.status = Status.Active;
        activeRelease[r.gateway] = id;
        emit ReleaseActivated(id, r.gateway, r.version, r.manifestHash, prevId);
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
        // reject malleable (high-s) signatures
        if (uint256(s_) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) return address(0);
        return ecrecover(h, v, r_, s_);
    }
}
