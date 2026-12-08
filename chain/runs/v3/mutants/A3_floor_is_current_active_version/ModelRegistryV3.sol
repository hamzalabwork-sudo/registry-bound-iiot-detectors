// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title ModelRegistryV3 - quorum-governed model releases per IIoT gateway or gateway group (revision of V2)
/// @notice A release binds one TRACK (bytes32) to one manifest hash (SHA-256 of the canonical manifest). A gateway
///         reads the track it is assigned to (trackOf[gateway]); an unassigned gateway's track is its own id, so a
///         V2-style per-gateway release is a track with one member and a fleet release is one track with many.
///
/// Design invariant (as V2): no single approver key can change what verify() answers for any gateway, except
/// raising a time-bounded SUSPECT flag, at most `flagBudget` times per `flagWindow` per approver.
/// Consistency invariants added in V3 (round-2 reviews R2 M3/M4, R10 M5/M7; tested in tests/test_registry_v3.py
/// and foundry/test/InvariantV3.t.sol):
///   C1 activeRelease[t] != 0  =>  releases[activeRelease[t]].status == Active, its track is t and its manifest is
///      not revoked on t (V2 bug A1/A2: a revoked manifest could stay or become active);
///   C2 a revocation event reports wasActive = true iff it stopped the release verify() answered for (A1);
///   C3 the version of an activated release is strictly above every version ever activated on that track (A3:
///      no roll-back to an older staged release after a revocation); renewals and deliberate roll-backs need a
///      NEW k-approved release with a higher version;
///   C4 an action executes only with k approvals that are (i) still held (approvals can be withdrawn), (ii) of
///      current approvers (a suspended key's approvals stop counting), (iii) given before the action's deadline,
///      (iv) committed to the action's content hash (approve(id, hash)); proposers can cancel (A4, A5);
///   C5 signed bundles carry a deadline; each approver can cancel its own signature for a nonce (cancelNonce);
///      revocation reasons are signed (A5);
///   C6 an approver known to be compromised is removed at once by k approvals of the others (no rotation delay);
///      the removal voids any pending rotation (A6).
/// Signatures: EIP-712, domain {name "ModelRegistry", version "3", chainId, verifyingContract}.
/// No immutables: the runtime code (and its hash, which gateways pin) is identical for every deployment.
contract ModelRegistryV3 {
    // ------------------------------------------------------------------ types
    enum Status { None, Approved, Active, Superseded, Revoked }
    enum Kind { None, Release, Activate, Revoke, ClearSuspect, Rotate, CancelRotation, Suspend, AssignTrack }

    struct Release {
        bytes32 track;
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
        bool done;
        bool cancelled;
        uint64 epoch;
        uint64 deadline;
        address proposer;
        bytes32 actionHash;
        bytes payload;
        address[] approvedBy;
    }

    struct SignedRelease {
        bytes32 track;
        uint64 version;
        bytes32 manifestHash;
        uint64 expiresAt;
        bool activateNow;
        uint64 deadline;
        uint256 nonce;
    }

    struct VerifyResult {
        uint8 code;
        bytes32 track;
        uint256 id;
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

    uint8 public constant OK = 0;
    uint8 public constant NO_ACTIVE = 1;
    uint8 public constant MISMATCH = 2;
    uint8 public constant EXPIRED = 3;
    uint8 public constant REVOKED = 4;
    uint8 public constant NOT_ACTIVE = 5;
    uint8 public constant SUSPECT = 8;

    uint64 public constant MAX_VERSION_STEP = 1000;
    uint8 public constant MIN_K = 2;

    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant RELEASE_TYPEHASH = keccak256(
        "Release(bytes32 track,uint64 version,bytes32 manifestHash,uint64 expiresAt,bool activateNow,uint64 epoch,uint64 deadline,uint256 nonce)");
    bytes32 public constant REVOKE_TYPEHASH = keccak256(
        "Revoke(uint256 releaseId,bytes32 track,bytes32 manifestHash,bytes32 reason,uint64 epoch,uint64 deadline,uint256 nonce)");

    // ------------------------------------------------------------------ state (layout read by the proof reader)
    uint8 public k;
    uint8 public n;
    uint64 public epoch;
    uint64 public suspectTtl;
    uint64 public rotationDelay;
    uint64 public proposalTtl;
    uint64 public flagWindow;
    uint8 public flagBudget;
    mapping(address => bool) public isApprover;
    address[] private approverList;

    uint256 public releaseCount;
    mapping(uint256 => Release) public releases;
    mapping(bytes32 => bytes32) public trackOf;                                // gateway -> track (0 = own id)
    mapping(bytes32 => uint256) public activeRelease;                          // track -> release id
    mapping(bytes32 => uint64) public maxVersion;                              // track -> highest APPROVED version
    mapping(bytes32 => uint64) public maxActivatedVersion;                     // track -> highest version ever active
    mapping(bytes32 => mapping(bytes32 => uint256)) public releaseOf;          // latest release of (track, manifest)
    mapping(bytes32 => mapping(bytes32 => bool)) public revokedManifest;       // (track, manifest) terminal
    mapping(uint256 => mapping(address => bool)) public releaseApprovedBy;
    mapping(uint256 => uint64) public suspectUntil;
    mapping(uint256 => uint32) public flagRound;                               // bumped when k clear a flag
    mapping(bytes32 => bool) private flagged;                                  // keccak(id, round, approver)
    mapping(address => uint64) public flagWindowStart;
    mapping(address => uint8) public flagsInWindow;

    uint256 public actionCount;
    mapping(uint256 => Action) private actions;
    mapping(uint256 => mapping(address => uint8)) public approvalState;        // 0 never, 1 approved, 2 withdrawn
    mapping(uint256 => bool) public nonceUsed;
    mapping(address => mapping(uint256 => bool)) public nonceCancelled;        // approver -> nonce -> cancelled

    address[] private pendingApprovers;
    uint8 public pendingK;
    uint64 public rotationExecutableAt;                                        // 0 = no rotation pending
    uint64 public lastHeartbeat;

    // ------------------------------------------------------------------ events
    event ActionProposed(uint256 indexed actionId, Kind kind, address indexed proposer, uint64 epoch, uint64 deadline,
                         bytes32 actionHash, bytes payload);
    event ActionApproved(uint256 indexed actionId, address indexed approver, uint256 validApprovals);
    event ApprovalWithdrawn(uint256 indexed actionId, address indexed approver);
    event ActionCancelled(uint256 indexed actionId, address indexed by);
    event ActionExecuted(uint256 indexed actionId, Kind kind);
    event ReleaseCreated(uint256 indexed id, bytes32 indexed track, uint64 version, bytes32 manifestHash,
                         uint64 expiresAt, bool activateNow, uint256 actionId);
    event ReleaseApprovedBy(uint256 indexed id, address indexed approver);
    event ReleaseActivated(uint256 indexed id, bytes32 indexed track, uint64 version, bytes32 manifestHash,
                           uint256 previousId);
    event ReleaseSuperseded(uint256 indexed id, bytes32 indexed track, uint256 byId);
    event ReleaseRevoked(uint256 indexed id, bytes32 indexed track, bytes32 manifestHash, bytes32 reason,
                         bool wasActive, uint256 stoppedActiveId, uint256 actionId);
    event ReleaseRevokedBy(uint256 indexed id, address indexed approver);
    event SuspectRaised(uint256 indexed id, bytes32 indexed track, address indexed approver, bytes32 reason,
                        uint64 until);
    event SuspectCleared(uint256 indexed id, uint256 actionId);
    event RotationScheduled(uint256 indexed actionId, address[] approvers, uint8 k, uint64 executableAt);
    event RotationCancelled(uint256 indexed actionId);
    event RotationExecuted(uint64 epoch, address[] approvers, uint8 k);
    event ApproverSuspended(address indexed approver, uint256 actionId, uint8 n);
    event TrackAssigned(bytes32 indexed gateway, bytes32 indexed track, uint256 actionId);
    event NonceCancelled(address indexed approver, uint256 nonce);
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
    error ActionClosed();
    error ActionExpired(uint64 deadline);
    error ActionHashMismatch();
    error StaleEpoch(uint64 actionEpoch, uint64 epoch);
    error AlreadyApproved();
    error NotApproved();
    error NotProposer();
    error AlreadyFlagged();
    error FlagBudgetExceeded(uint64 windowEndsAt);
    error NotNewerThanActivated(uint64 version, uint64 maxActivated);
    error TooFewSignatures(uint256 valid, uint8 k);
    error BadSignatureOrder();
    error InvalidSignature(uint256 index);
    error SignerNotApprover(address signer);
    error SignatureCancelled(address signer);
    error SignatureExpired(uint64 deadline);
    error NonceUsed(uint256 nonce);
    error RotationPending();
    error NoRotationPending();
    error RotationNotReady(uint64 executableAt);
    error BadKind();

    modifier onlyApprover() {
        if (!isApprover[msg.sender]) revert NotApprover();
        _;
    }

    constructor(address[] memory approvers_, uint8 k_, uint64 suspectTtl_, uint64 rotationDelay_, uint64 proposalTtl_,
                uint64 flagWindow_, uint8 flagBudget_)
    {
        if (suspectTtl_ == 0 || proposalTtl_ == 0 || flagWindow_ == 0 || flagBudget_ == 0) revert BadConfig();
        _setApprovers(approvers_, k_);
        suspectTtl = suspectTtl_;
        rotationDelay = rotationDelay_;
        proposalTtl = proposalTtl_;
        flagWindow = flagWindow_;
        flagBudget = flagBudget_;
    }

    // ================================================================== on-chain approval path
    function proposeRelease(bytes32 track, uint64 version, bytes32 manifestHash, uint64 expiresAt, bool activateNow)
        external onlyApprover returns (uint256)
    {
        if (manifestHash == bytes32(0) || track == bytes32(0)) revert ZeroHash();
        if (expiresAt <= block.timestamp) revert AlreadyExpired();
        return _propose(Kind.Release, abi.encode(track, version, manifestHash, expiresAt, activateNow));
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

    /// @notice Emergency removal of a known-compromised approver: k approvals of current approvers, effective at
    ///         once (no rotation delay). The removed key's pending approvals and signatures stop counting.
    function proposeSuspend(address approver) external onlyApprover returns (uint256) {
        if (!isApprover[approver]) revert NotApprover();
        return _propose(Kind.Suspend, abi.encode(approver));
    }

    /// @notice Assign gateways to a track (fleet / group releases). track 0 = each gateway's own id.
    function proposeAssignTrack(bytes32 track, bytes32[] calldata gateways) external onlyApprover returns (uint256) {
        if (gateways.length == 0) revert BadConfig();
        return _propose(Kind.AssignTrack, abi.encode(track, gateways));
    }

    /// @notice Approve a pending action; `actionHash` must equal the hash of the action's kind, epoch and payload
    ///         (so an approval cannot land on a different action, e.g. after a reorg renumbered the ids).
    function approve(uint256 actionId, bytes32 actionHash) external onlyApprover {
        Action storage a = _open(actionId);
        if (a.actionHash != actionHash) revert ActionHashMismatch();
        if (approvalState[actionId][msg.sender] == 1) revert AlreadyApproved();
        _approveAction(actionId, a);
    }

    /// @notice Withdraw one's own approval of a pending action.
    function withdraw(uint256 actionId) external onlyApprover {
        Action storage a = actions[actionId];
        if (a.kind == Kind.None) revert UnknownAction();
        if (a.done || a.cancelled) revert ActionClosed();
        if (approvalState[actionId][msg.sender] != 1) revert NotApproved();
        approvalState[actionId][msg.sender] = 2;
        emit ApprovalWithdrawn(actionId, msg.sender);
    }

    /// @notice The proposer cancels its own pending action.
    function cancel(uint256 actionId) external {
        Action storage a = actions[actionId];
        if (a.kind == Kind.None) revert UnknownAction();
        if (a.done || a.cancelled) revert ActionClosed();
        if (a.proposer != msg.sender) revert NotProposer();
        a.cancelled = true;
        emit ActionCancelled(actionId, msg.sender);
    }

    // ================================================================== signature path (EIP-712)
    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("ModelRegistry"), keccak256("3"), block.chainid,
                                    address(this)));
    }

    function releaseDigest(SignedRelease calldata q, uint64 epoch_) public view returns (bytes32) {
        bytes32 s = keccak256(abi.encode(RELEASE_TYPEHASH, q.track, q.version, q.manifestHash, q.expiresAt,
                                         q.activateNow, epoch_, q.deadline, q.nonce));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), s));
    }

    function revokeDigest(uint256 releaseId, bytes32 track, bytes32 manifestHash, bytes32 reason, uint64 epoch_,
                          uint64 deadline, uint256 nonce) public view returns (bytes32)
    {
        bytes32 s = keccak256(abi.encode(REVOKE_TYPEHASH, releaseId, track, manifestHash, reason, epoch_, deadline,
                                         nonce));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), s));
    }

    /// @notice An approver withdraws its signature for `nonce` (the bundle then needs k OTHER signatures).
    function cancelNonce(uint256 nonce) external onlyApprover {
        nonceCancelled[msg.sender][nonce] = true;
        emit NonceCancelled(msg.sender, nonce);
    }

    function registerSigned(SignedRelease calldata q, bytes[] calldata sigs) external returns (uint256 id) {
        if (block.timestamp > q.deadline) revert SignatureExpired(q.deadline);
        if (nonceUsed[q.nonce]) revert NonceUsed(q.nonce);
        nonceUsed[q.nonce] = true;
        if (q.manifestHash == bytes32(0) || q.track == bytes32(0)) revert ZeroHash();
        if (q.expiresAt <= block.timestamp) revert AlreadyExpired();
        address[] memory signers = _checkSigs(releaseDigest(q, epoch), sigs, q.nonce);
        id = _materialize(q.track, q.version, q.manifestHash, q.expiresAt, q.activateNow, 0, signers);
    }

    function revokeSigned(uint256 releaseId, bytes32 reason, uint64 deadline, uint256 nonce, bytes[] calldata sigs)
        external
    {
        if (block.timestamp > deadline) revert SignatureExpired(deadline);
        if (nonceUsed[nonce]) revert NonceUsed(nonce);
        nonceUsed[nonce] = true;
        Release storage r = releases[releaseId];
        if (r.status == Status.None) revert UnknownRelease();
        address[] memory signers =
            _checkSigs(revokeDigest(releaseId, r.track, r.manifestHash, reason, epoch, deadline, nonce), sigs, nonce);
        _revoke(releaseId, reason, 0);
        for (uint256 i = 0; i < signers.length; i++) emit ReleaseRevokedBy(releaseId, signers[i]);
    }

    // ================================================================== single-approver actions
    /// @notice One approver raises a time-bounded alert on a release (the gateway alerts, keeps running). Once per
    ///         approver and release per flag round, and at most flagBudget flags per approver per flagWindow.
    function flagSuspect(uint256 releaseId, bytes32 reason) external onlyApprover {
        Release storage r = releases[releaseId];
        if (r.status == Status.None) revert UnknownRelease();
        if (r.status == Status.Revoked) revert WrongStatus(r.status);
        bytes32 fk = keccak256(abi.encode(releaseId, flagRound[releaseId], msg.sender));
        if (flagged[fk]) revert AlreadyFlagged();
        uint64 now_ = uint64(block.timestamp);
        if (now_ >= flagWindowStart[msg.sender] + flagWindow) {
            flagWindowStart[msg.sender] = now_;
            flagsInWindow[msg.sender] = 0;
        }
        if (flagsInWindow[msg.sender] >= flagBudget) revert FlagBudgetExceeded(flagWindowStart[msg.sender] + flagWindow);
        flagsInWindow[msg.sender] += 1;
        flagged[fk] = true;
        uint64 until = now_ + suspectTtl;
        if (until > suspectUntil[releaseId]) suspectUntil[releaseId] = until;
        emit SuspectRaised(releaseId, r.track, msg.sender, reason, suspectUntil[releaseId]);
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
    function trackFor(bytes32 gateway) public view returns (bytes32 t) {
        t = trackOf[gateway];
        if (t == bytes32(0)) t = gateway;
    }

    /// @notice One-call check used by the loader (the proof reader recomputes it from storage proofs).
    function verify(bytes32 gateway, bytes32 manifestHash, uint64 nowTs) external view returns (VerifyResult memory v) {
        v.blockNumber = block.number;
        v.blockTimestamp = block.timestamp;
        v.epoch = epoch;
        bytes32 t = trackFor(gateway);
        v.track = t;
        uint256 aid = activeRelease[t];
        v.activeId = aid;
        if (aid != 0) {
            v.activeManifest = releases[aid].manifestHash;
            v.activeVersion = releases[aid].version;
        }
        uint256 id = releaseOf[t][manifestHash];
        v.id = id;
        if (id != 0) {
            Release storage r = releases[id];
            (v.version, v.expiresAt, v.suspectUntil) = (r.version, r.expiresAt, suspectUntil[id]);
        }
        if (revokedManifest[t][manifestHash]) { v.code = REVOKED; return v; }
        if (id == 0) { v.code = aid == 0 ? NO_ACTIVE : MISMATCH; return v; }
        if (id != aid) { v.code = NOT_ACTIVE; return v; }
        uint64 tnow = nowTs > uint64(block.timestamp) ? nowTs : uint64(block.timestamp);
        if (tnow >= v.expiresAt) { v.code = EXPIRED; return v; }
        v.code = v.suspectUntil > tnow ? SUSPECT : OK;
    }

    function approvers() external view returns (address[] memory) {
        return approverList;
    }

    function getPendingRotation() external view returns (address[] memory, uint8, uint64) {
        return (pendingApprovers, pendingK, rotationExecutableAt);
    }

    function getAction(uint256 actionId) external view returns (Kind kind, uint64 epoch_, bool done, bool cancelled,
                                                                uint64 deadline, address proposer, bytes32 actionHash)
    {
        Action storage a = actions[actionId];
        return (a.kind, a.epoch, a.done, a.cancelled, a.deadline, a.proposer, a.actionHash);
    }

    function getActionPayload(uint256 actionId) external view returns (bytes memory) {
        return actions[actionId].payload;
    }

    function validApprovals(uint256 actionId) external view returns (uint256) {
        return _countValid(actionId, actions[actionId]);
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
        if (k_ < MIN_K || a.length > 32 || k_ > a.length) revert BadConfig();
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i] == address(0)) revert BadConfig();
            for (uint256 j = 0; j < i; j++) if (a[j] == a[i]) revert BadConfig();
        }
    }

    function _open(uint256 actionId) internal view returns (Action storage a) {
        a = actions[actionId];
        if (a.kind == Kind.None) revert UnknownAction();
        if (a.done || a.cancelled) revert ActionClosed();
        if (a.epoch != epoch) revert StaleEpoch(a.epoch, epoch);
        if (block.timestamp > a.deadline) revert ActionExpired(a.deadline);
    }

    function _propose(Kind kind, bytes memory payload) internal returns (uint256 actionId) {
        actionId = ++actionCount;
        Action storage a = actions[actionId];
        a.kind = kind;
        a.epoch = epoch;
        a.proposer = msg.sender;
        a.payload = payload;
        a.deadline = uint64(block.timestamp) + proposalTtl;
        a.actionHash = keccak256(abi.encode(kind, epoch, payload));
        emit ActionProposed(actionId, kind, msg.sender, epoch, a.deadline, a.actionHash, payload);
        _approveAction(actionId, a);
    }

    function _countValid(uint256 actionId, Action storage a) internal view returns (uint256 c) {
        for (uint256 i = 0; i < a.approvedBy.length; i++) {
            address s = a.approvedBy[i];
            if (approvalState[actionId][s] == 1 && isApprover[s]) c++;
        }
    }

    function _approveAction(uint256 actionId, Action storage a) internal {
        if (approvalState[actionId][msg.sender] == 0) a.approvedBy.push(msg.sender);
        approvalState[actionId][msg.sender] = 1;
        uint256 c = _countValid(actionId, a);
        emit ActionApproved(actionId, msg.sender, c);
        if (c >= k) {
            a.done = true;
            address[] memory who = new address[](c);
            uint256 j = 0;
            for (uint256 i = 0; i < a.approvedBy.length; i++) {
                address s = a.approvedBy[i];
                if (approvalState[actionId][s] == 1 && isApprover[s]) who[j++] = s;
            }
            _execute(actionId, a, who);
            emit ActionExecuted(actionId, a.kind);
        }
    }

    function _execute(uint256 actionId, Action storage a, address[] memory who) internal {
        Kind kind = a.kind;
        if (kind == Kind.Release) {
            (bytes32 t, uint64 v, bytes32 mh, uint64 exp, bool act) =
                abi.decode(a.payload, (bytes32, uint64, bytes32, uint64, bool));
            if (exp <= block.timestamp) revert AlreadyExpired();
            _materialize(t, v, mh, exp, act, actionId, who);
        } else if (kind == Kind.Activate) {
            _activate(abi.decode(a.payload, (uint256)));
        } else if (kind == Kind.Revoke) {
            (uint256 id, bytes32 reason) = abi.decode(a.payload, (uint256, bytes32));
            _revoke(id, reason, actionId);
        } else if (kind == Kind.ClearSuspect) {
            uint256 id = abi.decode(a.payload, (uint256));
            suspectUntil[id] = 0;
            flagRound[id] += 1;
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
            _clearRotation();
            emit RotationCancelled(actionId);
        } else if (kind == Kind.Suspend) {
            address x = abi.decode(a.payload, (address));
            if (!isApprover[x] || n - 1 < k) revert BadConfig();
            isApprover[x] = false;
            uint256 L = approverList.length;
            for (uint256 i = 0; i < L; i++) {
                if (approverList[i] == x) {
                    approverList[i] = approverList[L - 1];
                    approverList.pop();
                    break;
                }
            }
            n -= 1;
            if (rotationExecutableAt != 0) {
                _clearRotation();
                emit RotationCancelled(actionId);
            }
            emit ApproverSuspended(x, actionId, n);
        } else if (kind == Kind.AssignTrack) {
            (bytes32 t, bytes32[] memory gws) = abi.decode(a.payload, (bytes32, bytes32[]));
            for (uint256 i = 0; i < gws.length; i++) {
                trackOf[gws[i]] = t;
                emit TrackAssigned(gws[i], t, actionId);
            }
        } else {
            revert BadKind();
        }
    }

    function _clearRotation() internal {
        delete pendingApprovers;
        pendingK = 0;
        rotationExecutableAt = 0;
    }

    function _materialize(bytes32 t, uint64 version, bytes32 mh, uint64 exp, bool activateNow, uint256 actionId,
                          address[] memory approvedBy) internal returns (uint256 id)
    {
        uint64 maxV = maxVersion[t];
        if (version <= maxV) revert VersionNotIncreasing(version, maxV);
        if (version - maxV > MAX_VERSION_STEP) revert VersionStepTooLarge(version, maxV);
        if (revokedManifest[t][mh]) revert ManifestRevoked();
        maxVersion[t] = version;
        id = ++releaseCount;
        releases[id] = Release({track: t, manifestHash: mh, version: version, expiresAt: exp,
                                approvedAt: uint64(block.timestamp), activatedAt: 0, status: Status.Approved,
                                approvals: uint8(approvedBy.length)});
        releaseOf[t][mh] = id;
        emit ReleaseCreated(id, t, version, mh, exp, activateNow, actionId);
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
        bytes32 t = r.track;
        if (revokedManifest[t][r.manifestHash]) revert ManifestRevoked();                    // A2
        uint64 floor_ = activeRelease[t] == 0 ? 0 : releases[activeRelease[t]].version;
        if (r.version <= floor_) revert NotNewerThanActivated(r.version, floor_);            // A3
        uint256 prevId = activeRelease[t];
        if (prevId != 0) {
            releases[prevId].status = Status.Superseded;
            emit ReleaseSuperseded(prevId, t, id);
        }
        r.status = Status.Active;
        r.activatedAt = uint64(block.timestamp);
        activeRelease[t] = id;
        maxActivatedVersion[t] = r.version;
        emit ReleaseActivated(id, t, r.version, r.manifestHash, prevId);
    }

    /// Revocation is terminal for the (track, manifest) pair. If the release verify() currently answers for on that
    /// track carries the same manifest (e.g. a renewal of the revoked record), it is stopped too and the event says
    /// so (A1: V2 left it Active while verify() answered REVOKED and logged wasActive = false).
    function _revoke(uint256 id, bytes32 reason, uint256 actionId) internal {
        Release storage r = releases[id];
        if (r.status == Status.None) revert UnknownRelease();
        if (r.status == Status.Revoked) revert WrongStatus(r.status);
        bytes32 t = r.track;
        bytes32 mh = r.manifestHash;
        r.status = Status.Revoked;
        revokedManifest[t][mh] = true;
        uint256 aid = activeRelease[t];
        bool wasActive = false;
        uint256 stopped = 0;
        if (aid != 0 && releases[aid].manifestHash == mh) {
            releases[aid].status = Status.Revoked;
            activeRelease[t] = 0;
            wasActive = true;
            stopped = aid;
        }
        emit ReleaseRevoked(id, t, mh, reason, wasActive, stopped, actionId);
    }

    function _checkSigs(bytes32 digest, bytes[] calldata sigs, uint256 nonce) internal view
        returns (address[] memory signers)
    {
        signers = new address[](sigs.length);
        address last = address(0);
        for (uint256 i = 0; i < sigs.length; i++) {
            address s = _recover(digest, sigs[i]);
            if (s == address(0)) revert InvalidSignature(i);
            if (s <= last) revert BadSignatureOrder();
            if (!isApprover[s]) revert SignerNotApprover(s);
            if (nonceCancelled[s][nonce]) revert SignatureCancelled(s);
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
