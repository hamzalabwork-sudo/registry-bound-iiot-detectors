// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title ModelRegistryV5 - quorum-governed model releases whose approvals gateways verify themselves (round-4 fixes)
/// @notice Revision of V4 for the round-4 reviews (R2 M1/M2/M6, R6 M5c, R10 M4a). Differences from V4:
///   C1  every k-signed action carries a SIGNED, sequential per-epoch counter as its nonce: enabling actions (release,
///       activation, assignment, rotation, suspension, rotation cancellation) use actionSeq, revocations use revSeq;
///       a relayed action must use exactly counter + 1; both counters restart at 0 in every new epoch.
///   C2  a set record (rotation / suspension) signs the HIGH-WATER marks (actionSeq, revSeq) of the epoch it closes and
///       the running hash chains of that epoch's action digests (chainA, chainR; every relayed digest is also stored
///       in digestAt[epoch][class][counter]), and
///       a rotation signs its executableAt; while a rotation is pending no enabling action of the closing epoch can be
///       relayed (a revocation cancels the pending rotation), so the signed marks are exactly the epoch's last actions.
///       Gateways accept a record signed in an OLD epoch only if its digest is in that epoch's signed chain.
///   C3  every stored Auth carries recordedAt (block time of the relay); gateways check deadline >= recordedAt.
///   C4  signature withdrawal is per signer and per action DIGEST (withdraw(digest)); a cancelled rotation leaves a
///       k-signed cancellation record (rotationCancel[payloadHash]) that gateways check.
///   C5  no heartbeat() (it wrote registry storage and defeated proof caching): freshness traffic is plain transactions.
/// SUSPECT never makes a gateway refuse; it only raises an alert.
/// Signatures: EIP-712 domain {name "ModelRegistry", version "5", chainId, verifyingContract}; one typed struct
///   Action(uint8 kind,bytes32 payloadHash,uint64 epoch,uint64 deadline,uint256 nonce)
/// with payloadHash = keccak256(abi.encode(<the action's fields>)) (see payload* functions).
contract ModelRegistryV5 {
    // ------------------------------------------------------------------ types
    enum Status { None, Approved, Active, Superseded, Revoked }

    uint8 public constant K_RELEASE = 1;
    uint8 public constant K_ACTIVATE = 2;
    uint8 public constant K_REVOKE = 3;
    uint8 public constant K_CLEAR = 4;
    uint8 public constant K_ROTATE = 5;
    uint8 public constant K_CANCEL_ROTATION = 6;
    uint8 public constant K_SUSPEND = 7;
    uint8 public constant K_ASSIGN = 8;

    /// k signatures of one action, as stored: sigs[2i] = r, sigs[2i+1] = (yParity << 255) | s (EIP-2098)
    struct Auth {
        uint64 epoch;
        uint64 deadline;
        uint64 recordedAt;
        uint256 nonce;
        bytes32[] sigs;
    }

    struct Release {
        bytes32 track;
        bytes32 manifestHash;
        uint64 version;
        uint64 expiresAt;
        uint64 approvedAt;
        uint64 activatedAt;
        Status status;
        bool activateNow;
        Auth rel;          // the Release action's signatures
        Auth act;          // a staged release: the Activate action's signatures (empty when activateNow)
    }

    struct Revocation {
        bytes32 reason;
        Auth auth;
    }

    struct Assignment {
        bytes32 track;
        bytes32[] gateways;
        Auth auth;
    }

    /// approver set of one epoch; epoch 0 = constructor (the gateways' pinned root); later epochs carry the k
    /// signatures of the PREVIOUS epoch's set (kind 1 = rotation, 2 = suspension)
    struct SetRecord {
        uint8 k;
        uint8 kind;
        address suspended;
        address replacement;
        address[] approvers;
        uint64 executableAt;    // rotation: signed earliest adoption time (0 for a suspension)
        uint64 hwAction;        // signed high-water marks of the epoch this record closes
        uint64 hwRev;
        bytes32 chainA;         // signed digest chains of the closed epoch
        bytes32 chainR;
        Auth auth;
    }

    struct RotateArgs {
        address[] approvers;
        uint8 k;
        uint64 executableAt;
        uint64 hwA;
        uint64 hwR;
        bytes32 chainA;
        bytes32 chainR;
        uint64 deadline;
        uint256 nonce;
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
    uint8 public constant BELOW_FLOOR = 9;

    uint64 public constant MAX_VERSION_STEP = 1000;
    uint8 public constant MIN_K = 2;
    uint256 public constant MAX_TRACKS_PER_MANIFEST = 64;

    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant ACTION_TYPEHASH =
        keccak256("Action(uint8 kind,bytes32 payloadHash,uint64 epoch,uint64 deadline,uint256 nonce)");

    // ------------------------------------------------------------------ state (layout read by the proof reader)
    uint8 public k;
    uint8 public n;
    uint64 public epoch;
    uint64 public suspectTtl;
    uint64 public rotationDelay;
    uint64 public flagWindow;
    uint64 public flagCooldown;
    uint64 public proposalWindow;
    uint8 public flagBudget;
    uint8 public proposalBudget;
    mapping(address => bool) public isApprover;
    address[] private approverList;

    uint256 public releaseCount;
    mapping(uint256 => Release) internal releases;
    mapping(bytes32 => mapping(uint64 => uint256)) public releaseAt;           // (track, version) -> id
    mapping(bytes32 => bytes32) public trackOf;                                // gateway -> track (0 = own id)
    mapping(bytes32 => uint256) public assignmentOf;                           // gateway -> assignment record
    mapping(bytes32 => uint64) public gwFloor;                                 // gateway -> version floor
    mapping(bytes32 => uint256) public activeRelease;                          // track -> release id
    mapping(bytes32 => uint64) public maxVersion;                              // track -> highest APPROVED version
    mapping(bytes32 => uint64) public maxActivatedVersion;                     // track -> highest version ever active
    mapping(bytes32 => mapping(bytes32 => uint256)) public releaseOf;          // latest release of (track, manifest)
    mapping(bytes32 => bool) public revokedManifest;                           // manifest -> terminal (all tracks)
    mapping(bytes32 => Revocation) internal revocations;                       // manifest -> signed revocation
    mapping(bytes32 => bytes32[]) internal activeTracksOf;                     // manifest -> tracks where it is active
    mapping(uint256 => uint64) public suspectUntil;
    mapping(uint256 => uint32) public flagRound;                               // bumped when k clear a flag
    mapping(bytes32 => bool) private flagged;                                  // keccak(id, round, approver)
    mapping(uint256 => address[]) private flaggersOf;                          // flaggers of the current round
    mapping(uint256 => mapping(address => uint64)) public flagCooldownUntil;   // (release, approver) -> time
    mapping(address => uint64) public flagWindowStart;
    mapping(address => uint8) public flagsInWindow;
    mapping(address => uint64) public proposalWindowStart;
    mapping(address => uint8) public proposalsInWindow;

    uint256 public assignmentCount;
    mapping(uint256 => Assignment) internal assignments;
    mapping(uint64 => SetRecord) internal approverSets;                        // epoch -> set (epoch+1 while pending)
    uint64 public rotationExecutableAt;                                        // 0 = no rotation pending

    mapping(uint256 => bool) public clearNonceUsed;                            // ClearSuspect nonces (not sequenced)
    mapping(address => mapping(bytes32 => bool)) public withdrawn;             // signer -> action digest -> withdrawn
    mapping(bytes32 => Auth) internal rotationCancel;                          // rotation payload hash -> k-signed cancel
    uint64 public actionSeq;                                                   // enabling actions in the current epoch
    uint64 public revSeq;                                                      // revocations in the current epoch
    bytes32 public chainA;                                                     // keccak chain of enabling digests
    bytes32 public chainR;                                                     // keccak chain of revocation digests
    mapping(uint64 => mapping(uint8 => mapping(uint256 => bytes32))) public digestAt;  // epoch -> class -> counter
    uint256 public proposalCount;

    // ------------------------------------------------------------------ events
    event ActionProposed(uint256 indexed proposalId, uint8 kind, address indexed proposer, uint64 epoch,
                         uint64 deadline, uint256 nonce, bytes32 payloadHash, bytes payload);
    event SignatureWithdrawn(address indexed approver, bytes32 digest);
    event ReleaseCreated(uint256 indexed id, bytes32 indexed track, uint64 version, bytes32 manifestHash,
                         uint64 expiresAt, bool activateNow);
    event Authorised(uint8 indexed kind, uint256 nonce, bytes32 payloadHash, uint64 epoch, address[] signers);
    event ReleaseActivated(uint256 indexed id, bytes32 indexed track, uint64 version, bytes32 manifestHash,
                           uint256 previousId);
    event ReleaseSuperseded(uint256 indexed id, bytes32 indexed track, uint256 byId);
    event ReleaseRevoked(uint256 indexed id, bytes32 indexed track, bytes32 manifestHash, bytes32 reason,
                         bool wasActive, uint256 stoppedActiveId);
    event ManifestRevoked(bytes32 indexed manifestHash, bytes32 reason, uint256 tracksStopped);
    event SuspectRaised(uint256 indexed id, bytes32 indexed track, address indexed approver, bytes32 reason,
                        uint64 until);
    event SuspectCleared(uint256 indexed id, uint64 cooldownUntil);
    event RotationScheduled(uint64 newEpoch, address[] approvers, uint8 k, uint64 executableAt);
    event RotationCancelled(uint64 newEpoch);
    event ApproverSetChanged(uint64 epoch, uint8 kind, address[] approvers, uint8 k);
    event TrackAssigned(bytes32 indexed gateway, bytes32 indexed track, uint256 assignmentId, uint64 floor);

    // ------------------------------------------------------------------ errors
    error NotApprover();
    error BadConfig();
    error ZeroHash();
    error VersionNotIncreasing(uint64 version, uint64 maxSoFar);
    error VersionStepTooLarge(uint64 version, uint64 maxSoFar);
    error AlreadyExpired();
    error ManifestIsRevoked();
    error WrongStatus(Status status);
    error UnknownRelease();
    error AlreadyFlagged();
    error FlagCooldown(uint64 until);
    error FlagBudgetExceeded(uint64 windowEndsAt);
    error ProposalBudgetExceeded(uint64 windowEndsAt);
    error NotNewerThanActivated(uint64 version, uint64 maxActivated);
    error FloorWouldDrop(bytes32 gateway, uint64 floor, uint64 trackVersion);
    error TooManyTracks();
    error TooFewSignatures(uint256 valid, uint8 k);
    error BadSignatureOrder();
    error InvalidSignature(uint256 index);
    error SignerNotApprover(address signer);
    error SignerExcluded(address signer);
    error SignatureWithdrawnErr(address signer);
    error BadSequence(uint256 nonce, uint64 expected);
    error BadHighWater();
    error SignatureExpired(uint64 deadline);
    error NonceUsed(uint8 kind, uint256 nonce);
    error RotationPending();
    error NoRotationPending();
    error RotationNotReady(uint64 executableAt);
    error BadKind();

    modifier onlyApprover() {
        if (!isApprover[msg.sender]) revert NotApprover();
        _;
    }

    constructor(address[] memory approvers_, uint8 k_, uint64 suspectTtl_, uint64 rotationDelay_, uint64 flagWindow_,
                uint8 flagBudget_, uint64 flagCooldown_, uint64 proposalWindow_, uint8 proposalBudget_)
    {
        if (suspectTtl_ == 0 || flagWindow_ == 0 || flagBudget_ == 0 || proposalWindow_ == 0 || proposalBudget_ == 0)
            revert BadConfig();
        _checkConfig(approvers_, k_);
        _install(approvers_, k_);
        SetRecord storage g = approverSets[0];
        g.k = k_;
        for (uint256 i = 0; i < approvers_.length; i++) g.approvers.push(approvers_[i]);
        suspectTtl = suspectTtl_;
        rotationDelay = rotationDelay_;
        flagWindow = flagWindow_;
        flagBudget = flagBudget_;
        flagCooldown = flagCooldown_;
        proposalWindow = proposalWindow_;
        proposalBudget = proposalBudget_;
    }

    // ================================================================== EIP-712
    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("ModelRegistry"), keccak256("5"), block.chainid,
                                    address(this)));
    }

    function actionDigest(uint8 kind, bytes32 payloadHash, uint64 epoch_, uint64 deadline, uint256 nonce)
        public view returns (bytes32)
    {
        bytes32 s = keccak256(abi.encode(ACTION_TYPEHASH, kind, payloadHash, epoch_, deadline, nonce));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), s));
    }

    function payloadRelease(bytes32 track, uint64 version, bytes32 mh, uint64 expiresAt, bool activateNow)
        public pure returns (bytes32)
    {
        return keccak256(abi.encode(track, version, mh, expiresAt, activateNow));
    }

    function payloadActivate(bytes32 track, bytes32 mh, uint64 version) public pure returns (bytes32) {
        return keccak256(abi.encode(track, mh, version));
    }

    function payloadRevoke(bytes32 mh, bytes32 reason) public pure returns (bytes32) {
        return keccak256(abi.encode(mh, reason));
    }

    function payloadAssign(bytes32 track, bytes32[] memory gateways) public pure returns (bytes32) {
        return keccak256(abi.encode(track, keccak256(abi.encodePacked(gateways))));
    }

    function payloadRotate(address[] memory approvers_, uint8 k_, uint64 executableAt, uint64 hwA, uint64 hwR,
                           bytes32 cA, bytes32 cR) public pure returns (bytes32)
    {
        return keccak256(abi.encode(approvers_, k_, executableAt, hwA, hwR, cA, cR));
    }

    function payloadSuspend(address x, address replacement, uint64 hwA, uint64 hwR, bytes32 cA, bytes32 cR)
        public pure returns (bytes32)
    {
        return keccak256(abi.encode(x, replacement, hwA, hwR, cA, cR));
    }

    // ================================================================== proposals (announcements) and cancellation
    /// @notice Announce an action for the approvers to sign (public record; at most proposalBudget per approver per
    ///         proposalWindow, so one key cannot bury honest proposals). Executing it needs the k signatures.
    function propose(uint8 kind, bytes calldata payload, uint64 deadline, uint256 nonce)
        external onlyApprover returns (uint256 id)
    {
        if (kind == 0 || kind > K_ASSIGN) revert BadKind();
        uint64 now_ = uint64(block.timestamp);
        if (now_ >= proposalWindowStart[msg.sender] + proposalWindow) {
            proposalWindowStart[msg.sender] = now_;
            proposalsInWindow[msg.sender] = 0;
        }
        if (proposalsInWindow[msg.sender] >= proposalBudget)
            revert ProposalBudgetExceeded(proposalWindowStart[msg.sender] + proposalWindow);
        proposalsInWindow[msg.sender] += 1;
        id = ++proposalCount;
        emit ActionProposed(id, kind, msg.sender, epoch, deadline, nonce, keccak256(payload), payload);
    }

    /// @notice An approver withdraws its signature of one action digest: the action then needs k OTHER signatures.
    function withdraw(bytes32 digest) external onlyApprover {
        withdrawn[msg.sender][digest] = true;
        emit SignatureWithdrawn(msg.sender, digest);
    }

    // ================================================================== signed actions
    function registerSigned(SignedRelease calldata q, bytes[] calldata sigs) external returns (uint256 id) {
        if (q.manifestHash == bytes32(0) || q.track == bytes32(0)) revert ZeroHash();
        if (q.expiresAt <= block.timestamp) revert AlreadyExpired();
        bytes32 ph = payloadRelease(q.track, q.version, q.manifestHash, q.expiresAt, q.activateNow);
        bytes32[] memory words = _auth(K_RELEASE, ph, q.deadline, q.nonce, sigs, address(0));
        id = _materialize(q.track, q.version, q.manifestHash, q.expiresAt, q.activateNow);
        _store(releases[id].rel, q.deadline, q.nonce, words);
        if (q.activateNow) _activate(id);
    }

    function activateSigned(bytes32 track, bytes32 mh, uint64 version, uint64 deadline, uint256 nonce,
                            bytes[] calldata sigs) external
    {
        uint256 id = releaseAt[track][version];
        if (id == 0 || releases[id].manifestHash != mh) revert UnknownRelease();
        bytes32[] memory words = _auth(K_ACTIVATE, payloadActivate(track, mh, version), deadline, nonce, sigs,
                                       address(0));
        _store(releases[id].act, deadline, nonce, words);
        _activate(id);
    }

    function revokeSigned(bytes32 mh, bytes32 reason, uint64 deadline, uint256 nonce, bytes[] calldata sigs)
        external
    {
        if (mh == bytes32(0)) revert ZeroHash();
        if (revokedManifest[mh]) revert ManifestIsRevoked();
        if (rotationExecutableAt != 0) _clearPending();          // C2: the closing epoch's marks must stay exact
        bytes32[] memory words = _auth(K_REVOKE, payloadRevoke(mh, reason), deadline, nonce, sigs, address(0));
        Revocation storage rv = revocations[mh];
        rv.reason = reason;
        _store(rv.auth, deadline, nonce, words);
        revokedManifest[mh] = true;
        bytes32[] memory ts = activeTracksOf[mh];
        for (uint256 i = 0; i < ts.length; i++) {
            uint256 aid = activeRelease[ts[i]];
            releases[aid].status = Status.Revoked;
            activeRelease[ts[i]] = 0;
            emit ReleaseRevoked(aid, ts[i], mh, reason, true, aid);
        }
        delete activeTracksOf[mh];
        emit ManifestRevoked(mh, reason, ts.length);
    }

    function clearSuspectSigned(uint256 releaseId, uint64 deadline, uint256 nonce, bytes[] calldata sigs) external {
        if (releases[releaseId].status == Status.None) revert UnknownRelease();
        if (block.timestamp > deadline) revert SignatureExpired(deadline);
        if (clearNonceUsed[nonce]) revert BadSequence(nonce, 0);
        clearNonceUsed[nonce] = true;
        _authSigs(K_CLEAR, keccak256(abi.encode(releaseId)), deadline, nonce, sigs, address(0));
        suspectUntil[releaseId] = 0;
        flagRound[releaseId] += 1;
        uint64 until = uint64(block.timestamp) + flagCooldown;
        address[] memory fl = flaggersOf[releaseId];
        for (uint256 i = 0; i < fl.length; i++) flagCooldownUntil[releaseId][fl[i]] = until;
        delete flaggersOf[releaseId];
        emit SuspectCleared(releaseId, until);
    }

    /// @notice Assign gateways to a group track. Reverts if it would lower any gateway's version floor (the
    ///         highest version activated on the tracks the gateway was on).
    function assignTrackSigned(bytes32 track, bytes32[] calldata gateways, uint64 deadline, uint256 nonce,
                               bytes[] calldata sigs) external returns (uint256 aid)
    {
        if (track == bytes32(0) || gateways.length == 0 || gateways.length > 256) revert BadConfig();
        bytes32[] memory words = _auth(K_ASSIGN, payloadAssign(track, gateways), deadline, nonce, sigs, address(0));
        aid = ++assignmentCount;
        Assignment storage a = assignments[aid];
        a.track = track;
        _store(a.auth, deadline, nonce, words);
        uint64 tv = maxActivatedVersion[track];
        for (uint256 i = 0; i < gateways.length; i++) {
            bytes32 gw = gateways[i];
            uint64 cur = maxActivatedVersion[trackFor(gw)];
            uint64 fl = gwFloor[gw] > cur ? gwFloor[gw] : cur;
            if (tv < fl) revert FloorWouldDrop(gw, fl, tv);
            gwFloor[gw] = fl;
            trackOf[gw] = track;
            assignmentOf[gw] = aid;
            a.gateways.push(gw);
            emit TrackAssigned(gw, track, aid, fl);
        }
    }

    /// @notice Schedule a new approver set (effective after rotationDelay; signed by k of the CURRENT set).
    /// @notice Schedule a new approver set (signed by k of the CURRENT set): the signed executableAt must be at
    ///         least rotationDelay ahead; the signed marks must equal the current counters (C2).
    function rotateSigned(RotateArgs calldata q, bytes[] calldata sigs) external {
        if (rotationExecutableAt != 0) revert RotationPending();
        _checkConfig(q.approvers, q.k);
        if (q.executableAt < uint64(block.timestamp) + rotationDelay) revert RotationNotReady(q.executableAt);
        if (q.hwA != actionSeq || q.hwR != revSeq || q.chainA != chainA || q.chainR != chainR) revert BadHighWater();
        bytes32 ph = payloadRotate(q.approvers, q.k, q.executableAt, q.hwA, q.hwR, q.chainA, q.chainR);
        SetRecord storage s = approverSets[epoch + 1];
        _store(s.auth, q.deadline, q.nonce, _auth(K_ROTATE, ph, q.deadline, q.nonce, sigs, address(0)));
        s.k = q.k;
        s.kind = 1;
        for (uint256 i = 0; i < q.approvers.length; i++) s.approvers.push(q.approvers[i]);
        (s.executableAt, s.hwAction, s.hwRev, s.chainA, s.chainR) = (q.executableAt, q.hwA, q.hwR, q.chainA, q.chainR);
        rotationExecutableAt = q.executableAt;
        emit RotationScheduled(epoch + 1, q.approvers, q.k, q.executableAt);
    }

    /// @notice k of the current set cancel the pending rotation; the cancellation is stored (gateways check it).
    function cancelRotationSigned(uint64 deadline, uint256 nonce, bytes[] calldata sigs) external {
        if (rotationExecutableAt == 0) revert NoRotationPending();
        SetRecord storage s = approverSets[epoch + 1];
        bytes32 rp = payloadRotate(s.approvers, s.k, s.executableAt, s.hwAction, s.hwRev, s.chainA, s.chainR);
        _store(rotationCancel[rp], deadline, nonce,
               _auth(K_CANCEL_ROTATION, keccak256(abi.encode(rp)), deadline, nonce, sigs, address(0)));
        _clearPending();
    }

    function executeRotation() external {
        if (rotationExecutableAt == 0) revert NoRotationPending();
        if (block.timestamp < rotationExecutableAt) revert RotationNotReady(rotationExecutableAt);
        SetRecord storage s = approverSets[epoch + 1];
        _uninstall();
        _install(s.approvers, s.k);
        rotationExecutableAt = 0;
        epoch += 1;
        (actionSeq, revSeq, chainA, chainR) = (0, 0, bytes32(0), bytes32(0));
        emit ApproverSetChanged(epoch, 1, s.approvers, s.k);
    }

    /// @notice Emergency removal of a known-compromised key, effective at once (new epoch): k signatures of the
    ///         other current approvers; the remaining set must keep n >= k + 1 unless a replacement key is named
    ///         (so a single further lost key cannot block revocation). Voids a pending rotation.
    struct SuspendArgs {
        address x;
        address replacement;
        uint64 hwA;
        uint64 hwR;
        bytes32 chainA;
        bytes32 chainR;
        uint64 deadline;
        uint256 nonce;
    }

    function suspendSigned(SuspendArgs calldata q, bytes[] calldata sigs) external {
        if (!isApprover[q.x] || q.replacement == q.x || (q.replacement != address(0) && isApprover[q.replacement]))
            revert BadConfig();
        if (uint256(n) - 1 + (q.replacement != address(0) ? 1 : 0) < uint256(k) + 1) revert BadConfig();
        if (rotationExecutableAt != 0) _clearPending();
        if (q.hwA != actionSeq || q.hwR != revSeq || q.chainA != chainA || q.chainR != chainR) revert BadHighWater();
        SetRecord storage s = approverSets[epoch + 1];
        bytes32 ph = payloadSuspend(q.x, q.replacement, q.hwA, q.hwR, q.chainA, q.chainR);
        _store(s.auth, q.deadline, q.nonce, _auth(K_SUSPEND, ph, q.deadline, q.nonce, sigs, q.x));
        (s.chainA, s.chainR) = (q.chainA, q.chainR);
        _suspendRecord(s, q.x, q.replacement, q.hwA, q.hwR);
    }

    function _suspendRecord(SetRecord storage s, address x, address replacement, uint64 hwA, uint64 hwR) internal {
        address[] memory cur = approverList;
        uint8 k_ = k;
        s.k = k_;
        s.kind = 2;
        s.suspended = x;
        s.replacement = replacement;
        (s.hwAction, s.hwRev) = (hwA, hwR);
        for (uint256 i = 0; i < cur.length; i++) if (cur[i] != x) s.approvers.push(cur[i]);
        if (replacement != address(0)) s.approvers.push(replacement);
        _uninstall();
        _install(s.approvers, k_);
        epoch += 1;
        (actionSeq, revSeq, chainA, chainR) = (0, 0, bytes32(0), bytes32(0));
        emit ApproverSetChanged(epoch, 2, s.approvers, k_);
    }

    // ================================================================== single-approver actions
    /// @notice One approver raises a time-bounded alert on a release (gateways alert and keep running; SUSPECT never
    ///         refuses). Once per approver and release per flag round, not during the cooldown after a k-clear, and
    ///         at most flagBudget flags per approver per flagWindow (across all releases).
    function flagSuspect(uint256 releaseId, bytes32 reason) external onlyApprover {
        Release storage r = releases[releaseId];
        if (r.status == Status.None) revert UnknownRelease();
        if (r.status == Status.Revoked) revert WrongStatus(r.status);
        uint64 now_ = uint64(block.timestamp);
        uint64 cd = flagCooldownUntil[releaseId][msg.sender];
        if (now_ < cd) revert FlagCooldown(cd);
        bytes32 fk = keccak256(abi.encode(releaseId, flagRound[releaseId], msg.sender));
        if (flagged[fk]) revert AlreadyFlagged();
        if (now_ >= flagWindowStart[msg.sender] + flagWindow) {
            flagWindowStart[msg.sender] = now_;
            flagsInWindow[msg.sender] = 0;
        }
        if (flagsInWindow[msg.sender] >= flagBudget) revert FlagBudgetExceeded(flagWindowStart[msg.sender] + flagWindow);
        flagsInWindow[msg.sender] += 1;
        flagged[fk] = true;
        flaggersOf[releaseId].push(msg.sender);
        uint64 until = now_ + suspectTtl;
        if (until > suspectUntil[releaseId]) suspectUntil[releaseId] = until;
        emit SuspectRaised(releaseId, r.track, msg.sender, reason, suspectUntil[releaseId]);
    }

    // ================================================================== views
    function trackFor(bytes32 gateway) public view returns (bytes32 t) {
        t = trackOf[gateway];
        if (t == bytes32(0)) t = gateway;
    }

    /// @notice One-call check (the proof reader recomputes it from storage proofs and additionally checks the
    ///         stored approver signatures).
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
        uint256 id = (aid != 0 && v.activeManifest == manifestHash) ? aid : releaseOf[t][manifestHash];   // A1
        v.id = id;
        if (id != 0) {
            Release storage r = releases[id];
            (v.version, v.expiresAt, v.suspectUntil) = (r.version, r.expiresAt, suspectUntil[id]);
        }
        if (revokedManifest[manifestHash]) { v.code = REVOKED; return v; }
        if (id == 0) { v.code = aid == 0 ? NO_ACTIVE : MISMATCH; return v; }
        if (id != aid) { v.code = NOT_ACTIVE; return v; }
        if (v.version < gwFloor[gateway]) { v.code = BELOW_FLOOR; return v; }
        uint64 tnow = nowTs > uint64(block.timestamp) ? nowTs : uint64(block.timestamp);
        if (tnow >= v.expiresAt) { v.code = EXPIRED; return v; }
        v.code = v.suspectUntil > tnow ? SUSPECT : OK;
    }

    function approvers() external view returns (address[] memory) {
        return approverList;
    }

    function getRelease(uint256 id) external view returns (bytes32 track, bytes32 manifestHash, uint64 version,
        uint64 expiresAt, Status status, bool activateNow, uint64 activatedAt)
    {
        Release storage r = releases[id];
        return (r.track, r.manifestHash, r.version, r.expiresAt, r.status, r.activateNow, r.activatedAt);
    }

    function getReleaseAuth(uint256 id, bool activation) external view returns (uint64, uint64, uint256,
                                                                               bytes32[] memory)
    {
        Auth storage a = activation ? releases[id].act : releases[id].rel;
        return (a.epoch, a.deadline, a.nonce, a.sigs);
    }

    function getRevocation(bytes32 mh) external view returns (bytes32 reason, uint64, uint64, uint256,
                                                             bytes32[] memory)
    {
        Revocation storage r = revocations[mh];
        return (r.reason, r.auth.epoch, r.auth.deadline, r.auth.nonce, r.auth.sigs);
    }

    function getAssignment(uint256 aid) external view returns (bytes32 track, bytes32[] memory gws, uint64, uint64,
                                                              uint256, bytes32[] memory)
    {
        Assignment storage a = assignments[aid];
        return (a.track, a.gateways, a.auth.epoch, a.auth.deadline, a.auth.nonce, a.auth.sigs);
    }

    function getApproverSet(uint64 e) external view returns (uint8 k_, uint8 kind, address suspended,
                                                            address replacement, address[] memory a)
    {
        SetRecord storage s = approverSets[e];
        return (s.k, s.kind, s.suspended, s.replacement, s.approvers);
    }

    function rotationCancelled(bytes32 rp) external view returns (bool) {
        return rotationCancel[rp].sigs.length != 0;
    }

    function activeTracks(bytes32 mh) external view returns (bytes32[] memory) {
        return activeTracksOf[mh];
    }

    // ================================================================== internals
    function _install(address[] memory a, uint8 k_) internal {
        for (uint256 i = 0; i < a.length; i++) {
            isApprover[a[i]] = true;
            approverList.push(a[i]);
        }
        k = k_;
        n = uint8(a.length);
    }

    function _uninstall() internal {
        for (uint256 i = 0; i < approverList.length; i++) isApprover[approverList[i]] = false;
        delete approverList;
    }

    function _clearPending() internal {
        uint64 e = epoch + 1;
        delete approverSets[e];
        rotationExecutableAt = 0;
        emit RotationCancelled(e);
    }

    function _checkConfig(address[] memory a, uint8 k_) internal pure {
        if (k_ < MIN_K || a.length > 32 || uint256(k_) + 1 > a.length) revert BadConfig();   // n >= k + 1
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i] == address(0)) revert BadConfig();
            for (uint256 j = 0; j < i; j++) if (a[j] == a[i]) revert BadConfig();
        }
    }

    function _store(Auth storage a, uint64 deadline, uint256 nonce, bytes32[] memory words) internal {
        a.epoch = epoch;
        a.deadline = deadline;
        a.recordedAt = uint64(block.timestamp);
        a.nonce = nonce;
        delete a.sigs;
        for (uint256 i = 0; i < words.length; i++) a.sigs.push(words[i]);
    }

    /// k valid signatures of current approvers (strictly ascending signer addresses, none cancelled for this
    /// (kind, nonce), none equal to `excluded`) over Action(kind, payloadHash, epoch, deadline, nonce).
    /// The nonce is consumed (per kind) before the check; the whole call reverts if the check fails.
    /// C1: the nonce of an enabling action must be actionSeq + 1, of a revocation revSeq + 1 (signed counters);
    /// while a rotation is pending only its cancellation (and a revocation, which cancels it first) is relayable.
    function _auth(uint8 kind, bytes32 payloadHash, uint64 deadline, uint256 nonce, bytes[] calldata sigs,
                   address excluded) internal returns (bytes32[] memory words)
    {
        if (block.timestamp > deadline) revert SignatureExpired(deadline);
        if (kind == K_REVOKE) {
            if (nonce != uint256(revSeq) + 1) revert BadSequence(nonce, revSeq + 1);
            revSeq += 1;
        } else {
            if (rotationExecutableAt != 0 && kind != K_CANCEL_ROTATION) revert RotationPending();
            if (nonce != uint256(actionSeq) + 1) revert BadSequence(nonce, actionSeq + 1);
            actionSeq += 1;
        }
        return _authSigs(kind, payloadHash, deadline, nonce, sigs, excluded);
    }

    function _authSigs(uint8 kind, bytes32 payloadHash, uint64 deadline, uint256 nonce, bytes[] calldata sigs,
                       address excluded) internal returns (bytes32[] memory words)
    {
        bytes32 digest = actionDigest(kind, payloadHash, epoch, deadline, nonce);
        if (kind == K_REVOKE) {
            chainR = keccak256(abi.encode(chainR, digest));
            digestAt[epoch][1][nonce] = digest;
        } else if (kind != K_CLEAR) {
            chainA = keccak256(abi.encode(chainA, digest));
            digestAt[epoch][0][nonce] = digest;
        }
        address[] memory who;
        (words, who) = _checkSigs(digest, sigs, excluded);
        emit Authorised(kind, nonce, payloadHash, epoch, who);
    }

    function _checkSigs(bytes32 digest, bytes[] calldata sigs, address excluded)
        internal view returns (bytes32[] memory words, address[] memory who)
    {
        words = new bytes32[](2 * sigs.length);
        who = new address[](sigs.length);
        address last = address(0);
        for (uint256 i = 0; i < sigs.length; i++) {
            (address s, bytes32 r_, bytes32 vs) = _recover(digest, sigs[i]);
            if (s == address(0)) revert InvalidSignature(i);
            if (s <= last) revert BadSignatureOrder();
            _checkSigner(s, digest, excluded);
            last = s;
            who[i] = s;
            words[2 * i] = r_;
            words[2 * i + 1] = vs;
        }
        if (sigs.length < k) revert TooFewSignatures(sigs.length, k);
    }

    function _checkSigner(address s, bytes32 digest, address excluded) internal view {
        if (!isApprover[s]) revert SignerNotApprover(s);
        if (s == excluded) revert SignerExcluded(s);
        if (withdrawn[s][digest]) revert SignatureWithdrawnErr(s);
    }

    function _recover(bytes32 h, bytes calldata sig) internal pure returns (address, bytes32, bytes32) {
        if (sig.length != 65) return (address(0), 0, 0);
        bytes32 r_;
        bytes32 s_;
        uint8 v;
        assembly {
            r_ := calldataload(sig.offset)
            s_ := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return (address(0), 0, 0);
        if (uint256(s_) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) return (address(0), 0, 0);
        bytes32 vs = bytes32(uint256(s_) | (uint256(v - 27) << 255));
        return (ecrecover(h, v, r_, s_), r_, vs);
    }

    function _materialize(bytes32 t, uint64 version, bytes32 mh, uint64 exp, bool activateNow)
        internal returns (uint256 id)
    {
        uint64 maxV = maxVersion[t];
        if (version <= maxV) revert VersionNotIncreasing(version, maxV);
        if (version - maxV > MAX_VERSION_STEP) revert VersionStepTooLarge(version, maxV);
        if (revokedManifest[mh]) revert ManifestIsRevoked();
        maxVersion[t] = version;
        id = ++releaseCount;
        Release storage r = releases[id];
        r.track = t;
        r.manifestHash = mh;
        r.version = version;
        r.expiresAt = exp;
        r.approvedAt = uint64(block.timestamp);
        r.status = Status.Approved;
        r.activateNow = activateNow;
        releaseAt[t][version] = id;
        releaseOf[t][mh] = id;
        emit ReleaseCreated(id, t, version, mh, exp, activateNow);
    }

    function _activate(uint256 id) internal {
        Release storage r = releases[id];
        if (r.status != Status.Approved) revert WrongStatus(r.status);
        if (block.timestamp >= r.expiresAt) revert AlreadyExpired();
        bytes32 t = r.track;
        bytes32 mh = r.manifestHash;
        if (revokedManifest[mh]) revert ManifestIsRevoked();
        uint64 floor_ = maxActivatedVersion[t];
        if (r.version <= floor_) revert NotNewerThanActivated(r.version, floor_);
        uint256 prevId = activeRelease[t];
        if (prevId != 0) {
            releases[prevId].status = Status.Superseded;
            _removeTrack(releases[prevId].manifestHash, t);
            emit ReleaseSuperseded(prevId, t, id);
        }
        if (activeTracksOf[mh].length >= MAX_TRACKS_PER_MANIFEST) revert TooManyTracks();
        activeTracksOf[mh].push(t);
        r.status = Status.Active;
        r.activatedAt = uint64(block.timestamp);
        activeRelease[t] = id;
        maxActivatedVersion[t] = r.version;
        emit ReleaseActivated(id, t, r.version, mh, prevId);
    }

    function _removeTrack(bytes32 mh, bytes32 t) internal {
        bytes32[] storage l = activeTracksOf[mh];
        uint256 L = l.length;
        for (uint256 i = 0; i < L; i++) {
            if (l[i] == t) {
                l[i] = l[L - 1];
                l.pop();
                return;
            }
        }
    }
}
