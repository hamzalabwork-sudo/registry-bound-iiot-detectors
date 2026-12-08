// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title ModelRegistryV6 - quorum-governed model releases, SIMPLIFIED (round-5 R2 M1/M2/M4, R6 M5, R8 M1)
/// @notice Differences from V5 (every removal is listed in RESULTS_V6.md):
///   - signatures are bearer authorisations once relayed: withdraw(digest) only stops a FUTURE relay (gateways never
///     re-check it); withdraw is rate-limited per approver (it changes the storage root);
///   - an approver-set change (rotation) takes effect IMMEDIATELY in the transaction that relays it: k of the current
///     set sign the new set together with the EXACT counters and digest chains of the epoch it closes. There is no
///     pending rotation, no executableAt, no cancellation record, no suspension, no auto-cancel: no unsigned state
///     transition can change which approver set a gateway adopts;
///   - removed: SUSPECT (flag / clear), propose(), staged releases (a release is active when relayed), gwFloor;
///   - track namespaces: ownTrack(gw) = keccak256("p4-own-track", gw), groupTrack(name) = keccak256("p4-group-track",
///     name); an assignment names a GROUP and can only point gateways at group tracks.
/// Signatures: EIP-712 domain {name "ModelRegistry", version "6", chainId, verifyingContract}; one typed struct
///   Action(uint8 kind,bytes32 payloadHash,uint64 epoch,uint64 deadline,uint256 nonce)
/// nonce = signed per-epoch counter: enabling actions (release, assignment, rotation) actionSeq + 1, revocations
/// revSeq + 1. Every relayed digest is stored in digestAt[epoch][class][counter] and folded into chainA / chainR.
contract ModelRegistryV6 {
    enum Status { None, Active, Superseded, Revoked }

    uint8 public constant K_RELEASE = 1;
    uint8 public constant K_REVOKE = 2;
    uint8 public constant K_ASSIGN = 3;
    uint8 public constant K_ROTATE = 4;

    struct Auth {
        uint64 epoch;
        uint64 deadline;
        uint64 recordedAt;
        uint256 nonce;
        bytes32[] sigs;          // EIP-2098 words: sigs[2i] = r, sigs[2i+1] = (yParity << 255) | s
    }

    struct Release {
        bytes32 track;
        bytes32 manifestHash;
        uint64 version;
        uint64 expiresAt;
        Status status;
        Auth auth;
    }

    struct Revocation {
        bytes32 reason;
        Auth auth;
    }

    struct Assignment {
        bytes32 group;           // group NAME; track = groupTrack(group)
        bytes32[] gateways;
        Auth auth;
    }

    struct SetRecord {
        uint8 k;
        address[] approvers;
        uint64 hwAction;         // signed counters of the epoch this record closes
        uint64 hwRev;
        bytes32 chainA;          // signed digest chains of the closed epoch
        bytes32 chainR;
        Auth auth;
    }

    struct SignedRelease {
        bytes32 subject;         // the gateway id (own track) or the group name (group track)
        uint64 version;
        bytes32 manifestHash;
        uint64 expiresAt;
        uint64 deadline;
        uint256 nonce;
    }

    struct RotateArgs {
        address[] approvers;
        uint8 k;
        uint64 hwA;
        uint64 hwR;
        bytes32 chainA;
        bytes32 chainR;
        uint64 deadline;
        uint256 nonce;
    }

    uint8 public constant OK = 0;
    uint8 public constant NO_ACTIVE = 1;
    uint8 public constant MISMATCH = 2;
    uint8 public constant EXPIRED = 3;
    uint8 public constant REVOKED = 4;
    uint8 public constant NOT_ACTIVE = 5;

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
    uint64 public actionSeq;
    uint64 public revSeq;
    uint64 public withdrawWindow;
    uint8 public withdrawBudget;
    mapping(address => bool) public isApprover;
    address[] private approverList;
    bytes32 public chainA;
    bytes32 public chainR;

    uint256 public releaseCount;
    mapping(uint256 => Release) internal releases;
    mapping(bytes32 => uint64) public maxVersion;                              // track -> highest version
    mapping(bytes32 => mapping(bytes32 => uint256)) public releaseOf;          // latest release of (track, manifest)
    mapping(bytes32 => uint256) public activeRelease;                          // track -> release id
    mapping(bytes32 => bytes32) public trackOf;                                // gateway -> GROUP track (0 = none)
    mapping(bytes32 => uint256) public assignmentOf;                           // gateway -> assignment record
    mapping(bytes32 => bool) public revokedManifest;                           // manifest -> terminal (all tracks)
    mapping(bytes32 => Revocation) internal revocations;
    mapping(bytes32 => bytes32[]) internal activeTracksOf;
    uint256 public assignmentCount;
    mapping(uint256 => Assignment) internal assignments;
    mapping(uint64 => SetRecord) internal approverSets;                        // epoch -> set (1.. by rotation)
    mapping(uint64 => mapping(uint8 => mapping(uint256 => bytes32))) public digestAt;  // epoch -> class -> counter
    mapping(address => mapping(bytes32 => bool)) public withdrawn;             // signer -> digest (relay stop only)
    mapping(address => uint64) public withdrawWindowStart;
    mapping(address => uint8) public withdrawsInWindow;

    // ------------------------------------------------------------------ events
    event SignatureWithdrawn(address indexed approver, bytes32 digest);
    event Authorised(uint8 indexed kind, uint256 nonce, bytes32 payloadHash, uint64 epoch, address[] signers);
    event ReleaseActivated(uint256 indexed id, bytes32 indexed track, uint64 version, bytes32 manifestHash,
                           uint256 previousId);
    event ManifestRevoked(bytes32 indexed manifestHash, bytes32 reason, uint256 tracksStopped);
    event TrackAssigned(bytes32 indexed gateway, bytes32 indexed track, uint256 assignmentId);
    event ApproverSetChanged(uint64 epoch, address[] approvers, uint8 k);

    // ------------------------------------------------------------------ errors
    error NotApprover();
    error BadConfig();
    error ZeroHash();
    error VersionNotIncreasing(uint64 version, uint64 maxSoFar);
    error VersionStepTooLarge(uint64 version, uint64 maxSoFar);
    error AlreadyExpired();
    error ManifestIsRevoked();
    error TooManyTracks();
    error TooFewSignatures(uint256 valid, uint8 k);
    error BadSignatureOrder();
    error InvalidSignature(uint256 index);
    error SignerNotApprover(address signer);
    error SignatureWithdrawnErr(address signer);
    error BadSequence(uint256 nonce, uint64 expected);
    error BadHighWater();
    error SignatureExpired(uint64 deadline);
    error WithdrawBudgetExceeded(uint64 windowEndsAt);
    error OwnTrackOfAssignedGateway(bytes32 gateway);

    constructor(address[] memory approvers_, uint8 k_, uint64 withdrawWindow_, uint8 withdrawBudget_) {
        if (withdrawWindow_ == 0 || withdrawBudget_ == 0) revert BadConfig();
        _checkConfig(approvers_, k_);
        _install(approvers_, k_);
        SetRecord storage g = approverSets[0];
        g.k = k_;
        for (uint256 i = 0; i < approvers_.length; i++) g.approvers.push(approvers_[i]);
        withdrawWindow = withdrawWindow_;
        withdrawBudget = withdrawBudget_;
    }

    // ================================================================== EIP-712 and payloads
    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("ModelRegistry"), keccak256("6"), block.chainid,
                                    address(this)));
    }

    function actionDigest(uint8 kind, bytes32 payloadHash, uint64 epoch_, uint64 deadline, uint256 nonce)
        public view returns (bytes32)
    {
        bytes32 s = keccak256(abi.encode(ACTION_TYPEHASH, kind, payloadHash, epoch_, deadline, nonce));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), s));
    }

    function ownTrack(bytes32 gateway) public pure returns (bytes32) {
        return keccak256(abi.encode(bytes32("p4-own-track"), gateway));
    }

    function groupTrack(bytes32 name) public pure returns (bytes32) {
        return keccak256(abi.encode(bytes32("p4-group-track"), name));
    }

    function payloadRelease(bytes32 track, uint64 version, bytes32 mh, uint64 expiresAt)
        public pure returns (bytes32)
    {
        return keccak256(abi.encode(track, version, mh, expiresAt));
    }

    function payloadRevoke(bytes32 mh, bytes32 reason) public pure returns (bytes32) {
        return keccak256(abi.encode(mh, reason));
    }

    function payloadAssign(bytes32 group, bytes32[] memory gateways) public pure returns (bytes32) {
        return keccak256(abi.encode(group, keccak256(abi.encodePacked(gateways))));
    }

    function payloadRotate(address[] memory approvers_, uint8 k_, uint64 hwA, uint64 hwR, bytes32 cA, bytes32 cR)
        public pure returns (bytes32)
    {
        return keccak256(abi.encode(approvers_, k_, hwA, hwR, cA, cR));
    }

    // ================================================================== single-approver action
    /// @notice Stops a FUTURE relay of a signature set containing the caller's signature of `digest`. It never voids a
    ///         relayed record (gateways do not re-check withdrawals). At most withdrawBudget per withdrawWindow.
    function withdraw(bytes32 digest) external {
        if (!isApprover[msg.sender]) revert NotApprover();
        uint64 now_ = uint64(block.timestamp);
        if (now_ >= withdrawWindowStart[msg.sender] + withdrawWindow) {
            withdrawWindowStart[msg.sender] = now_;
            withdrawsInWindow[msg.sender] = 0;
        }
        if (withdrawsInWindow[msg.sender] >= withdrawBudget)
            revert WithdrawBudgetExceeded(withdrawWindowStart[msg.sender] + withdrawWindow);
        withdrawsInWindow[msg.sender] += 1;
        withdrawn[msg.sender][digest] = true;
        emit SignatureWithdrawn(msg.sender, digest);
    }

    // ================================================================== k-signed actions
    /// @notice Register and activate a release. The TRACK is derived here from the signed-over subject: own = true ->
    ///         ownTrack(subject) (subject = gateway id; reverts if that gateway is assigned to a group), own = false ->
    ///         groupTrack(subject) (subject = group name). The signed payload binds the derived track, so a release
    ///         signed for one namespace cannot be relayed into the other (round-5 fix of the own-track bypass found by
    ///         the v6 invariant probe before the freeze).
    function registerSigned(SignedRelease calldata q, bool own, bytes[] calldata sigs) external returns (uint256 id) {
        if (q.manifestHash == bytes32(0) || q.subject == bytes32(0)) revert ZeroHash();
        if (q.expiresAt <= block.timestamp) revert AlreadyExpired();
        bytes32 track = own ? ownTrack(q.subject) : groupTrack(q.subject);
        if (own && trackOf[q.subject] != bytes32(0)) revert OwnTrackOfAssignedGateway(q.subject);
        bytes32 ph = payloadRelease(track, q.version, q.manifestHash, q.expiresAt);
        bytes32[] memory words = _auth(K_RELEASE, ph, q.deadline, q.nonce, sigs);
        uint64 maxV = maxVersion[track];
        if (q.version <= maxV) revert VersionNotIncreasing(q.version, maxV);
        if (q.version - maxV > MAX_VERSION_STEP) revert VersionStepTooLarge(q.version, maxV);
        if (revokedManifest[q.manifestHash]) revert ManifestIsRevoked();
        maxVersion[track] = q.version;
        id = ++releaseCount;
        Release storage r = releases[id];
        (r.track, r.manifestHash, r.version, r.expiresAt) = (track, q.manifestHash, q.version, q.expiresAt);
        _store(r.auth, q.deadline, q.nonce, words);
        releaseOf[track][q.manifestHash] = id;
        uint256 prevId = activeRelease[track];
        if (prevId != 0) {
            releases[prevId].status = Status.Superseded;
            _removeTrack(releases[prevId].manifestHash, track);
        }
        if (activeTracksOf[q.manifestHash].length >= MAX_TRACKS_PER_MANIFEST) revert TooManyTracks();
        activeTracksOf[q.manifestHash].push(track);
        r.status = Status.Active;
        activeRelease[track] = id;
        emit ReleaseActivated(id, track, q.version, q.manifestHash, prevId);
    }

    function revokeSigned(bytes32 mh, bytes32 reason, uint64 deadline, uint256 nonce, bytes[] calldata sigs) external {
        if (mh == bytes32(0)) revert ZeroHash();
        if (revokedManifest[mh]) revert ManifestIsRevoked();
        bytes32[] memory words = _auth(K_REVOKE, payloadRevoke(mh, reason), deadline, nonce, sigs);
        Revocation storage rv = revocations[mh];
        rv.reason = reason;
        _store(rv.auth, deadline, nonce, words);
        revokedManifest[mh] = true;
        bytes32[] memory ts = activeTracksOf[mh];
        for (uint256 i = 0; i < ts.length; i++) {
            releases[activeRelease[ts[i]]].status = Status.Revoked;
            activeRelease[ts[i]] = 0;
        }
        delete activeTracksOf[mh];
        emit ManifestRevoked(mh, reason, ts.length);
    }

    /// @notice Point gateways at the track of GROUP `group` (assignments are permanent group membership changes; a
    ///         gateway is never moved back to an own track by the registry).
    function assignTrackSigned(bytes32 group, bytes32[] calldata gateways, uint64 deadline, uint256 nonce,
                               bytes[] calldata sigs) external returns (uint256 aid)
    {
        if (group == bytes32(0) || gateways.length == 0 || gateways.length > 256) revert BadConfig();
        bytes32[] memory words = _auth(K_ASSIGN, payloadAssign(group, gateways), deadline, nonce, sigs);
        aid = ++assignmentCount;
        Assignment storage a = assignments[aid];
        a.group = group;
        _store(a.auth, deadline, nonce, words);
        bytes32 t = groupTrack(group);
        for (uint256 i = 0; i < gateways.length; i++) {
            trackOf[gateways[i]] = t;
            assignmentOf[gateways[i]] = aid;
            a.gateways.push(gateways[i]);
            emit TrackAssigned(gateways[i], t, aid);
        }
    }

    /// @notice Replace the approver set NOW: k of the current set sign the new set and the exact counters / digest
    ///         chains of the epoch this closes. Also the emergency path for a compromised key.
    function rotateSigned(RotateArgs calldata q, bytes[] calldata sigs) external {
        _checkConfig(q.approvers, q.k);
        if (q.hwA != actionSeq || q.hwR != revSeq || q.chainA != chainA || q.chainR != chainR) revert BadHighWater();
        bytes32 ph = payloadRotate(q.approvers, q.k, q.hwA, q.hwR, q.chainA, q.chainR);
        SetRecord storage s = approverSets[epoch + 1];
        _store(s.auth, q.deadline, q.nonce, _auth(K_ROTATE, ph, q.deadline, q.nonce, sigs));
        s.k = q.k;
        for (uint256 i = 0; i < q.approvers.length; i++) s.approvers.push(q.approvers[i]);
        (s.hwAction, s.hwRev, s.chainA, s.chainR) = (q.hwA, q.hwR, q.chainA, q.chainR);
        _uninstall();
        _install(q.approvers, q.k);
        epoch += 1;
        (actionSeq, revSeq, chainA, chainR) = (0, 0, bytes32(0), bytes32(0));
        emit ApproverSetChanged(epoch, q.approvers, q.k);
    }

    // ================================================================== views
    /// @notice One-call check (the proof reader recomputes it from storage proofs and checks the stored signatures).
    ///         groupMode is the gateway's PROVISIONED track mode.
    function verify(bytes32 gateway, bytes32 manifestHash, uint64 nowTs, bool groupMode)
        external view returns (uint8 code, bytes32 track, uint256 id, uint64 version, uint64 expiresAt,
                               uint256 activeId, bytes32 activeManifest, uint64 ep)
    {
        ep = epoch;
        track = groupMode ? trackOf[gateway] : ownTrack(gateway);
        activeId = track == bytes32(0) ? 0 : activeRelease[track];
        if (activeId != 0) activeManifest = releases[activeId].manifestHash;
        id = (activeId != 0 && activeManifest == manifestHash) ? activeId : releaseOf[track][manifestHash];
        if (id != 0) (version, expiresAt) = (releases[id].version, releases[id].expiresAt);
        if (revokedManifest[manifestHash]) return (REVOKED, track, id, version, expiresAt, activeId, activeManifest, ep);
        if (id == 0) return (activeId == 0 ? NO_ACTIVE : MISMATCH, track, id, version, expiresAt, activeId,
                             activeManifest, ep);
        if (id != activeId) return (NOT_ACTIVE, track, id, version, expiresAt, activeId, activeManifest, ep);
        uint64 tnow = nowTs > uint64(block.timestamp) ? nowTs : uint64(block.timestamp);
        code = tnow >= expiresAt ? EXPIRED : OK;
    }

    function approvers() external view returns (address[] memory) {
        return approverList;
    }

    function getRelease(uint256 id) external view returns (bytes32, bytes32, uint64, uint64, Status) {
        Release storage r = releases[id];
        return (r.track, r.manifestHash, r.version, r.expiresAt, r.status);
    }

    function getApproverSet(uint64 e) external view returns (uint8, address[] memory, uint64, uint64) {
        SetRecord storage s = approverSets[e];
        return (s.k, s.approvers, s.hwAction, s.hwRev);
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

    /// k valid signatures of current approvers (strictly ascending signers, none withdrawn for this digest) over
    /// Action(kind, payloadHash, epoch, deadline, nonce); nonce = the next signed counter of the action's class.
    function _auth(uint8 kind, bytes32 payloadHash, uint64 deadline, uint256 nonce, bytes[] calldata sigs)
        internal returns (bytes32[] memory words)
    {
        if (block.timestamp > deadline) revert SignatureExpired(deadline);
        bytes32 digest = actionDigest(kind, payloadHash, epoch, deadline, nonce);
        if (kind == K_REVOKE) {
            if (nonce != uint256(revSeq) + 1) revert BadSequence(nonce, revSeq + 1);
            revSeq += 1;
            chainR = keccak256(abi.encode(chainR, digest));
            digestAt[epoch][1][nonce] = digest;
        } else {
            if (nonce != uint256(actionSeq) + 1) revert BadSequence(nonce, actionSeq + 1);
            actionSeq += 1;
            chainA = keccak256(abi.encode(chainA, digest));
            digestAt[epoch][0][nonce] = digest;
        }
        if (sigs.length < k || sigs.length > n) revert TooFewSignatures(sigs.length, k);
        words = new bytes32[](2 * sigs.length);
        address[] memory who = new address[](sigs.length);
        address last = address(0);
        for (uint256 i = 0; i < sigs.length; i++) {
            (address s, bytes32 r_, bytes32 vs) = _recover(digest, sigs[i]);
            if (s == address(0)) revert InvalidSignature(i);
            if (s <= last) revert BadSignatureOrder();
            if (!isApprover[s]) revert SignerNotApprover(s);
            if (withdrawn[s][digest]) revert SignatureWithdrawnErr(s);
            last = s;
            who[i] = s;
            words[2 * i] = r_;
            words[2 * i + 1] = vs;
        }
        emit Authorised(kind, nonce, payloadHash, epoch, who);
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
