// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title AccessGovernanceV4
/// @notice Governance layer for cross-organizational IIoT data sharing with CP-ABE.
/// Changes with respect to AccessPolicyRegistryV3:
///  (1) per-organization roles: each organization administers its own devices,
///      subscribers and topics; only the Attribute Authority (AA) assigns attributes
///      and grants keys;
///  (2) access requests and consumption records are bound to the caller's account
///      (V3 accepted any caller and any subscriberId);
///  (3) the protected user key (encUSK) is delivered in the KeyGranted event log and
///      only a 32-byte commitment is kept in storage (V3 stored the whole encUSK);
///  (4) fixed-size identifiers (bytes32) instead of strings;
///  (5) protected-message integrity can be recorded per message (event only) or once
///      per epoch as a Merkle root over the epoch's ciphertext hashes;
///  (6) no O(n) on-chain scan of pending requests: the AA follows AccessRequested events;
///  (7) explicit revocation state, enforced on-chain and checked by the AA before issuing keys.
contract AccessGovernanceV4 {
    enum Status { None, Pending, Granted, Revoked }

    struct Org { address admin; bool active; }
    struct Subscriber { bytes32 org; address account; bool active; }
    struct Topic { bytes32 ownerOrg; uint64 policyVersion; bool active; }
    struct Request {
        bytes32 subscriberId;
        bytes32 topicId;
        uint64 requestedAt;
        uint64 policyVersion;
        Status status;
    }

    address public immutable consortiumAdmin;
    address public attributeAuthority;

    mapping(bytes32 => Org) public orgs;
    mapping(bytes32 => bytes32) public deviceOrg;
    mapping(bytes32 => Subscriber) public subscribers;
    mapping(bytes32 => string) public subscriberAttributes;
    mapping(bytes32 => Topic) public topics;
    mapping(bytes32 => string) public topicPolicy;
    mapping(uint256 => Request) public requests;
    mapping(uint256 => bytes32) public grantCommitment;
    mapping(bytes32 => mapping(uint64 => bytes32)) public epochRoot;
    uint256 public lastRequestId;

    event OrganizationRegistered(bytes32 indexed org, address admin);
    event AttributeAuthoritySet(address aa);
    event DeviceRegistered(bytes32 indexed deviceId, bytes32 indexed org);
    event SubscriberRegistered(bytes32 indexed subscriberId, bytes32 indexed org, address account);
    event SubscriberAttributesSet(bytes32 indexed subscriberId, string attributes);
    event TopicRegistered(bytes32 indexed topicId, bytes32 indexed ownerOrg, uint64 policyVersion, string policy);
    event AccessRequested(uint256 indexed requestId, bytes32 indexed subscriberId, bytes32 indexed topicId, uint64 policyVersion);
    event KeyGranted(uint256 indexed requestId, bytes32 indexed subscriberId, bytes32 commitment, bytes encryptedUserKey);
    event AccessRevoked(uint256 indexed requestId, bytes32 indexed subscriberId, address by);
    event MessageRecorded(bytes32 indexed topicId, bytes32 ciphertextHash);
    event EpochRootRecorded(bytes32 indexed topicId, uint64 indexed epoch, bytes32 root, uint32 messageCount);
    event ConsumptionRecorded(uint256 indexed requestId, uint64 indexed epoch, bytes32 resultHash);

    error NotAuthorized();
    error InvalidState();

    modifier onlyConsortiumAdmin() {
        if (msg.sender != consortiumAdmin) revert NotAuthorized();
        _;
    }

    modifier onlyOrgAdmin(bytes32 org) {
        Org storage o = orgs[org];
        if (!o.active || msg.sender != o.admin) revert NotAuthorized();
        _;
    }

    modifier onlyAA() {
        if (msg.sender != attributeAuthority) revert NotAuthorized();
        _;
    }

    constructor(address aa) {
        consortiumAdmin = msg.sender;
        attributeAuthority = aa;
        emit AttributeAuthoritySet(aa);
    }

    // ------------------------------------------------------------ consortium
    function registerOrganization(bytes32 org, address admin) external onlyConsortiumAdmin {
        orgs[org] = Org(admin, true);
        emit OrganizationRegistered(org, admin);
    }

    function setAttributeAuthority(address aa) external onlyConsortiumAdmin {
        attributeAuthority = aa;
        emit AttributeAuthoritySet(aa);
    }

    // ------------------------------------------------------------ organizations
    function registerDevice(bytes32 deviceId, bytes32 org) external onlyOrgAdmin(org) {
        bytes32 current = deviceOrg[deviceId];
        if (current != bytes32(0) && current != org) revert NotAuthorized();
        deviceOrg[deviceId] = org;
        emit DeviceRegistered(deviceId, org);
    }

    function registerSubscriber(bytes32 subscriberId, bytes32 org, address account)
        external onlyOrgAdmin(org)
    {
        Subscriber storage s = subscribers[subscriberId];
        if (s.active && s.org != org) revert NotAuthorized();
        subscribers[subscriberId] = Subscriber(org, account, true);
        emit SubscriberRegistered(subscriberId, org, account);
    }

    /// The data owner's organization defines (or updates) the policy of its topics.
    function registerTopic(bytes32 topicId, bytes32 ownerOrg, string calldata policy)
        external onlyOrgAdmin(ownerOrg)
    {
        Topic storage t = topics[topicId];
        if (t.active && t.ownerOrg != ownerOrg) revert NotAuthorized();
        uint64 v = t.policyVersion + 1;
        topics[topicId] = Topic(ownerOrg, v, true);
        topicPolicy[topicId] = policy;
        emit TopicRegistered(topicId, ownerOrg, v, policy);
    }

    // ------------------------------------------------------------ attribute authority
    function setSubscriberAttributes(bytes32 subscriberId, string calldata attributes)
        external onlyAA
    {
        if (!subscribers[subscriberId].active) revert InvalidState();
        subscriberAttributes[subscriberId] = attributes;
        emit SubscriberAttributesSet(subscriberId, attributes);
    }

    /// The encrypted user key is delivered only in the event log; storage keeps a
    /// 32-byte commitment that the subscriber checks after ECIES decryption.
    function grantKey(uint256 requestId, bytes32 commitment, bytes calldata encryptedUserKey)
        external onlyAA
    {
        Request storage r = requests[requestId];
        if (r.status != Status.Pending) revert InvalidState();
        r.status = Status.Granted;
        grantCommitment[requestId] = commitment;
        emit KeyGranted(requestId, r.subscriberId, commitment, encryptedUserKey);
    }

    // ------------------------------------------------------------ subscribers
    /// Bound to the caller: only the account registered for subscriberId may request.
    function requestAccess(bytes32 subscriberId, bytes32 topicId) external returns (uint256 id) {
        Subscriber storage s = subscribers[subscriberId];
        if (!s.active || s.account != msg.sender) revert NotAuthorized();
        Topic storage t = topics[topicId];
        if (!t.active) revert InvalidState();
        id = ++lastRequestId;
        requests[id] = Request(subscriberId, topicId, uint64(block.timestamp), t.policyVersion, Status.Pending);
        emit AccessRequested(id, subscriberId, topicId, t.policyVersion);
    }

    /// Bound to the caller: only the subscriber that holds the grant records consumption.
    function recordConsumption(uint256 requestId, uint64 epoch, bytes32 resultHash) external {
        Request storage r = requests[requestId];
        if (r.status != Status.Granted) revert InvalidState();
        if (subscribers[r.subscriberId].account != msg.sender) revert NotAuthorized();
        emit ConsumptionRecorded(requestId, epoch, resultHash);
    }

    // ------------------------------------------------------------ revocation
    /// The topic owner or the AA revokes a request or grant. The revocation state is
    /// checked on-chain (no further grant, no consumption record) and by the AA before
    /// issuing keys; it does not invalidate a user key that was already delivered.
    function revokeAccess(uint256 requestId) external {
        Request storage r = requests[requestId];
        if (r.status != Status.Granted && r.status != Status.Pending) revert InvalidState();
        bytes32 owner = topics[r.topicId].ownerOrg;
        if (msg.sender != attributeAuthority && msg.sender != orgs[owner].admin) revert NotAuthorized();
        r.status = Status.Revoked;
        emit AccessRevoked(requestId, r.subscriberId, msg.sender);
    }

    // ------------------------------------------------------------ data integrity
    /// Per-message integrity reference (event only).
    function recordMessage(bytes32 topicId, bytes32 ciphertextHash)
        external onlyOrgAdmin(topics[topicId].ownerOrg)
    {
        emit MessageRecorded(topicId, ciphertextHash);
    }

    /// Per-epoch integrity reference: Merkle root over the epoch's ciphertext hashes.
    function recordEpochRoot(bytes32 topicId, uint64 epoch, bytes32 root, uint32 messageCount)
        external onlyOrgAdmin(topics[topicId].ownerOrg)
    {
        if (epochRoot[topicId][epoch] != bytes32(0)) revert InvalidState();
        epochRoot[topicId][epoch] = root;
        emit EpochRootRecorded(topicId, epoch, root, messageCount);
    }

    // ------------------------------------------------------------ views
    function getRequest(uint256 requestId) external view returns (Request memory) {
        return requests[requestId];
    }
}
