// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/**
 * CoinspiritCertificate - certification as a token you can see in a wallet.
 *
 * ## ⭐ The one decision everything else follows from
 *
 * **The register is the authority. The NFT is the representation.**
 *
 * The tempting design makes the token itself the certificate: hold it, you are
 * certified. That design cannot revoke. Once a token is in somebody's wallet,
 * withdrawing the certification means clawing the token back, which needs a
 * power to move other people's property - and an issuer who holds that power
 * has made every certificate revocable-by-seizure, which is worse than the
 * problem it solves.
 *
 * So the record lives here as mutable state, and the token merely *points at
 * it*. Revoking sets a field. The token stays exactly where it is and every
 * wallet that renders it shows REVOKED, because `tokenURI` reads the record
 * rather than a frozen snapshot. A paper certificate is a copy of a registry
 * entry, not the entry itself; this is the same arrangement.
 *
 * ## ⛔ Soulbound, and why
 *
 * A certificate is about a subject. If it can be transferred it can be sold,
 * and a credential that can be bought certifies nothing about whoever ends up
 * holding it. Transfers are refused - not discouraged, refused - and there is
 * no admin path around it.
 *
 * This is the same argument that makes Molibra's chalk non-transferable. A
 * priced credential and a priced vote fail for identical reasons.
 *
 * ## ⭐ Privacy: the subject is a commitment
 *
 * `subject` is `keccak256(identity ‖ salt)`, never a name. An immutable public
 * register of identified people cannot satisfy UK GDPR art. 17 or LGPD art. 18.
 * The holder proves a record is theirs by revealing the salt to whoever asks.
 *
 * ⚠ The NFT is nonetheless more revealing than a bare attestation, because the
 * holding address is itself a handle. A subject who wants unlinkability should
 * hold each certificate at a fresh address. Said here rather than left implied.
 *
 * ## ⛔ Why revocation carries an explicit flag, not just a date
 *
 * The obvious encoding uses `revokedAt == 0` to mean "not revoked" and writes
 * `block.timestamp` on revocation. That makes a legitimate value - timestamp
 * zero - collide with the sentinel, so a revocation at that moment would
 * silently do nothing. Mainnet timestamps are never zero, so it is not
 * exploitable there; it is still a rule that can be satisfied and appear
 * unsatisfied, which is the shape of a bug worth removing rather than
 * reasoning around. The harness caught exactly this.
 *
 * ## Paying in the coin
 *
 * Minting burns `mintCost` of Coinspirit from the caller. The coin is not
 * decoration on the register - it is what makes an entry cost something, which
 * is what stops a register filling with noise.
 *
 * ⭐ **Flash minting cannot buy a free certificate.** WSRO implements ERC-3156
 * with a zero fee and an effectively unbounded limit, so anyone can hold an
 * arbitrary balance inside one transaction. But burning is destruction: burnt
 * units cannot repay the loan, so the flash-loan callback fails its repayment
 * check and the whole transaction reverts. The attacker must own the units
 * being burned. This is the same property the Molibra bridge relies on.
 */

interface IERC20Burnable {
    function burnFrom(address account, uint256 value) external;
}

interface IERC721Receiver {
    function onERC721Received(address, address, uint256, bytes calldata)
        external returns (bytes4);
}

contract CoinspiritCertificate {
    // ------------------------------------------------------------- the record

    struct Record {
        bytes32 scheme;       // keccak256("coinspirit:scheme:v1" ‖ name)
        bytes32 subject;      // keccak256(identity ‖ salt) - never a name
        bytes32 document;     // hash of the backing paperwork; the paper stays off chain
        uint64  issuedAt;     // priority date. NEVER moved by a renewal
        uint64  expiresAt;    // 0 = no expiry
        uint64  revokedAt;    // WHEN it was revoked - see `revoked` for WHETHER
        bool    revoked;      // explicit flag: never infer revocation from a timestamp
        address issuer;
    }

    /// attestationId => record. The id is derived, so it cannot be squatted.
    mapping(bytes32 => Record) public records;
    /// tokenId => attestationId. The token points at the record; it is not the record.
    mapping(uint256 => bytes32) public attestationOf;
    mapping(bytes32 => uint256) public tokenOf;

    // ------------------------------------------------------- minimal ERC-721

    string public constant name = "Coinspirit Certificate";
    string public constant symbol = "CSPRC";
    uint256 public totalSupply;

    mapping(uint256 => address) private _ownerOf;
    mapping(address => uint256) private _balanceOf;

    // ------------------------------------------------------------- authority

    address public issuer;
    IERC20Burnable public immutable coin;
    uint256 public mintCost;

    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    event Certified(bytes32 indexed id, uint256 indexed tokenId, bytes32 indexed subject,
        bytes32 scheme, uint64 issuedAt, uint64 expiresAt);
    event Revoked(bytes32 indexed id, uint64 at);
    event Renewed(bytes32 indexed id, uint64 newExpiry);
    event Amended(bytes32 indexed id, bytes32 document);
    event IssuerTransferred(address indexed from, address indexed to);
    event MintCostChanged(uint256 from, uint256 to);

    error NotIssuer();
    error Soulbound();
    error NoSuchRecord();
    error AlreadyCertified();
    error AlreadyRevoked();
    error BadDates();
    error RenewalMustExtend();
    error ZeroSubject();

    modifier onlyIssuer() {
        if (msg.sender != issuer) revert NotIssuer();
        _;
    }

    constructor(IERC20Burnable coin_, uint256 mintCost_) {
        coin = coin_;
        mintCost = mintCost_;
        issuer = msg.sender;
    }

    // ------------------------------------------------------------ the id

    /**
     * Derived exactly as `attestationId` does in src/attest.js.
     *
     * ⛔ The two MUST agree. `abi.encodePacked` of a string, an address, two
     * bytes32 and a uint64 is the same byte sequence the JavaScript builds, and
     * the harness asserts it rather than assuming it - an earlier draft of the
     * JavaScript used NIST SHA3-256 instead of keccak256, which would have made
     * every id silently different forever.
     */
    function attestationId(
        address issuer_, bytes32 scheme, bytes32 subject, uint64 issuedAt
    ) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            "coinspirit:attestation:v1", issuer_, scheme, subject, issuedAt));
    }

    // ----------------------------------------------------------- certifying

    /**
     * Certify a subject. Burns `mintCost` of the coin from the caller and mints
     * one soulbound token to `holder`.
     *
     * `holder` is where the certificate is displayed; `subject` is who it is
     * about. They are separate on purpose: a subject may want the certificate
     * held at an address that is not otherwise theirs.
     */
    function certify(
        address holder, bytes32 scheme, bytes32 subject,
        uint64 issuedAt, uint64 expiresAt, bytes32 document
    ) external onlyIssuer returns (bytes32 id, uint256 tokenId) {
        if (subject == bytes32(0) || scheme == bytes32(0)) revert ZeroSubject();
        if (issuedAt == 0) revert BadDates();
        if (expiresAt != 0 && expiresAt <= issuedAt) revert BadDates();

        id = attestationId(msg.sender, scheme, subject, issuedAt);
        if (records[id].issuedAt != 0) revert AlreadyCertified();

        records[id] = Record({
            scheme: scheme, subject: subject, document: document,
            issuedAt: issuedAt, expiresAt: expiresAt, revokedAt: 0, revoked: false,
            issuer: msg.sender
        });

        // Burn first, mint second: nothing is issued unless the cost was paid.
        if (mintCost != 0) coin.burnFrom(msg.sender, mintCost);

        tokenId = ++totalSupply;
        attestationOf[tokenId] = id;
        tokenOf[id] = tokenId;
        _ownerOf[tokenId] = holder;
        _balanceOf[holder] += 1;

        emit Transfer(address(0), holder, tokenId);
        emit Certified(id, tokenId, subject, scheme, issuedAt, expiresAt);
    }

    /**
     * ⭐ Revoking changes the RECORD, never the token's location.
     *
     * The certificate stays in the holder's wallet and renders as revoked. No
     * power to move somebody else's property is needed, and therefore none
     * exists here.
     */
    function revoke(bytes32 id) external onlyIssuer {
        Record storage r = records[id];
        if (r.issuedAt == 0) revert NoSuchRecord();
        if (r.issuer != msg.sender) revert NotIssuer();
        if (r.revoked) revert AlreadyRevoked();
        r.revoked = true;
        r.revokedAt = uint64(block.timestamp);
        emit Revoked(id, r.revokedAt);
    }

    /// ⭐ A renewal extends the expiry and NEVER moves `issuedAt`: priority survives.
    function renew(bytes32 id, uint64 newExpiry) external onlyIssuer {
        Record storage r = records[id];
        if (r.issuedAt == 0) revert NoSuchRecord();
        if (r.issuer != msg.sender) revert NotIssuer();
        if (r.revoked) revert AlreadyRevoked();
        if (newExpiry != 0 && newExpiry <= r.expiresAt) revert RenewalMustExtend();
        r.expiresAt = newExpiry;
        emit Renewed(id, newExpiry);
    }

    /// Correct the backing-document reference. The date does not move.
    function amend(bytes32 id, bytes32 document) external onlyIssuer {
        Record storage r = records[id];
        if (r.issuedAt == 0) revert NoSuchRecord();
        if (r.issuer != msg.sender) revert NotIssuer();
        if (r.revoked) revert AlreadyRevoked();
        r.document = document;
        emit Amended(id, document);
    }

    // -------------------------------------------------------------- reading

    /**
     * Is this record in force at `at`? A register is a question about a moment.
     *
     * ⭐ A record revoked today is still valid for every date before the
     * revocation. A register records history; it does not rewrite it.
     */
    function validAt(bytes32 id, uint64 at) public view returns (bool ok, string memory why) {
        Record storage r = records[id];
        if (r.issuedAt == 0) return (false, "no such record");
        if (at < r.issuedAt) return (false, "not yet in force");
        if (r.revoked && at >= r.revokedAt) return (false, "revoked");
        if (r.expiresAt != 0 && at >= r.expiresAt) return (false, "expired");
        return (true, "");
    }

    function statusNow(bytes32 id) external view returns (bool ok, string memory why) {
        return validAt(id, uint64(block.timestamp));
    }

    function ownerOf(uint256 tokenId) public view returns (address) {
        address o = _ownerOf[tokenId];
        if (o == address(0)) revert NoSuchRecord();
        return o;
    }

    function balanceOf(address who) external view returns (uint256) {
        return _balanceOf[who];
    }

    /** Status is read live, so a revoked certificate renders as revoked everywhere. */
    function tokenURI(uint256 tokenId) external view returns (string memory) {
        bytes32 id = attestationOf[tokenId];
        if (id == bytes32(0)) revert NoSuchRecord();
        (bool ok, string memory why) = validAt(id, uint64(block.timestamp));
        return string(abi.encodePacked(
            '{"name":"Coinspirit Certificate #', _dec(tokenId),
            '","status":"', ok ? "valid" : why,
            '","attestation":"', _hex32(id),
            '","subject":"', _hex32(records[id].subject),
            '","note":"The subject is a commitment, not a name. This token represents a ',
            'register entry; the register is the authority. It confers no rights in any ',
            'registered trade mark."}'
        ));
    }

    // -------------------------------------------------- ⛔ soulbound: no transfers

    function transferFrom(address, address, uint256) external pure { revert Soulbound(); }
    function safeTransferFrom(address, address, uint256) external pure { revert Soulbound(); }
    function safeTransferFrom(address, address, uint256, bytes calldata) external pure {
        revert Soulbound();
    }
    function approve(address, uint256) external pure { revert Soulbound(); }
    function setApprovalForAll(address, bool) external pure { revert Soulbound(); }
    function getApproved(uint256) external pure returns (address) { return address(0); }
    function isApprovedForAll(address, address) external pure returns (bool) { return false; }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7        // ERC-165
            || id == 0x80ac58cd        // ERC-721
            || id == 0x5b5e139f;       // ERC-721Metadata
    }

    // ------------------------------------------------------------ governance

    /**
     * Hand the issuing authority on. Deliberately NOT renounceable: unlike the
     * coin, a register with no issuer cannot revoke anything it has issued, and
     * a certificate nobody can withdraw is a worse instrument than one nobody
     * can issue.
     */
    function transferIssuer(address to) external onlyIssuer {
        if (to == address(0)) revert NotIssuer();
        emit IssuerTransferred(issuer, to);
        issuer = to;
    }

    function setMintCost(uint256 cost) external onlyIssuer {
        emit MintCostChanged(mintCost, cost);
        mintCost = cost;
    }

    // ---------------------------------------------------------------- helpers

    function _dec(uint256 v) private pure returns (string memory) {
        if (v == 0) return "0";
        uint256 n = v; uint256 len;
        while (n != 0) { len++; n /= 10; }
        bytes memory b = new bytes(len);
        while (v != 0) { b[--len] = bytes1(uint8(48 + v % 10)); v /= 10; }
        return string(b);
    }

    function _hex32(bytes32 v) private pure returns (string memory) {
        bytes memory HEX = "0123456789abcdef";
        bytes memory out = new bytes(66);
        out[0] = "0"; out[1] = "x";
        for (uint256 i; i < 32; i++) {
            out[2 + i * 2] = HEX[uint8(v[i]) >> 4];
            out[3 + i * 2] = HEX[uint8(v[i]) & 0x0f];
        }
        return string(out);
    }
}
