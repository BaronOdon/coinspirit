# Security

## Reporting

Report vulnerabilities privately to the World Spiritual Responsibility Organization Ltd rather
than opening a public issue. Please allow reasonable time to respond before disclosure.

## Status

⚠ **Nothing in this repository has been audited.** The attestation library is reference
software and the register is not deployed.

## Properties this design relies on

- **Only the issuer may revoke, renew or amend a record.** A register anybody can cancel
  attests nothing. This is the single assumption everything else rests on.
- **The subject is a commitment, not a name.** An immutable public register of identified
  people cannot satisfy UK GDPR art. 17 or LGPD art. 18. The commitment is what makes the
  register publishable at all.
- **A tagged payload of the wrong length is an error.** A short read would be a different
  record with a different meaning.

## Known limits, stated rather than hidden

- **The issuer is trusted for the content of its own assertions.** The chain fixes *when* the
  issuer asserted something and proves *that* it did. It says nothing about whether the
  assertion is true. No register does.
- **A lost salt cannot be recovered.** The record stays valid and dated; the holder simply can
  no longer demonstrate it is theirs.
- **`sha3-256` from node:crypto is used for commitments in this reference implementation.** A
  deployment carrying attestations on Ethereum must use the same hash the on-chain verifier
  uses, and the two must be tested against each other rather than assumed to agree.
- **Nothing here confers rights in a registered mark.** The marks and the coin serve one intent
  under two bodies of law; neither inherits the other's rights.
