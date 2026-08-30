# Coinspirit attestations — specification v1

A certification carried by a transaction of the coin.

## Intent

WSRO certifies **spiritual responsibility**. In the real environment it does so through
registered marks, under trade mark law. In the virtual environment it does so through this
format, under the rules below. **One intent, two instruments, two bodies of law** — neither
inheriting the other's rights.

## Wire format

An attestation is the `data` of an ordinary WSRO transaction. Fixed width, **150 bytes**, every
field present — so a truncated payload is *detectable* rather than being read as a shorter
record with a different meaning.

| Offset | Bytes | Field | Notes |
|---|---|---|---|
| 0 | 4 | `tag` | `0x43535052` — "CSPR". Anything else is not an attestation |
| 4 | 1 | `version` | `1` |
| 5 | 1 | `action` | 1 CERTIFY · 2 RENEW · 3 REVOKE · 4 AMEND |
| 6 | 32 | `scheme` | `H("coinspirit:scheme:v1" ‖ name)` — derived, so nobody squats a name |
| 38 | 32 | `subject` | ⭐ `H(identity ‖ salt)` — a commitment, **never** a name |
| 70 | 8 | `issuedAt` | seconds. Priority date. Never moved by a renewal |
| 78 | 8 | `expiresAt` | seconds; `0` means no expiry |
| 86 | 32 | `document` | hash of the backing paperwork. The document itself stays off chain |
| 118 | 32 | `refers` | the attestation acted upon; zero only for CERTIFY |

`attestationId = H("coinspirit:attestation:v1" ‖ issuer ‖ scheme ‖ subject ‖ issuedAt)`

Derived, so the same assertion always has the same id and no id can be claimed before the
assertion it names exists.

## Rules

1. **Only the issuer of a record may revoke, renew or amend it.** Without this, anybody could
   cancel anybody's certification and the register would attest nothing. This is the rule the
   whole format depends on.
2. **A renewal extends the expiry and does not move `issuedAt`.** Priority survives renewal,
   exactly as it does in a real register.
3. **Revocation is not erasure.** A record revoked today remains valid for every date before the
   revocation. A register records history; it does not rewrite it.
4. **CERTIFY creates; it may not refer to another record.** RENEW, REVOKE and AMEND must name
   what they act on — a revocation naming nothing is not a revocation.
5. **An attestation cannot expire before it is issued.**
6. **A tagged payload of the wrong length is an error, never a short read.**

## ⭐ Privacy — why the subject is a commitment

A register of people written in the clear on an immutable public chain is a data-protection
problem with no fix: **UK GDPR art. 17** and **LGPD art. 18** give a right to erasure, and an
immutable chain cannot erase.

So `subject` holds `H(identity ‖ salt)`. The holder proves a record is theirs by revealing the
salt to whoever needs to check. Everybody else sees an opaque 32 bytes, and re-committing the
same identity under a fresh salt yields an unlinkable commitment — so two records cannot be tied
to one person by inspection.

⛔ **The salt is the holder's proof and is not stored by the issuer or by this library.** Lost
salt means the holder can no longer demonstrate that a record is theirs, though the record
itself remains valid and dated.

## Carrying it

**On Ethereum** — appended to a WSRO transfer's calldata. The token contract ignores the extra
bytes; the transaction preserves them, publicly and permanently.

**On Molibra** — an ordinary tagged transaction, the same shape the chain already uses for its
other typed transactions, at a fraction of the gas.

The certification and the payment are one event either way, which is what stops a register from
filling with noise.

## ⛔ What crosses the bridge, and what never does

Coinspirit moves between the two networks by **burn-and-mint** — no vault, no custodian, each
burn claimable exactly once.

Molibra's chalk token **GIZ**, and any token declaring a `social`, `purchase` or `electoral`
purpose, **never crosses in any wrapping**. Those are non-transferable by design; a bridged claim
on one would manufacture the market that design denies. Enforced in code on both sides.

## Status

Reference implementation in `src/attest.js`, 39 checks in `test/attest.mjs`. **The register is
not deployed and nothing here has been audited.**
