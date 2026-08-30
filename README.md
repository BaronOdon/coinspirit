# Coinspirit (WSRO)

**A fixed-supply coin whose transactions carry a public register of certification, and which
moves between Ethereum and the Molibra network.**

Issued by the **World Spiritual Responsibility Organization Ltd** (England & Wales, company
**13286593**), holder of UK trade mark **UK00003808238**.

| | |
|---|---|
| Name | Coinspirit |
| Symbol | **WSRO** |
| Contract | [`0x8bda622a10fbb1e4a15b37507f65fc5b5755ceb8`](https://etherscan.io/token/0x8bda622a10fbb1e4a15b37507f65fc5b5755ceb8) |
| Chain | Ethereum mainnet (1) |
| Decimals | 18 |
| Supply | **21,000,000 — fixed and FINAL.** Mint authority renounced 30 Aug 2026; `owner()` is the zero address and `mint()` reverts for everyone, permanently. See the flash-mint disclosure below. |
| Implementation | `ERC20` + `Burnable` + `Pausable` + `Ownable` + `Permit` + **`FlashMint`**, OpenZeppelin v5.0.2 |
| Source | verified on Etherscan, exact match, solc 0.8.25, MIT |

### ⛔ Disclosure — flash minting

The contract implements **ERC-3156 flash minting**, and `flashLoan` is **permissionless**: it is
not owner-gated, and it is **not removed by renouncing ownership**.

| | |
|---|---|
| `maxFlashLoan` | `2²⁵⁶ − 1 − totalSupply` — effectively unbounded |
| `flashFee` | **0** |

So the accurate statement of supply is:

> **Between transactions, supply is exactly 21,000,000. Within a single atomic transaction,
> anyone can mint an arbitrary amount for free, and it is destroyed again before that
> transaction ends.**

⛔ **Therefore: nothing on-chain should ever trust WSRO's `totalSupply()` or a WSRO spot price.**
Both can be moved arbitrarily, at no cost, by anyone, inside one transaction. This is inert while
a single pool exists and nothing prices off it; it becomes exploitable the moment a **second
venue**, a **lending market**, or **any on-chain oracle** reads WSRO.

⭐ **The bridge is designed around this.** It accounts in *proved burns*, never in `totalSupply`,
and flash-minted units cannot be burned-and-claimed: burning them makes the loan unrepayable and
the whole transaction reverts.

This is published here rather than left to be discovered.

---

## One intent, two instruments, two bodies of law

WSRO certifies **spiritual responsibility**. It does so in the real environment through
registered marks, and in the virtual environment through this coin. **Same intent. Different
law. Different environment.**

| | Registered marks | Coinspirit |
|---|---|---|
| **Intent** | certify spiritual responsibility | certify spiritual responsibility |
| **Environment** | real | virtual |
| **Instrument** | UK IPO **UK00003808238** · INPI (BR) | attestations carried by WSRO transactions |
| **Governing law** | trade mark statute of each jurisdiction | the token's own published rules, and general law |
| **Granted by** | a state examiner, after examination and opposition | the issuer, signing |
| **Enforced as** | a statutory monopoly, in court | evidence of what the issuer asserted, and when |

⛔ **Neither instrument inherits the other's rights, and neither substitutes for the other.** The
marks protect the *name*, under a law written for names. The coin records the *certification*,
under rules written for records. Reading either as the other is the one mistake this table
exists to prevent — including reading a chain attestation as if it conferred rights in a mark.

That separation is the design, not a disclaimer on it. What the virtual instrument adds that a
registry cannot:

- **a date nobody can move** — the block fixes when the assertion was made;
- **an issuer who cannot deny it** — the transaction is signed;
- **verification by strangers** — anyone re-derives the record from public data, without asking
  the issuer, the subject, or any registry operator, and without a fee or an office hour.

⚠ The INPI registration number should be filled in here from the certificate; it is deliberately
left blank rather than guessed.

## ⭐ The subject is a commitment, never a name

A register of people written in the clear on an immutable public chain is a data-protection
problem with no fix — **UK GDPR art. 17** and **LGPD art. 18** give a right to erasure, and an
immutable chain cannot erase.

So the subject field holds `H(identity ‖ salt)`. The holder proves a record is theirs by
revealing the salt to whoever needs to check; everybody else sees an opaque 32 bytes. Re-committing
the same identity with a fresh salt produces an unlinkable commitment, so two records cannot be
tied to one person by inspection.

**The register stays public and verifiable. The people in it do not become public.** Those two
are usually traded against each other. Here they are not.

## What the register does

Four actions, which is what a register needs:

| Action | Effect |
|---|---|
| `CERTIFY` | creates a record, dated, with an optional expiry |
| `RENEW` | extends the expiry — ⭐ **without moving the issue date**, so priority survives |
| `REVOKE` | withdraws it from that moment on |
| `AMEND` | corrects the backing-document reference, date unchanged |

⛔ **Only the issuer of a record may revoke, renew or amend it.** Without that rule anybody could
cancel anybody's certification, and the register would attest nothing.

⭐ **Revocation is not erasure.** A record revoked today is still valid for every date before the
revocation. A register records history; it does not rewrite it.

## The coin, and why the two are the same thing

An attestation is carried by an ordinary **transaction of the coin**, so certifying and paying
for the certification are one event, and the record inherits the transaction's date, its
signature and its permanence. The coin is not decoration on the register — it is what makes an
entry cost something, which is what stops a register from filling with noise.

## The bridge between the two networks

Coinspirit is the asset that moves between **Ethereum** and **[Molibra](https://github.com/BaronOdon/molibra)**,
and the design is **burn-and-mint, not lock-and-mint**:

- units are **destroyed** on Ethereum and **recreated** on Molibra against that named burn;
- there is **no vault** — nothing to steal, and no custodian;
- each burn is claimable **exactly once**, keyed on its origin transaction hash;
- the Molibra side is **capped**, and the cap rises only in **announced, bounded steps**.

⭐ **With minting renounced on Ethereum, the total across both chains is conserved and
permanently bounded by 21,000,000**, because the only way to create a unit on one chain is to
destroy one on the other. That is a stronger and more checkable statement than "fixed supply on
Ethereum", and anyone can verify it from public data on both chains.

⛔ **What never crosses:** Molibra's chalk token **GIZ**, and any token declaring a `social`,
`purchase` or `electoral` purpose — in any wrapping. Those are non-transferable by design, and a
bridged claim on one would manufacture the market that design denies. The rule is enforced in
code on both sides, not documented and hoped for.

## Layout

```
src/attest.js                        the attestation format and the register
test/attest.mjs                      39 checks — authority, privacy, priority, truncation
contracts/CoinspiritCertificate.sol  certificates as soulbound tokens over the register
contracts/build-and-test.mjs         27 checks, compiled and EXECUTED in a local EVM
web/renounce.html                    the mint-authority renounce (done, 30 Aug 2026)
web/custody.html                     moving the balance to a hardware wallet or multisig
serve.js                             serves web/ locally, so a wallet will inject
```

```bash
npm test              # the register
npm run test:contracts # compiles and runs the Solidity
```

One dependency: `ethereum-cryptography`, for **keccak256**. ⛔ Not `node:crypto`'s `sha3-256` —
that is NIST SHA3, a different function, and an earlier draft used it. Solidity would never have
agreed, and every attestation id would have been silently different forever. The contract harness
now asserts the two sides derive identical ids rather than assuming it.

## Status

- ✅ **The coin is live on Ethereum, and its mint authority is renounced** (30 Aug 2026).
  `owner()` is the zero address; `mint()` and `pause()` revert for everyone, permanently.
- ⚠ **The certificate register is NOT deployed.** `contracts/CoinspiritCertificate.sol` is
  written and its 27 checks execute in a local EVM, but nothing is on chain.
- ⚠ **Nothing in this repository has been audited.**

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
