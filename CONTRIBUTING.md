# Contributing

## Before a pull request

- `npm test` must pass. There are no dependencies; keep it that way.
- New behaviour needs a test that fails without it. Prefer testing the refusal.
- Comments explain *why*, not *what*. If a rule exists because of a specific failure, name it.

## Rules that are not up for refactoring

These are load-bearing. A change that weakens one is a change to the design, not a cleanup:

1. **Only the issuer may revoke, renew or amend a record.**
2. **A renewal never moves `issuedAt`.** Priority survives renewal.
3. **Revocation is not erasure** — a revoked record stays valid for earlier dates.
4. **The subject is a commitment, never a name.**
5. **GIZ, and any `social`/`purchase`/`electoral` token, never crosses the bridge**, in any
   wrapping.

## Licence

Contributions are accepted under Apache-2.0. See LICENSE and NOTICE.
