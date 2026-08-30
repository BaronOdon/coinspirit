/**
 * Coinspirit - the attestation format.
 *
 * ## What this is
 *
 * A **register**: a public, dated, verifiable record of who certified what, and
 * when. An attestation is carried by an ordinary transaction of the coin, so
 * the act of certifying and the act of paying for it are the same event, and
 * the record inherits the transaction's date, its signature and its permanence.
 *
 * ## ⛔ What this is NOT, stated first because the distinction matters
 *
 * An attestation is **not** a trademark registration and confers **no
 * intellectual-property rights**. A registration at the UK IPO or at Brazil's
 * INPI is granted by a state examiner after examination and an opposition
 * period, and it confers a statutory monopoly enforceable in court. Nothing
 * here does any of that, and no wording in this repository should suggest
 * otherwise.
 *
 * What an attestation gives is narrower and genuinely useful:
 *
 *   - **a date nobody can move.** The transaction's block fixes when the
 *     assertion was made. This is the property a register actually provides in
 *     practice - priority - and it is the one a chain provides natively.
 *   - **an issuer who cannot deny it.** The transaction is signed. The issuer
 *     asserted this, on this date, and cannot later say they did not.
 *   - **verifiability by strangers.** Anyone re-derives the record from public
 *     data without asking the issuer, the subject, or any registry operator.
 *
 * Those three are worth having on their own terms. Claiming more invites the
 * obvious rebuttal and is unnecessary.
 *
 * ## ⭐ The subject is a commitment, never a name
 *
 * A register of people written in the clear on an immutable public chain is a
 * data-protection problem with no fix: UK GDPR art. 17 and LGPD art. 18 give a
 * right to erasure, and an immutable chain cannot erase. So the subject field
 * holds `H(identity ‖ salt)` - a commitment. The holder proves the certificate
 * is theirs by revealing the salt to whoever needs to check; everybody else
 * sees an opaque 32 bytes.
 *
 * The register stays public and verifiable. The people in it do not become
 * public. Those two are usually traded against each other, and here they do not
 * have to be.
 */

import { randomBytes } from 'node:crypto';
import { keccak256 } from 'ethereum-cryptography/keccak.js';

/**
 * ⛔ keccak256, NOT node:crypto's 'sha3-256'.
 *
 * They are different functions - the padding differs - and an earlier draft of
 * this file used the NIST one. Solidity's keccak256 would never have agreed
 * with it, which means an attestation minted on chain and the same attestation
 * computed here would have had different ids, silently, forever. The harness in
 * bridge/ now asserts the two agree rather than assuming it.
 */
const keccakish = (bytes) => Buffer.from(keccak256(Uint8Array.from(bytes)));
const hex = (b) => '0x' + Buffer.from(b).toString('hex');
const bytes = (h) => Buffer.from(String(h).replace(/^0x/, ''), 'hex');
const utf8 = (s) => Buffer.from(String(s), 'utf8');

/** Tag identifying an attestation payload. Anything else is not one. */
export const ATTEST_TAG = '0x43535052';        // "CSPR"
export const VERSION = 1;

/** What an attestation can say. A register needs all four. */
export const ACTIONS = {
  CERTIFY: 1,   // this subject holds this certification, from now
  RENEW: 2,     // extend an existing one; the original date is preserved
  REVOKE: 3,    // withdraw one previously issued
  AMEND: 4,     // correct the document reference without moving the date
};

/**
 * ⭐ A subject commitment. Salt is generated here and returned to the caller
 * ONCE - it is the holder's proof and this library does not keep it.
 */
export function commitSubject(identity, salt = randomBytes(32)) {
  const s = Buffer.isBuffer(salt) ? salt : bytes(salt);
  if (s.length !== 32) throw new Error('salt must be 32 bytes');
  return {
    commitment: hex(keccakish(Buffer.concat([utf8(identity), s]))),
    salt: hex(s),
    note: 'keep the salt: it is how the holder proves this record is theirs. '
      + 'It is not stored anywhere and cannot be recovered.',
  };
}

/** Check a claimed identity against a commitment. */
export function openSubject(identity, salt, commitment) {
  return commitSubject(identity, bytes(salt)).commitment === String(commitment).toLowerCase();
}

/**
 * The certification scheme being asserted, by name. Derived, not chosen, so two
 * issuers naming the same scheme produce the same id and nobody squats a name.
 */
export function schemeId(name) {
  const n = String(name).trim();
  if (!n) throw new Error('a scheme needs a name');
  return hex(keccakish(Buffer.concat([utf8('coinspirit:scheme:v1'), utf8(n)])));
}

/**
 * Deterministic id for one attestation.
 *
 * Derived from issuer, scheme, subject and the issue date - so the same
 * assertion always has the same id, and an id cannot be claimed in advance of
 * making the assertion it names.
 */
export function attestationId({ issuer, scheme, subject, issuedAt }) {
  return hex(keccakish(Buffer.concat([
    utf8('coinspirit:attestation:v1'),
    bytes(normalizeAddress(issuer)),
    bytes(scheme), bytes(subject),
    Buffer.from(BigInt(issuedAt).toString(16).padStart(16, '0'), 'hex'),
  ])));
}

function normalizeAddress(a) {
  const s = String(a).toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(s)) throw new Error(`not an address: ${a}`);
  return s;
}
const u32 = (h) => (/^0x[0-9a-f]{64}$/.test(String(h).toLowerCase())
  ? String(h).toLowerCase() : null);

/**
 * Encode an attestation into transaction data.
 *
 * Fixed width, every field, so a truncated payload is detectable rather than
 * being read as a shorter record with different meaning:
 *
 *   tag(4) ‖ version(1) ‖ action(1) ‖ scheme(32) ‖ subject(32)
 *         ‖ issuedAt(8) ‖ expiresAt(8) ‖ document(32) ‖ refers(32)
 */
export function encodeAttestation(a) {
  const action = Number(a.action);
  if (!Object.values(ACTIONS).includes(action)) throw new Error(`unknown action ${a.action}`);

  const scheme = u32(a.scheme);
  if (!scheme) throw new Error('scheme must be a 32-byte id from schemeId()');
  const subject = u32(a.subject);
  if (!subject) throw new Error('subject must be a 32-byte commitment from commitSubject()');

  const issuedAt = BigInt(a.issuedAt ?? 0);
  const expiresAt = BigInt(a.expiresAt ?? 0);   // 0 means no expiry
  if (issuedAt <= 0n) throw new Error('an attestation needs an issue date');
  if (expiresAt !== 0n && expiresAt <= issuedAt) {
    throw new Error('an attestation cannot expire before it is issued');
  }

  // `document` is the hash of whatever paperwork backs this - a certificate, a
  // report, a decision. The document itself is deliberately NOT on chain.
  const document = u32(a.document ?? '0x' + '00'.repeat(32));
  if (!document) throw new Error('document must be a 32-byte hash, or zero');

  // REVOKE, RENEW and AMEND must name what they act on. A revocation that names
  // nothing is not a revocation.
  const refers = u32(a.refers ?? '0x' + '00'.repeat(32));
  if (!refers) throw new Error('refers must be a 32-byte attestation id, or zero');
  if (action !== ACTIONS.CERTIFY && /^0x0+$/.test(refers)) {
    throw new Error('RENEW, REVOKE and AMEND must name the attestation they act on');
  }
  if (action === ACTIONS.CERTIFY && !/^0x0+$/.test(refers)) {
    throw new Error('a CERTIFY creates a record; it does not refer to one');
  }

  const u64 = (v) => Buffer.from(v.toString(16).padStart(16, '0'), 'hex');
  return hex(Buffer.concat([
    bytes(ATTEST_TAG), Buffer.from([VERSION]), Buffer.from([action]),
    bytes(scheme), bytes(subject), u64(issuedAt), u64(expiresAt),
    bytes(document), bytes(refers),
  ]));
}

export const ATTESTATION_BYTES = 4 + 1 + 1 + 32 + 32 + 8 + 8 + 32 + 32;

/** null when the data is not an attestation; throws when tagged but malformed. */
export function decodeAttestation(data) {
  const h = String(data ?? '').toLowerCase();
  if (!h.startsWith(ATTEST_TAG)) return null;
  const b = bytes(h);
  if (b.length !== ATTESTATION_BYTES) {
    throw new Error(`malformed attestation: expected ${ATTESTATION_BYTES} bytes, got ${b.length}`);
  }
  if (b[4] !== VERSION) throw new Error(`unknown attestation version ${b[4]}`);
  const at = (o, n) => hex(b.subarray(o, o + n));
  const num = (o) => BigInt('0x' + b.subarray(o, o + 8).toString('hex'));
  return {
    version: b[4],
    action: b[5],
    scheme: at(6, 32),
    subject: at(38, 32),
    issuedAt: num(70),
    expiresAt: num(78),
    document: at(86, 32),
    refers: at(118, 32),
  };
}

/**
 * The register: attestations folded into current state.
 *
 * ⛔ The rule that makes this a register rather than a noticeboard: **only the
 * issuer of a record may revoke, renew or amend it.** Without that, anybody
 * could cancel anybody's certification by publishing a transaction, and the
 * register would attest nothing.
 */
export class Register {
  constructor() {
    this.records = new Map();
    this.rejected = [];
  }

  /**
   * Apply one attestation, as seen in a transaction from `from` at `blockTime`.
   * Returns { applied, id, reason }.
   */
  apply(attestation, { from, blockTime }) {
    const issuer = normalizeAddress(from);
    const a = attestation;

    if (a.action === ACTIONS.CERTIFY) {
      const id = attestationId({
        issuer, scheme: a.scheme, subject: a.subject, issuedAt: a.issuedAt,
      });
      if (this.records.has(id)) return this.#reject(id, 'already certified');
      this.records.set(id, {
        id, issuer, scheme: a.scheme, subject: a.subject,
        issuedAt: a.issuedAt, expiresAt: a.expiresAt,
        document: a.document, revokedAt: null, amendedAt: null,
      });
      return { applied: true, id, reason: null };
    }

    const target = this.records.get(a.refers);
    if (!target) return this.#reject(a.refers, 'no such attestation');
    // ⛔ The authority check. Everything else here is bookkeeping.
    if (target.issuer !== issuer) {
      return this.#reject(a.refers,
        'only the issuer of a record may revoke, renew or amend it');
    }
    if (target.revokedAt !== null) return this.#reject(a.refers, 'already revoked');

    if (a.action === ACTIONS.REVOKE) {
      target.revokedAt = BigInt(blockTime);
    } else if (a.action === ACTIONS.RENEW) {
      if (a.expiresAt !== 0n && a.expiresAt <= target.expiresAt) {
        return this.#reject(a.refers, 'a renewal must extend the expiry');
      }
      target.expiresAt = a.expiresAt;   // ⭐ issuedAt is NOT moved: priority survives renewal
    } else if (a.action === ACTIONS.AMEND) {
      target.document = a.document;
      target.amendedAt = BigInt(blockTime);
    }
    return { applied: true, id: a.refers, reason: null };
  }

  #reject(id, reason) {
    this.rejected.push({ id, reason });
    return { applied: false, id, reason };
  }

  /** Is this record in force at `at`? A register is a question about a moment. */
  status(id, at) {
    const r = this.records.get(id);
    if (!r) return { known: false, valid: false, reason: 'no such attestation' };
    const now = BigInt(at);
    if (r.revokedAt !== null && now >= r.revokedAt) {
      return { known: true, valid: false, reason: 'revoked', record: r };
    }
    if (r.expiresAt !== 0n && now >= r.expiresAt) {
      return { known: true, valid: false, reason: 'expired', record: r };
    }
    if (now < r.issuedAt) {
      return { known: true, valid: false, reason: 'not yet in force', record: r };
    }
    return { known: true, valid: true, reason: null, record: r };
  }

  /** Everything asserted about one subject, oldest first - priority order. */
  bySubject(subject) {
    return [...this.records.values()]
      .filter((r) => r.subject === String(subject).toLowerCase())
      .sort((x, y) => (x.issuedAt < y.issuedAt ? -1 : 1));
  }
}
