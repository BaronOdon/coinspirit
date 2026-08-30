/**
 * The attestation format and the register.
 *
 * The tests that matter are the authority checks and the privacy property: a
 * register anybody can cancel attests nothing, and a register of names on an
 * immutable chain is an erasure problem with no fix.
 */

import {
  ACTIONS, ATTEST_TAG, ATTESTATION_BYTES, Register,
  attestationId, commitSubject, decodeAttestation, encodeAttestation,
  openSubject, schemeId,
} from '../src/attest.js';

let passed = 0; let failed = 0;
const check = (name, ok, note = '') => {
  if (ok) { passed++; console.log(`  PASS  ${name}${note ? '  ' + note : ''}`); }
  else { failed++; console.log(`  FAIL  ${name}${note ? '  ' + note : ''}`); }
};
const throws = (fn, needle) => {
  try { fn(); return false; } catch (e) { return !needle || e.message.includes(needle); }
};

const WSRO = '0xf51ac8fd4112bf1d45fd5c38d5abfe0c61ec3f5a';
const OTHER = '0x1111111111111111111111111111111111111111';
const T0 = 1800000000n;
const YEAR = 31536000n;

console.log('coinspirit attestations\n');

// --- ⭐ the subject is a commitment, never a name ---------------------------
{
  const c = commitSubject('Maria Alves, passport X123456');
  check('a subject commits without revealing', /^0x[0-9a-f]{64}$/.test(c.commitment)
    && !c.commitment.includes('4d61726961'),
    'the register is public; the people in it are not');
  check('the holder can open it with the salt',
    openSubject('Maria Alves, passport X123456', c.salt, c.commitment));
  check('a wrong identity does not open it',
    !openSubject('Someone Else', c.salt, c.commitment));
  check('a wrong salt does not open it',
    !openSubject('Maria Alves, passport X123456', '0x' + '00'.repeat(32), c.commitment));
  check('the same identity with a new salt is a different commitment',
    commitSubject('Maria Alves, passport X123456').commitment !== c.commitment,
    'so two records cannot be linked to the same person by their commitments');
  check('a malformed salt is refused',
    throws(() => commitSubject('x', '0x00'), '32 bytes'));
}

// --- scheme ids -------------------------------------------------------------
{
  const s = schemeId('Spiritual Responsibility Certification');
  check('a scheme id is derived from its name', s === schemeId('Spiritual Responsibility Certification'),
    'two issuers naming the same scheme agree without coordinating');
  check('a different scheme is a different id', s !== schemeId('Something Else'));
  check('an empty scheme is refused', throws(() => schemeId('  '), 'needs a name'));
}

// --- encoding ---------------------------------------------------------------
const scheme = schemeId('Spiritual Responsibility Certification');
const subject = commitSubject('subject-one').commitment;
const doc = '0x' + 'ab'.repeat(32);

{
  const data = encodeAttestation({
    action: ACTIONS.CERTIFY, scheme, subject, issuedAt: T0, expiresAt: T0 + YEAR, document: doc,
  });
  check('an attestation encodes to a fixed width',
    (data.length - 2) / 2 === ATTESTATION_BYTES, `${ATTESTATION_BYTES} bytes`);
  check('it is tagged', data.startsWith(ATTEST_TAG));

  const back = decodeAttestation(data);
  check('and decodes back to the same fields',
    back.scheme === scheme && back.subject === subject
    && back.issuedAt === T0 && back.expiresAt === T0 + YEAR && back.document === doc);

  check('untagged data is not an attestation', decodeAttestation('0xdeadbeef') === null,
    'null, not a throw: ordinary transactions are not errors');
  check('⛔ a TRUNCATED attestation is refused, not read short',
    throws(() => decodeAttestation(data.slice(0, -4)), 'malformed'),
    'a short read would be a different record with a different meaning');

  check('an attestation cannot expire before it is issued',
    throws(() => encodeAttestation({
      action: ACTIONS.CERTIFY, scheme, subject, issuedAt: T0, expiresAt: T0 - 1n,
    }), 'cannot expire before'));
  check('no expiry at all is allowed',
    !!encodeAttestation({ action: ACTIONS.CERTIFY, scheme, subject, issuedAt: T0, expiresAt: 0 }));
  check('an unknown action is refused',
    throws(() => encodeAttestation({ action: 99, scheme, subject, issuedAt: T0 }), 'unknown action'));
  check('a CERTIFY may not refer to another record',
    throws(() => encodeAttestation({
      action: ACTIONS.CERTIFY, scheme, subject, issuedAt: T0, refers: '0x' + '11'.repeat(32),
    }), 'does not refer'));
  check('⛔ a REVOKE that names nothing is refused',
    throws(() => encodeAttestation({
      action: ACTIONS.REVOKE, scheme, subject, issuedAt: T0,
    }), 'must name the attestation'),
    'a revocation naming nothing is not a revocation');
}

// --- the register -----------------------------------------------------------
{
  const r = new Register();
  const cert = {
    action: ACTIONS.CERTIFY, scheme, subject,
    issuedAt: T0, expiresAt: T0 + YEAR, document: doc,
    refers: '0x' + '00'.repeat(32),
  };
  const { applied, id } = r.apply(cert, { from: WSRO, blockTime: T0 });
  check('an attestation enters the register', applied);
  check('its id is derived, not chosen',
    id === attestationId({ issuer: WSRO, scheme, subject, issuedAt: T0 }));

  check('it is in force the day it is issued', r.status(id, T0).valid);
  check('and a day later', r.status(id, T0 + 86400n).valid);
  check('it is NOT in force before it was issued',
    !r.status(id, T0 - 1n).valid && r.status(id, T0 - 1n).reason === 'not yet in force');
  check('it expires on schedule',
    !r.status(id, T0 + YEAR).valid && r.status(id, T0 + YEAR).reason === 'expired');
  check('an unknown id is simply unknown', !r.status('0xnope', T0).known);

  check('the same certification twice is refused',
    !r.apply(cert, { from: WSRO, blockTime: T0 }).applied);

  // ⛔⛔ the authority rule
  const revokeByStranger = r.apply({
    action: ACTIONS.REVOKE, scheme, subject, issuedAt: T0, refers: id,
    expiresAt: 0n, document: doc,
  }, { from: OTHER, blockTime: T0 + 100n });
  check('⛔⛔ a stranger cannot revoke somebody else\'s record',
    !revokeByStranger.applied && revokeByStranger.reason.includes('only the issuer'),
    'a register anybody can cancel attests nothing');
  check('and the record is untouched', r.status(id, T0 + 200n).valid);

  // renewal preserves priority
  const renewed = r.apply({
    action: ACTIONS.RENEW, scheme, subject, issuedAt: T0, refers: id,
    expiresAt: T0 + YEAR * 2n, document: doc,
  }, { from: WSRO, blockTime: T0 + 300n });
  check('the issuer can renew', renewed.applied);
  check('⭐ renewal extends the expiry but NOT the issue date',
    r.records.get(id).issuedAt === T0 && r.records.get(id).expiresAt === T0 + YEAR * 2n,
    'priority survives renewal, exactly as it does in a real register');
  check('a renewal that shortens the term is refused',
    !r.apply({
      action: ACTIONS.RENEW, scheme, subject, issuedAt: T0, refers: id,
      expiresAt: T0 + 1n, document: doc,
    }, { from: WSRO, blockTime: T0 + 400n }).applied);

  // amendment
  const newDoc = '0x' + 'cd'.repeat(32);
  r.apply({
    action: ACTIONS.AMEND, scheme, subject, issuedAt: T0, refers: id,
    expiresAt: 0n, document: newDoc,
  }, { from: WSRO, blockTime: T0 + 500n });
  check('an amendment changes the document reference',
    r.records.get(id).document === newDoc);
  check('and still does not move the issue date', r.records.get(id).issuedAt === T0);

  // revocation
  r.apply({
    action: ACTIONS.REVOKE, scheme, subject, issuedAt: T0, refers: id,
    expiresAt: 0n, document: doc,
  }, { from: WSRO, blockTime: T0 + 600n });
  check('the issuer can revoke', !r.status(id, T0 + 700n).valid,
    r.status(id, T0 + 700n).reason);
  check('⭐ and the record stays VALID for dates before the revocation',
    r.status(id, T0 + 500n).valid,
    'a register records history, it does not rewrite it');
  check('a revoked record cannot be revoked again',
    !r.apply({
      action: ACTIONS.REVOKE, scheme, subject, issuedAt: T0, refers: id,
      expiresAt: 0n, document: doc,
    }, { from: WSRO, blockTime: T0 + 800n }).applied);
  check('acting on a record that does not exist is refused',
    !r.apply({
      action: ACTIONS.REVOKE, scheme, subject, issuedAt: T0,
      refers: '0x' + '99'.repeat(32), expiresAt: 0n, document: doc,
    }, { from: WSRO, blockTime: T0 }).applied);
}

// --- priority ordering ------------------------------------------------------
{
  const r = new Register();
  const s2 = commitSubject('subject-two').commitment;
  for (const t of [T0 + 200n, T0, T0 + 100n]) {
    r.apply({
      action: ACTIONS.CERTIFY, scheme, subject: s2, issuedAt: t, expiresAt: 0n,
      document: doc, refers: '0x' + '00'.repeat(32),
    }, { from: WSRO, blockTime: t });
  }
  const list = r.bySubject(s2);
  check('a subject\'s records come back in priority order',
    list.length === 3 && list[0].issuedAt === T0 && list[2].issuedAt === T0 + 200n,
    'oldest first — priority is the thing a register actually provides');
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
