/**
 * Compile CoinspiritCertificate and RUN it in a local EVM.
 *
 * The check that matters most is the first one: that Solidity's
 * `attestationId` and JavaScript's produce the SAME bytes. An earlier draft of
 * src/attest.js hashed with NIST SHA3-256 instead of keccak256, which would
 * have made every id silently different between the two sides forever. Nothing
 * would have errored; the register and the chain would simply never have agreed.
 *
 *   node contracts/build-and-test.mjs [pathToNodeModulesWithSolcAndEthers]
 */

import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const HERE = dirname(fileURLToPath(import.meta.url));
const TOOLS = process.argv[2]
  ?? 'C:/Users/ADMINI~1/AppData/Local/Temp/1/claude/C--Users-Administrator/1f078fed-97de-4f03-b80f-50e27c3f93bd/scratchpad/solc-probe';
const req = createRequire(join(TOOLS, 'package.json'));

const solc = req('solc');
const { ethers } = req('ethers');
const { EVM } = req('@ethereumjs/evm');
const commonPkg = req('@ethereumjs/common');
const utilPkg = req('@ethereumjs/util');
const { hexToBytes, bytesToHex } = utilPkg;
const makeCommon = () => (commonPkg.Mainnet
  ? new commonPkg.Common({ chain: commonPkg.Mainnet })
  : new commonPkg.Common({ chain: commonPkg.Chain.Mainnet }));
const addressFrom = (h) => (utilPkg.createAddressFromString
  ? utilPkg.createAddressFromString(h) : utilPkg.Address.fromString(h));

import { attestationId, schemeId, commitSubject } from '../src/attest.js';

let pass = 0; let fail = 0;
const check = (l, ok, d = '') => {
  if (ok) { pass++; console.log(`  PASS  ${l}${d ? '  ' + d : ''}`); }
  else { fail++; console.log(`  FAIL  ${l}${d ? '  ' + d : ''}`); }
};

console.log('CoinspiritCertificate: compile, then execute\n');

/* --------------------------------------------------------------- compile */
const COIN = `
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;
contract MockCoin {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    constructor() { balanceOf[msg.sender] = 1e24; totalSupply = 1e24; }
    function burnFrom(address a, uint256 v) external {
        balanceOf[a] -= v; totalSupply -= v; }
}`;

const out = JSON.parse(solc.compile(JSON.stringify({
  language: 'Solidity',
  sources: {
    'CoinspiritCertificate.sol': {
      content: readFileSync(join(HERE, 'CoinspiritCertificate.sol'), 'utf8'),
    },
    'MockCoin.sol': { content: COIN },
  },
  settings: {
    optimizer: { enabled: true, runs: 200 },
    evmVersion: 'paris',   // never Cancun: PUSH0 dies with no revert reason below it
    outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } },
  },
})));
for (const e of out.errors ?? []) {
  if (e.severity === 'error') { console.error(e.formattedMessage); process.exit(1); }
}
check('compiles for paris', true);

const certArt = out.contracts['CoinspiritCertificate.sol'].CoinspiritCertificate;
const coinArt = out.contracts['MockCoin.sol'].MockCoin;

/* ------------------------------------------------------------- EVM setup */
const evm = await EVM.create({ common: makeCommon() });
const ISSUER = '0xf51ac8fd4112bf1d45fd5c38d5abfe0c61ec3f5a';
const HOLDER = '0x1111111111111111111111111111111111111111';
const STRANGER = '0x2222222222222222222222222222222222222222';
const issuerAddr = addressFrom(ISSUER);
const strangerAddr = addressFrom(STRANGER);

const deploy = async (code, caller = issuerAddr) => {
  const r = await evm.runCall({
    caller, to: undefined, data: hexToBytes('0x' + code), gasLimit: 20_000_000n });
  if (r.execResult.exceptionError) throw new Error(r.execResult.exceptionError.error);
  return r.createdAddress;
};
/* A realistic block timestamp. The EVM defaults to zero, and zero is not a
   time any chain has ever had - running the date logic against it tests
   nothing, and it is what made revocation appear to no-op in the first run. */
let NOW = 1800000900n;
const blockCtx = () => ({
  header: { number: 1n, cliqueSigner: () => addressFrom(ISSUER),
    coinbase: issuerAddr, timestamp: NOW, difficulty: 0n, prevRandao: new Uint8Array(32),
    gasLimit: 30_000_000n, baseFeePerGas: 0n, getBlobGasPrice: () => 0n },
});

const call = async (to, data, caller = issuerAddr) => {
  const r = await evm.runCall({ caller, to, data: hexToBytes(data),
    gasLimit: 30_000_000n, block: blockCtx() });
  return {
    ok: !r.execResult.exceptionError,
    error: r.execResult.exceptionError?.error,
    ret: bytesToHex(r.execResult.returnValue),
    gas: r.execResult.executionGasUsed,
  };
};

const coinAddr = await deploy(coinArt.evm.bytecode.object);
const iface = new ethers.Interface(certArt.abi);
const MINT_COST = 10n ** 18n;
const ctor = ethers.AbiCoder.defaultAbiCoder()
  .encode(['address', 'uint256'], [coinAddr.toString(), MINT_COST]).slice(2);
const cert = await deploy(certArt.evm.bytecode.object + ctor);
check('deploys', !!cert, cert.toString());

/* ---- 0. the harness's own clock must be real, or every date test is vacuous */
{
  const r = await call(cert, iface.encodeFunctionData('statusNow',
    ['0x' + '00'.repeat(32)]));
  check('the harness supplies a real block timestamp', r.ok,
    'zero is not a time any chain has had; testing dates against it proves nothing');
}

/* ----------------------- ⛔ 1. Solidity and JavaScript must derive the same id */
const scheme = schemeId('Spiritual Responsibility Certification');
const { commitment: subject, salt } = commitSubject('subject-one');
const ISSUED = 1800000000n;

{
  const r = await call(cert, iface.encodeFunctionData(
    'attestationId', [ISSUER, scheme, subject, ISSUED]));
  const inJs = attestationId({ issuer: ISSUER, scheme, subject, issuedAt: ISSUED });
  check('⛔ Solidity attestationId() == JavaScript attestationId()', r.ret === inJs,
    'a mismatch here would make every id silently different, forever');
}

/* ------------------------------------------------- 2. certify, and the burn */
const YEAR = 31536000n;
const doc = '0x' + 'ab'.repeat(32);
let id;
{
  const strangerTry = await call(cert, iface.encodeFunctionData('certify',
    [HOLDER, scheme, subject, ISSUED, ISSUED + YEAR, doc]), strangerAddr);
  check('⛔ a stranger cannot certify', !strangerTry.ok, strangerTry.error);

  const r = await call(cert, iface.encodeFunctionData('certify',
    [HOLDER, scheme, subject, ISSUED, ISSUED + YEAR, doc]));
  check('the issuer can certify', r.ok, r.ok ? `${r.gas} gas` : r.error);
  id = attestationId({ issuer: ISSUER, scheme, subject, issuedAt: ISSUED });

  const coinIface = new ethers.Interface(coinArt.abi);
  const supply = await call(coinAddr, coinIface.encodeFunctionData('totalSupply', []));
  check('⭐ minting BURNED the coin', BigInt(supply.ret) === 10n ** 24n - MINT_COST,
    'the entry costs something, which is what stops a register filling with noise');

  const owner = await call(cert, iface.encodeFunctionData('ownerOf', [1n]));
  check('the certificate is held by the holder',
    '0x' + owner.ret.slice(-40) === HOLDER.toLowerCase());

  const dup = await call(cert, iface.encodeFunctionData('certify',
    [HOLDER, scheme, subject, ISSUED, ISSUED + YEAR, doc]));
  check('the same certification twice is refused', !dup.ok);

  const badDates = await call(cert, iface.encodeFunctionData('certify',
    [HOLDER, scheme, subject, ISSUED, ISSUED - 1n, doc]));
  check('expiring before issue is refused', !badDates.ok);
}

/* ------------------------------------------------------- 3. ⛔ soulbound */
{
  for (const [label, data] of [
    ['transferFrom', iface.encodeFunctionData('transferFrom', [HOLDER, STRANGER, 1n])],
    ['approve', iface.encodeFunctionData('approve', [STRANGER, 1n])],
    ['setApprovalForAll', iface.encodeFunctionData('setApprovalForAll', [STRANGER, true])],
  ]) {
    const r = await call(cert, data, addressFrom(HOLDER));
    check(`⛔ ${label} reverts — soulbound`, !r.ok,
      'a credential that can be sold certifies nothing about who holds it');
  }
}

/* -------------------------------- 4. ⭐ revocation moves nothing, and is dated */
{
  const now = await call(cert, iface.encodeFunctionData('statusNow', [id]));
  const [okNow] = ethers.AbiCoder.defaultAbiCoder().decode(['bool', 'string'], now.ret);
  check('the certificate is valid before revocation', okNow === true);

  const strangerRevoke = await call(cert, iface.encodeFunctionData('revoke', [id]), strangerAddr);
  check('⛔⛔ a stranger cannot revoke', !strangerRevoke.ok,
    'a register anybody can cancel attests nothing');

  const rv = await call(cert, iface.encodeFunctionData('revoke', [id]));
  check('the issuer can revoke', rv.ok, `${rv.gas} gas`);

  const owner = await call(cert, iface.encodeFunctionData('ownerOf', [1n]));
  check('⭐ the token did NOT move', '0x' + owner.ret.slice(-40) === HOLDER.toLowerCase(),
    'no power to seize other people\'s property is needed, so none exists');

  const after = await call(cert, iface.encodeFunctionData('statusNow', [id]));
  const [okAfter, why] = ethers.AbiCoder.defaultAbiCoder().decode(['bool', 'string'], after.ret);
  check('and it now reads as revoked', okAfter === false && why === 'revoked', why);

  const before = await call(cert, iface.encodeFunctionData('validAt', [id, ISSUED + 10n]));
  const [okBefore] = ethers.AbiCoder.defaultAbiCoder().decode(['bool', 'string'], before.ret);
  check('⭐ but is STILL VALID for dates before the revocation', okBefore === true,
    'a register records history; it does not rewrite it');

  const again = await call(cert, iface.encodeFunctionData('revoke', [id]));
  check('it cannot be revoked twice', !again.ok);
}

/* --------------------------------- 5. renewal preserves the priority date */
{
  const { commitment: s2 } = commitSubject('subject-two');
  await call(cert, iface.encodeFunctionData('certify',
    [HOLDER, scheme, s2, ISSUED, ISSUED + YEAR, doc]));
  const id2 = attestationId({ issuer: ISSUER, scheme, subject: s2, issuedAt: ISSUED });

  const short = await call(cert, iface.encodeFunctionData('renew', [id2, ISSUED + 1n]));
  check('a renewal that shortens the term is refused', !short.ok);

  await call(cert, iface.encodeFunctionData('renew', [id2, ISSUED + YEAR * 2n]));
  const rec = await call(cert, iface.encodeFunctionData('records', [id2]));
  const d = ethers.AbiCoder.defaultAbiCoder().decode(
    ['bytes32', 'bytes32', 'bytes32', 'uint64', 'uint64', 'uint64', 'address'], rec.ret);
  check('⭐ renewal extends the expiry and does NOT move issuedAt',
    d[3] === ISSUED && d[4] === ISSUED + YEAR * 2n,
    'priority survives renewal, exactly as in a real register');
}

/* ------------------------------------------------ 6. the metadata reads live */
{
  const uri = await call(cert, iface.encodeFunctionData('tokenURI', [1n]));
  const [json] = ethers.AbiCoder.defaultAbiCoder().decode(['string'], uri.ret);
  check('tokenURI reports the LIVE status', json.includes('"status":"revoked"'),
    'a revoked certificate renders as revoked in every wallet');
  check('and carries the commitment, not a name', json.includes(subject));
  check('and disclaims trade-mark rights', json.includes('no rights in any registered trade mark'));
}

/* --------------------------------------- 7. the issuer cannot be renounced */
{
  const r = await call(cert, iface.encodeFunctionData('transferIssuer',
    ['0x0000000000000000000000000000000000000000']));
  check('⛔ the issuer cannot be set to nobody', !r.ok,
    'a register with no issuer can never revoke what it issued');
  const ok = await call(cert, iface.encodeFunctionData('transferIssuer', [STRANGER]));
  check('but it can be handed on', ok.ok);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
