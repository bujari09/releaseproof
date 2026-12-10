#!/usr/bin/env node
// Measures what the Registry spent on-chain: reads every transaction on the local chain and groups the
// receipts by kind (TAR contract deployed by a registration, or a version added by an approval or revocation).
// Run after npm run seed or npm run demo:  node demo/measure-gas.js
import { DEFAULTS } from '../src/core.js';

const rpcUrl = process.env.RP_RPC ?? DEFAULTS.rpc;
let id = 0;
async function rpc(method, params) {
  const res = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
  });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
}

const kinds = new Map();
const latest = parseInt(await rpc('eth_blockNumber', []), 16);
for (let n = 0; n <= latest; n++) {
  const block = await rpc('eth_getBlockByNumber', [`0x${n.toString(16)}`, true]);
  for (const tx of block.transactions) {
    const receipt = await rpc('eth_getTransactionReceipt', [tx.hash]);
    const kind = receipt.contractAddress ? 'register: TAR contract deployed' : 'approve / revoke: version added';
    const gas = parseInt(receipt.gasUsed, 16);
    const bytes = (tx.input.length - 2) / 2;
    const k = kinds.get(kind) ?? { count: 0, gas: [], bytes };
    k.count++;
    k.gas.push(gas);
    kinds.set(kind, k);
  }
}

console.log(`\nReleaseProof · gas on ${rpcUrl} (${latest + 1} blocks)\n`);
for (const [kind, k] of kinds) {
  const typical = k.gas.sort((a, b) => a - b)[Math.floor(k.gas.length / 2)];
  console.log(`  ${kind.padEnd(34)} ${String(k.count).padStart(4)} tx   ${typical.toLocaleString('en-US')} gas   ${k.bytes.toLocaleString('en-US')} bytes`);
}
console.log('\nEvery TAR deployment is counted, including the root schema and SoftwareRelease profile (registered once)');
console.log('and the TARs BCBCTI creates for shared indicators. The typical value is the median.');
