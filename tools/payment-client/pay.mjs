// Test client for anvil's `payment_auth` (docs/x402-testnet.md): the draft authors' own
// library, Base Sepolia only. Usage: node pay.mjs <key file> <https url>
import { readFileSync } from 'node:fs';
import { Mppx } from 'mppx/client';
import { evm } from 'mppx/evm/client';
import { privateKeyToAccount } from 'viem/accounts';

const [keyFile, url] = process.argv.slice(2);
if (!keyFile || !url) {
  console.error('usage: node pay.mjs <key file> <https url>');
  process.exit(2);
}
const account = privateKeyToAccount(readFileSync(keyFile, 'utf8').trim());
const client = Mppx.create({
  polyfill: false,
  // Without anvil's x402 offer, so that only the Payment scheme is left to pay by.
  fetch: async (input, init) => {
    const answer = await fetch(input, init);
    const headers = new Headers(answer.headers);
    headers.delete('payment-required');
    return new Response(answer.body, { status: answer.status, headers });
  },
  methods: [evm.charge({ account, networks: [84532], maxAmount: '0.05' })],
});
const answer = await client.fetch(url, { headers: { 'user-agent': 'GPTBot/1.0 (test)' } });
const receipt = answer.headers.get('payment-receipt');
console.log(answer.status);
console.log('receipt:', receipt && Buffer.from(receipt, 'base64url').toString());
console.log(await answer.text());
process.exit(answer.ok && receipt ? 0 : 1);
