// Checks that the browser web share can encrypt to post-quantum hybrid age
// recipients (`age1pq1...`). Encryption runs through the shipped bundle
// (`assets/js/age.min.js`, build it first with `npm run js:build`) using the same
// wire format as `encryptForDevice` in `assets/js/new_share.js`:
//   base64( age_encrypt( gzip( utf8_text ) ) )
// The npm package is only used to create a throwaway hybrid identity and to decrypt.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import vm from 'node:vm';
import { Decrypter, generateHybridIdentity, identityToRecipient } from 'age-encryption';

const bundleUrl = new URL('../../assets/js/age.min.js', import.meta.url);
vm.runInThisContext(readFileSync(bundleUrl, 'utf8'), { filename: bundleUrl.pathname });
const bundledAge = globalThis.age;

const fixtureRecipient = readFileSync(
  new URL('../fixtures/age_pq_recipient.txt', import.meta.url),
  'utf8',
);

async function gzip(text) {
  const stream = new Blob([text]).stream().pipeThrough(new CompressionStream('gzip'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function encryptForDevice(text, publicKey) {
  const encrypter = new bundledAge.Encrypter();
  encrypter.addRecipient(publicKey);
  const ciphertext = await encrypter.encrypt(await gzip(text));
  return Buffer.from(ciphertext).toString('base64');
}

test('web share round-trips through a post-quantum hybrid recipient', async () => {
  const identity = await generateHybridIdentity();
  const recipient = await identityToRecipient(identity);
  assert.ok(recipient.startsWith('age1pq1'));
  const plaintext = 'Hello from the browser, post-quantum edition.\nLine 2 with non-ASCII: é世\n';

  const content = await encryptForDevice(plaintext, recipient);

  const decrypter = new Decrypter();
  decrypter.addIdentity(identity);
  const compressed = await decrypter.decrypt(Buffer.from(content, 'base64'));
  assert.equal(gunzipSync(compressed).toString('utf8'), plaintext);
});

test('web share accepts the stored post-quantum recipient fixture', async () => {
  assert.ok(fixtureRecipient.startsWith('age1pq1'));
  const content = await encryptForDevice('fixture', fixtureRecipient);
  assert.ok(content.length > 0);
});

test('web share rejects a corrupted post-quantum recipient', async () => {
  const corrupted = fixtureRecipient.slice(0, -1) + (fixtureRecipient.endsWith('q') ? 'p' : 'q');
  await assert.rejects(() => encryptForDevice('fixture', corrupted));
});
