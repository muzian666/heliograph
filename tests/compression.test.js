/**
 * Compression before encryption: round trips through the browser's own
 * streams, and the two bounds on the way in (how much may come out, and a
 * browser that cannot undo it at all).
 */

import assert from 'node:assert/strict';
import { deflateRawSync } from 'node:zlib';
import { test } from 'node:test';

import { CompressionError, compressionAvailable, deflateRaw, inflateRaw } from '../web/assets/js/protocol/compression.js';
import { randomBytes, utf8Encode } from '../web/assets/js/util/bytes.js';

/** A text-like buffer of `length` bytes: the kind of content that compresses. */
function prose(length) {
  const line = utf8Encode('收款地址: bc1qxy2gdyedcjh09qwe\n金额: 0.042 BTC\n账号: 8f3a-77c1\n');
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) out[i] = line[i % line.length];
  return out;
}

const code = (error) => error instanceof CompressionError && error.code;

test('what compresses comes back exactly, and is a good deal smaller', async () => {
  assert.equal(compressionAvailable(), true, 'Node has the streams, as every current browser does');
  const text = prose(400_000);
  const stored = await deflateRaw(text);
  assert.ok(stored.length < text.length / 10, `400 KB of text stored in ${stored.length} bytes`);
  assert.deepEqual([...(await inflateRaw(stored, text.length))], [...text]);
  // A byte more of room than needed is fine; a byte less is not.
  assert.deepEqual([...(await inflateRaw(stored, text.length + 1))], [...text]);
  await assert.rejects(inflateRaw(stored, text.length - 1), (error) => code(error) === 'too-large');
});

test('what is already compressed is barely made smaller, and comes back exactly', async () => {
  const noise = randomBytes(150_000);
  const stored = await deflateRaw(noise);
  assert.ok(stored.length > noise.length * 0.98, `random bytes stay random: ${stored.length} of ${noise.length}`);
  assert.deepEqual([...(await inflateRaw(stored, noise.length))], [...noise]);
});

test('nothing in, nothing out; a bad limit is refused', async () => {
  assert.deepEqual([...(await deflateRaw(new Uint8Array(0)))], []);
  assert.deepEqual([...(await inflateRaw(new Uint8Array(0), 100))], []);
  await assert.rejects(inflateRaw(new Uint8Array(0), -1), RangeError);
  await assert.rejects(inflateRaw(new Uint8Array(0), 1.5), RangeError);
});

test('a stream cannot expand past the limit it is given, however much it claims', async () => {
  // Two megabytes of zeros, compressed by Node's own zlib: a few kilobytes that say they are two megabytes.
  const zeros = new Uint8Array(2 * 1024 * 1024);
  const bomb = new Uint8Array(deflateRawSync(zeros));
  assert.ok(bomb.length < 10_000, `${bomb.length} bytes of stored data`);
  const started = performance.now();
  await assert.rejects(inflateRaw(bomb, 1000), (error) => code(error) === 'too-large');
  assert.ok(performance.now() - started < 2000, 'cut off as soon as it passed the limit, not run to its end');
  // With room for all of it, it is all there.
  assert.deepEqual([...(await inflateRaw(bomb, zeros.length))], [...zeros]);
});

test('a stream that is not a DEFLATE stream is refused, not half read', async () => {
  await assert.rejects(inflateRaw(utf8Encode('this is not a deflate stream at all'), 1000), (error) => code(error) === 'corrupt');
  const stored = await deflateRaw(prose(5000));
  stored[stored.length - 1] ^= 0xff; // damaged at the end
  await assert.rejects(inflateRaw(stored, 5000), (error) => code(error) === 'corrupt' || code(error) === 'too-large');
});

test('a browser without the streams cannot make a compressed transfer, nor undo one, and says so', async () => {
  const compression = globalThis.CompressionStream;
  const decompression = globalThis.DecompressionStream;
  try {
    globalThis.CompressionStream = undefined;
    globalThis.DecompressionStream = undefined;
    assert.equal(compressionAvailable(), false);
    await assert.rejects(deflateRaw(prose(1000)), (error) => code(error) === 'unsupported');
    await assert.rejects(inflateRaw(new Uint8Array(8), 1000), (error) => code(error) === 'unsupported');
  } finally {
    globalThis.CompressionStream = compression;
    globalThis.DecompressionStream = decompression;
  }
});
