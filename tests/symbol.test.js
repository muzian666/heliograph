/**
 * The symbol layout of protocol version 3: the manifest and data source
 * symbols, the repair symbol header, and everything malformed being refused.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  COMPRESSION,
  MANIFEST_FIXED_LEN,
  MAX_STORED_BYTES,
  SUPPORTED_COMPRESSION,
  SYMBOL_HEADER_LEN,
  dataSymbolLength,
  decodeDataPayload,
  decodeManifestPayload,
  decodeSymbol,
  encodeDataSymbol,
  encodeManifestSymbol,
  encodeRepairSymbol,
  isSupportedCompression,
  manifestSymbolLength,
  symbolPayloadLength,
} from '../web/assets/js/protocol/symbol.js';
import { KIND, MAX_CHUNK_BYTES, ProtocolError } from '../web/assets/js/protocol/message.js';
import { randomBytes, utf8Decode, utf8Encode } from '../web/assets/js/util/bytes.js';

const HASH = randomBytes(32);
const NAME = '报表.xlsx';
/** A symbol's plaintext: room for the fields, and for padding after them. */
const BLOCK = 600;

function manifest(overrides = {}) {
  return encodeManifestSymbol({
    K: 4,
    kind: KIND.FILE,
    compression: COMPRESSION.NONE,
    nameBytes: utf8Encode(NAME),
    size: 5000,
    storedSize: 5000,
    hash: HASH,
    lead: randomBytes(300),
    plaintextLength: BLOCK,
    ...overrides,
  });
}

function rejects(plain, code) {
  assert.throws(() => decodeSymbol(plain), (e) => e instanceof ProtocolError && e.code === code);
}

test('the manifest symbol round-trips', () => {
  const lead = randomBytes(300);
  const decoded = decodeSymbol(manifest({ lead }));
  assert.equal(decoded.type, 'manifest');
  assert.equal(decoded.index, 0);
  assert.equal(decoded.K, 4);
  assert.equal(decoded.manifest.kind, KIND.FILE);
  assert.equal(decoded.manifest.compression, COMPRESSION.NONE);
  assert.equal(utf8Decode(decoded.manifest.nameBytes), NAME);
  assert.equal(decoded.manifest.size, 5000);
  assert.equal(decoded.manifest.storedSize, 5000);
  assert.equal(decoded.manifest.hashAlg, 1);
  assert.deepEqual(decoded.manifest.hash, HASH);
  assert.deepEqual(decoded.lead, lead);
  assert.equal(decoded.lead.length, 300, 'the padding after the lead is not part of it');
  // The payload is everything after the header, and it decodes on its own too: the repair decoder hands it back without one.
  assert.equal(decoded.payload.length, BLOCK - SYMBOL_HEADER_LEN);
  const alone = decodeManifestPayload(decoded.payload);
  assert.deepEqual(alone.lead, lead);
  assert.equal(utf8Decode(alone.manifest.nameBytes), NAME);
});

test('the data symbol round-trips', () => {
  const chunk = randomBytes(597);
  const decoded = decodeSymbol(encodeDataSymbol({ K: 40, index: 17, chunk, plaintextLength: 605 }));
  assert.equal(decoded.type, 'data');
  assert.equal(decoded.index, 17);
  assert.equal(decoded.K, 40);
  assert.deepEqual(decoded.chunk, chunk);
  assert.deepEqual(decodeDataPayload(decoded.payload), chunk);
});

test('the repair symbol is a header, and a payload left as it is', () => {
  const payload = randomBytes(100);
  const plain = encodeRepairSymbol({ K: 7, repairNumber: 3, payload });
  assert.equal(plain.length, SYMBOL_HEADER_LEN + 100);
  const decoded = decodeSymbol(plain);
  assert.equal(decoded.type, 'repair');
  assert.equal(decoded.K, 7);
  assert.equal(decoded.repairNumber, 3);
  assert.equal(decoded.index, undefined);
  assert.deepEqual(decoded.payload, payload);
  assert.throws(() => encodeRepairSymbol({ K: 7, repairNumber: -1, payload }), RangeError);
  assert.throws(() => encodeRepairSymbol({ K: 7, repairNumber: 0x100000000, payload }), RangeError);
});

test('the layout is the one written in the specification', () => {
  const nameBytes = utf8Encode('manual.bin');
  const lead = utf8Encode('interop test vector');
  const plain = encodeManifestSymbol({
    K: 1,
    kind: KIND.TEXT,
    compression: COMPRESSION.NONE,
    nameBytes,
    size: lead.length,
    storedSize: lead.length,
    hash: HASH,
    lead,
    plaintextLength: 200,
  });
  const view = new DataView(plain.buffer);
  assert.equal(SYMBOL_HEADER_LEN, 6);
  assert.equal(MANIFEST_FIXED_LEN, 51);
  assert.equal(view.getUint32(0), 0, 'symbol number 0');
  assert.equal(view.getUint16(4), 1, 'one source symbol');
  assert.equal(plain[6], KIND.TEXT);
  assert.equal(plain[7], COMPRESSION.NONE);
  assert.equal(plain[8], nameBytes.length);
  assert.equal(utf8Decode(plain.subarray(9, 9 + nameBytes.length)), 'manual.bin');
  let o = 9 + nameBytes.length;
  assert.equal(view.getUint32(o), 0);
  assert.equal(view.getUint32(o + 4), lead.length, 'content size, eight bytes');
  o += 8;
  assert.equal(view.getUint32(o), lead.length, 'stored size, four bytes');
  o += 4;
  assert.equal(plain[o], 1, 'SHA-256');
  assert.equal(plain[o + 1], 32);
  o += 2;
  assert.deepEqual(plain.subarray(o, o + 32), HASH);
  o += 32;
  assert.equal(view.getUint16(o), lead.length, 'lead length');
  o += 2;
  assert.equal(utf8Decode(plain.subarray(o, o + lead.length)), 'interop test vector');
  assert.equal(manifestSymbolLength(nameBytes.length, lead.length), o + lead.length);
  assert.ok(plain.subarray(o + lead.length).every((byte) => byte === 0), 'and zero padding to the end');
  assert.equal(plain.length, 200);
});

test('what the fields leave over is zero padding, fixed, so a symbol never shows how full it is', () => {
  const fields = { K: 3, kind: KIND.TEXT, compression: COMPRESSION.NONE, nameBytes: new Uint8Array(0), size: 5, storedSize: 5, hash: HASH, lead: new Uint8Array(5) };
  const a = encodeManifestSymbol({ ...fields, plaintextLength: BLOCK });
  const b = encodeManifestSymbol({ ...fields, plaintextLength: BLOCK });
  const end = manifestSymbolLength(0, 5);
  // The same symbol encrypts to the same bytes every time, as it must under a nonce that is used again.
  assert.deepEqual(a, b, 'the same content gives the same plaintext');
  assert.deepEqual([...a.subarray(end)], new Array(BLOCK - end).fill(0), 'and nothing but zero padding after the fields');

  // A symbol that is almost full and one that holds a single byte are the same length.
  const full = encodeDataSymbol({ K: 2, index: 1, chunk: randomBytes(BLOCK - dataSymbolLength(0)), plaintextLength: BLOCK });
  const sparse = encodeDataSymbol({ K: 2, index: 1, chunk: new Uint8Array(1), plaintextLength: BLOCK });
  assert.equal(full.length, sparse.length);
  assert.equal(decodeSymbol(full).chunk.length, BLOCK - dataSymbolLength(0));
  assert.equal(decodeSymbol(sparse).chunk.length, 1);

  // Padding that is not zero is not the one valid encoding of a symbol.
  const padded = encodeDataSymbol({ K: 2, index: 1, chunk: new Uint8Array(1), plaintextLength: BLOCK });
  padded[BLOCK - 1] = 1;
  rejects(padded, 'bad-padding');
  const paddedManifest = encodeManifestSymbol({ ...fields, plaintextLength: BLOCK });
  paddedManifest[BLOCK - 1] = 0xff;
  rejects(paddedManifest, 'bad-padding');
});

test('content that does not fit in its symbol is refused', () => {
  const fields = { K: 1, kind: KIND.TEXT, compression: COMPRESSION.NONE, nameBytes: new Uint8Array(0), size: 300, storedSize: 300, hash: HASH };
  assert.throws(() => encodeManifestSymbol({ ...fields, lead: randomBytes(300), plaintextLength: manifestSymbolLength(0, 300) - 1 }), RangeError);
  assert.throws(() => encodeDataSymbol({ K: 2, index: 1, chunk: randomBytes(10), plaintextLength: dataSymbolLength(10) - 1 }), RangeError);
  assert.equal(encodeDataSymbol({ K: 2, index: 1, chunk: randomBytes(10), plaintextLength: dataSymbolLength(10) }).length, 18, 'an exact fit is fine');
  assert.throws(() => encodeDataSymbol({ K: 2, index: 1, chunk: new Uint8Array(0), plaintextLength: 64 }), RangeError);
  assert.throws(() => encodeDataSymbol({ K: 2, index: 1, chunk: new Uint8Array(MAX_CHUNK_BYTES + 1), plaintextLength: 5000 }), RangeError);
  assert.throws(() => encodeDataSymbol({ K: 2, index: 1, chunk: new Uint8Array(5) }), RangeError, 'the symbol size is required');
  assert.throws(() => encodeDataSymbol({ K: 2, index: 0, chunk: new Uint8Array(5), plaintextLength: 64 }), RangeError, 'the manifest is symbol 0');
  assert.throws(() => encodeDataSymbol({ K: 2, index: 2, chunk: new Uint8Array(5), plaintextLength: 64 }), RangeError, 'no symbol past the last');
  assert.throws(() => encodeDataSymbol({ K: 0, index: 1, chunk: new Uint8Array(5), plaintextLength: 64 }), RangeError);
  assert.throws(() => encodeDataSymbol({ K: 65536, index: 1, chunk: new Uint8Array(5), plaintextLength: 64 }), RangeError);
  assert.throws(() => encodeManifestSymbol({ ...fields, lead: randomBytes(300), storedSize: 200, plaintextLength: BLOCK }), RangeError, 'no lead longer than the stored content');
});

test('the content size is eight bytes and exact; the stored size is four', () => {
  const size = 5 * 4294967296 + 123456789;
  assert.equal(decodeSymbol(manifest({ compression: COMPRESSION.DEFLATE, size, storedSize: 5000 })).manifest.size, size);
  assert.equal(MAX_STORED_BYTES, 0xffffffff);
  assert.throws(() => manifest({ size: 5000, storedSize: 0x100000000 }), RangeError);
});

test('a compressed transfer says so, and gives both lengths', () => {
  const stored = randomBytes(1200);
  const decoded = decodeSymbol(manifest({ compression: COMPRESSION.DEFLATE, size: 5000, storedSize: 1200, lead: stored.subarray(0, 300) }));
  assert.equal(decoded.manifest.compression, COMPRESSION.DEFLATE);
  assert.equal(decoded.manifest.size, 5000);
  assert.equal(decoded.manifest.storedSize, 1200);
  // Stored more than the content, with nothing done to it: not a manifest any sender makes.
  assert.throws(() => manifest({ compression: COMPRESSION.NONE, storedSize: 5001 }), RangeError);
  const lying = manifest({ lead: randomBytes(8) });
  new DataView(lying.buffer).setUint32(9 + utf8Encode(NAME).length + 8, 4999);
  rejects(lying, 'bad-stored-size');
  // Stored more than the content even with compression: the manifest is read, and the session judges the lengths.
  assert.equal(decodeSymbol(manifest({ compression: COMPRESSION.DEFLATE, size: 100, storedSize: 1200, lead: randomBytes(300) })).manifest.storedSize, 1200);
});

test('a compression this build cannot undo is named, not guessed at', () => {
  assert.deepEqual([...SUPPORTED_COMPRESSION], [0, 1]);
  assert.equal(isSupportedCompression(0), true);
  assert.equal(isSupportedCompression(1), true);
  assert.equal(isSupportedCompression(2), false);
  const future = manifest();
  future[7] = 2;
  rejects(future, 'unsupported-compression');
  assert.throws(() => manifest({ compression: 2 }), RangeError);
});

test('malformed symbols are rejected', () => {
  rejects(new Uint8Array(7), 'truncated');
  rejects(Uint8Array.of(0, 0, 0, 1, 0, 0, 0, 0), 'bad-index'); // no source symbols
  assert.equal(SYMBOL_HEADER_LEN, 6);
  assert.equal(symbolPayloadLength(207 - 25 - 16), 160);

  // Offsets inside a manifest built by manifest(); the padding at the end does not move them.
  const base = manifest();
  const nameLength = base[8];
  const storedAt = 9 + nameLength + 8;
  const hashAlgAt = storedAt + 4;
  const leadLenAt = hashAlgAt + 2 + 32;

  const bad = (mutate) => {
    const plain = manifest();
    mutate(plain, new DataView(plain.buffer));
    return plain;
  };
  rejects(bad((p) => { p[4] = 0; p[5] = 0; }), 'bad-index'); // no source symbols
  // Read as data symbol 1 instead (its number changed), a manifest's fields happen to hold together as a
  // chunk of 512 bytes followed by zeros: it is the session that knows symbol 0 is the manifest.
  assert.equal(decodeSymbol(bad((p, v) => v.setUint32(0, 1))).type, 'data');
  rejects(bad((p) => { p[6] = 3; }), 'bad-kind');
  rejects(bad((p, v) => { v.setUint16(4, 1); p[7] = 2; }), 'unsupported-compression');
  rejects(bad((p) => { p[hashAlgAt] = 2; }), 'bad-hash'); // unknown hash algorithm
  rejects(bad((p) => { p[hashAlgAt + 1] = 31; }), 'bad-hash'); // wrong hash length
  rejects(bad((p, v) => v.setUint16(leadLenAt, 1000)), 'truncated'); // lead longer than the symbol
  rejects(bad((p, v) => v.setUint16(leadLenAt, 200)), 'bad-padding'); // a shorter lead leaves content bytes where padding must be
  rejects(bad((p, v) => v.setUint32(storedAt, 100)), 'lead-too-long'); // a 300-byte lead cannot belong to 100 stored bytes
  rejects(base.subarray(0, manifestSymbolLength(nameLength, 300) - 1), 'truncated'); // cut inside the lead
  // A name that overruns its fields shifts everything after it; whatever check fires, it is refused.
  assert.throws(() => decodeSymbol(bad((p) => { p[8] = 250; })), ProtocolError);
  // The manifest's payload read through the payload decoder alone.
  const payload = manifest().subarray(SYMBOL_HEADER_LEN);
  assert.throws(() => decodeManifestPayload(payload.subarray(0, 50)), ProtocolError);
});

test('malformed data symbols are rejected', () => {
  const plain = encodeDataSymbol({ K: 3, index: 2, chunk: randomBytes(50), plaintextLength: 64 });
  const view = new DataView(plain.buffer);
  const withLength = (n) => {
    view.setUint16(SYMBOL_HEADER_LEN, n);
    return plain;
  };
  rejects(withLength(0), 'bad-chunk-length');
  rejects(withLength(MAX_CHUNK_BYTES + 1), 'bad-chunk-length');
  rejects(withLength(58), 'truncated'); // would end past the symbol
  rejects(withLength(49), 'bad-padding'); // a shorter chunk leaves a content byte where padding must be
  rejects(encodeDataSymbol({ K: 3, index: 2, chunk: randomBytes(50), plaintextLength: 64 }).subarray(0, 13), 'truncated');
  assert.throws(() => decodeDataPayload(new Uint8Array(1)), ProtocolError);
});

test('a symbol for another count of symbols, or cut short, is told apart before anything is read', () => {
  const plain = encodeDataSymbol({ K: 3, index: 2, chunk: randomBytes(50), plaintextLength: 64 });
  new DataView(plain.buffer).setUint16(4, 2);
  // Symbol 2 of 2 is a repair symbol now, and its payload is whatever follows the header.
  assert.equal(decodeSymbol(plain).type, 'repair');
  assert.equal(decodeSymbol(plain).repairNumber, 0);
  rejects(plain.subarray(0, SYMBOL_HEADER_LEN), 'truncated');
});
