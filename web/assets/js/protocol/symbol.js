/**
 * The symbol: what one QR code of protocol version 3 carries, in the clear
 * for an unencrypted frame, inside the AEAD for an encrypted one. (Versions 1
 * and 2 carried a frame layout of their own, in message.js, which is still
 * read.)
 *
 * A transfer is K source symbols, numbered 0 to K − 1, followed by as many
 * repair symbols as the sender cares to show. All of them fill the frame
 * exactly, so that no code is longer than another or shows how full it is:
 *
 *   offset  size  field
 *   0       4     symbol number n, big-endian: below K a source symbol, from K up repair symbol n − K
 *   4       2     K, the number of source symbols
 *   6       …     payload, the same length for every symbol of a transfer
 *
 * Source symbol 0 is the manifest, and carries the first bytes of the content
 * as well, so that a short message such as a wallet address is a single QR
 * code. Source symbol n ≥ 1 carries the next bytes. A repair symbol's payload
 * is the XOR of the payloads of the source symbols it covers (see
 * fountain.js), so that what the decoder works out is a source payload, whole.
 *
 * The content may travel compressed (see compression.js): the symbols then
 * carry the compressed bytes, and the manifest says so and gives both lengths.
 * Compression comes before encryption, never after: a ciphertext does not
 * compress, and compressing it would be the one thing that told about its
 * inside.
 *
 * Manifest payload (source symbol 0)
 *   1     content kind: 1 = text, 2 = file
 *   1     compression: 0 = none, 1 = DEFLATE
 *   1     name length c
 *   c     name, UTF-8 (the file name; empty for a text)
 *   8     content size in bytes, big-endian, as it is once decompressed
 *   4     stored size in bytes, big-endian: what the symbols carry
 *   1     hash algorithm: 1 = SHA-256
 *   1     hash length h
 *   h     hash of the full content, once decompressed
 *   2     lead length L
 *   L     first L bytes of the stored content
 *
 * Data payload (source symbol n ≥ 1)
 *   2     chunk length L
 *   L     next L bytes of the stored content
 *
 * Chunk n covers stored bytes [lead + (n − 1) × chunkSize, lead + n × chunkSize),
 * the last one perhaps shorter. The receiver does not need to know lead or
 * chunkSize: it concatenates the chunks in order and checks the stored length
 * and, once decompressed, the length and the hash from the manifest.
 *
 * A symbol's payload is padded with zero bytes up to the full length of the
 * frame, and the receiver accepts zero padding only. The padding is fixed,
 * because an encrypted symbol is not encrypted once: the sender shows it
 * again, and encrypts it again under the same nonce, which AES-GCM only
 * survives if the plaintext never changes.
 */

import { HASH_ALG, HASH_LEN, KIND, MAX_CHUNK_BYTES, ProtocolError, SUPPORTED_HASH_ALGS } from './message.js';

export const SYMBOL_HEADER_LEN = 6;
/** The length field that opens a data payload. */
export const CHUNK_LEN_BYTES = 2;
/** The manifest's fields other than the name and the lead. */
export const MANIFEST_FIXED_LEN = 1 + 1 + 1 + 8 + 4 + 1 + 1 + HASH_LEN + 2;
/** The most stored bytes a manifest can declare. */
export const MAX_STORED_BYTES = 0xffffffff;

/**
 * What was done to the content before it was cut into symbols.
 * 1 is DEFLATE (RFC 1951), the raw stream, as every browser's CompressionStream
 * produces it and Apple's Compression framework calls ZLIB.
 */
export const COMPRESSION = Object.freeze({ NONE: 0x00, DEFLATE: 0x01 });
/** Every kind of compression this build can undo. */
export const SUPPORTED_COMPRESSION = Object.freeze([COMPRESSION.NONE, COMPRESSION.DEFLATE]);

/**
 * @typedef {(typeof COMPRESSION)[keyof typeof COMPRESSION]} CompressionId
 */

export function isSupportedCompression(value) {
  return SUPPORTED_COMPRESSION.some((id) => id === value);
}

/** The length of a whole manifest symbol for a given name length and lead length. */
export function manifestSymbolLength(nameByteLength, leadLength) {
  return SYMBOL_HEADER_LEN + MANIFEST_FIXED_LEN + nameByteLength + leadLength;
}

/** The length of a whole data symbol for a given chunk length. */
export function dataSymbolLength(chunkLength) {
  return SYMBOL_HEADER_LEN + CHUNK_LEN_BYTES + chunkLength;
}

/** The header that opens every symbol. */
function symbolHeader(number, K) {
  if (!Number.isSafeInteger(number) || number < 0 || number > 0xffffffff) throw new RangeError('bad symbol number');
  if (!Number.isSafeInteger(K) || K < 1 || K > 0xffff) throw new RangeError('bad symbol count');
  const header = new Uint8Array(SYMBOL_HEADER_LEN);
  const view = new DataView(header.buffer);
  view.setUint32(0, number);
  view.setUint16(4, K);
  return header;
}

function isZero(bytes) {
  for (let i = 0; i < bytes.length; i += 1) if (bytes[i] !== 0) return false;
  return true;
}

/**
 * Source symbol 0: the manifest and the first bytes of the stored content.
 * @returns {Uint8Array} `plaintextLength` bytes
 */
export function encodeManifestSymbol({ K, kind, compression, nameBytes, size, storedSize, hash, lead, plaintextLength }) {
  if (kind !== KIND.TEXT && kind !== KIND.FILE) throw new RangeError('bad content kind');
  if (!isSupportedCompression(compression)) throw new RangeError('unknown compression');
  if (!Number.isSafeInteger(size) || size < 0) throw new RangeError('bad content size');
  if (!Number.isSafeInteger(storedSize) || storedSize < 0 || storedSize > MAX_STORED_BYTES) throw new RangeError('bad stored size');
  if (compression === COMPRESSION.NONE && storedSize !== size) throw new RangeError('stored size differs from the content without compression');
  if (hash.length !== HASH_LEN) throw new RangeError('bad hash length');
  const end = manifestSymbolLength(nameBytes.length, lead.length);
  if (!Number.isSafeInteger(plaintextLength) || plaintextLength < end) throw new RangeError('manifest does not fit');
  if (lead.length > storedSize) throw new RangeError('lead longer than the stored content');
  const plain = new Uint8Array(plaintextLength);
  plain.set(symbolHeader(0, K));
  const view = new DataView(plain.buffer);
  plain[6] = kind;
  plain[7] = compression;
  plain[8] = nameBytes.length;
  plain.set(nameBytes, 9);
  let o = 9 + nameBytes.length;
  view.setUint32(o, Math.floor(size / 4294967296));
  view.setUint32(o + 4, size % 4294967296);
  o += 8;
  view.setUint32(o, storedSize);
  o += 4;
  plain[o] = HASH_ALG.SHA256;
  plain[o + 1] = hash.length;
  plain.set(hash, o + 2);
  o += 2 + hash.length;
  view.setUint16(o, lead.length);
  plain.set(lead, o + 2);
  return plain;
}

/**
 * Source symbol `index` ≥ 1: the next chunk of the stored content.
 * @returns {Uint8Array} `plaintextLength` bytes
 */
export function encodeDataSymbol({ K, index, chunk, plaintextLength }) {
  if (!Number.isSafeInteger(index) || index < 1 || index >= K) throw new RangeError('bad source index');
  if (chunk.length === 0 || chunk.length > MAX_CHUNK_BYTES) throw new RangeError('bad chunk length');
  if (!Number.isSafeInteger(plaintextLength) || plaintextLength < dataSymbolLength(chunk.length)) throw new RangeError('chunk does not fit');
  const plain = new Uint8Array(plaintextLength);
  plain.set(symbolHeader(index, K));
  new DataView(plain.buffer).setUint16(SYMBOL_HEADER_LEN, chunk.length);
  plain.set(chunk, SYMBOL_HEADER_LEN + CHUNK_LEN_BYTES);
  return plain;
}

/**
 * Repair symbol `repairNumber`: a header of its own, and the XOR of the
 * payloads of the source symbols it covers, which the caller works out.
 * @returns {Uint8Array} `plaintextLength` bytes
 */
export function encodeRepairSymbol({ K, repairNumber, payload }) {
  if (!Number.isSafeInteger(repairNumber) || repairNumber < 0 || repairNumber > 0xffffffff - K) {
    throw new RangeError('bad repair number');
  }
  const plain = new Uint8Array(SYMBOL_HEADER_LEN + payload.length);
  plain.set(symbolHeader(K + repairNumber, K));
  plain.set(payload, SYMBOL_HEADER_LEN);
  return plain;
}

/** The payload room a symbol has in a plaintext of `plaintextLength` bytes. */
export function symbolPayloadLength(plaintextLength) {
  return plaintextLength - SYMBOL_HEADER_LEN;
}

/**
 * A manifest as read and validated.
 * @typedef {object} DecryptedManifest3
 * @property {number} kind
 * @property {CompressionId} compression
 * @property {Uint8Array} nameBytes
 * @property {number} size
 * @property {number} storedSize
 * @property {number} hashAlg
 * @property {Uint8Array} hash
 */

/**
 * Decodes a manifest payload (see the layout above). Throws ProtocolError on anything malformed.
 * @param {Uint8Array} payload
 * @returns {{ manifest: DecryptedManifest3, lead: Uint8Array }}
 */
export function decodeManifestPayload(payload) {
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  let o = 0;
  const need = (n) => {
    if (o + n > payload.length) throw new ProtocolError('truncated');
  };
  need(3);
  const kind = payload[o];
  const compression = payload[o + 1];
  const nameLen = payload[o + 2];
  o += 3;
  if (kind !== KIND.TEXT && kind !== KIND.FILE) throw new ProtocolError('bad-kind');
  if (!isSupportedCompression(compression)) throw new ProtocolError('unsupported-compression');
  need(nameLen + 8 + 4 + 2);
  const nameBytes = payload.subarray(o, o + nameLen);
  o += nameLen;
  const size = view.getUint32(o) * 4294967296 + view.getUint32(o + 4);
  o += 8;
  const storedSize = view.getUint32(o);
  o += 4;
  const hashAlg = payload[o];
  const hashLen = payload[o + 1];
  o += 2;
  if (!SUPPORTED_HASH_ALGS.includes(hashAlg) || hashLen !== HASH_LEN) throw new ProtocolError('bad-hash');
  need(hashLen + 2);
  const hash = payload.subarray(o, o + hashLen);
  o += hashLen;
  const leadLen = view.getUint16(o);
  o += 2;
  need(leadLen);
  const lead = payload.subarray(o, o + leadLen);
  if (leadLen > storedSize) throw new ProtocolError('lead-too-long');
  if (compression === COMPRESSION.NONE && storedSize !== size) throw new ProtocolError('bad-stored-size');
  if (!isZero(payload.subarray(o + leadLen))) throw new ProtocolError('bad-padding');
  return { manifest: { kind, compression, nameBytes, size, storedSize, hashAlg, hash }, lead };
}

/**
 * Decodes a data payload: its chunk and nothing else that is not zero padding.
 * Throws ProtocolError on anything malformed.
 * @param {Uint8Array} payload
 * @returns {Uint8Array} the chunk, a view into `payload`
 */
export function decodeDataPayload(payload) {
  if (payload.length < CHUNK_LEN_BYTES) throw new ProtocolError('truncated');
  const chunkLen = new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getUint16(0);
  if (chunkLen === 0 || chunkLen > MAX_CHUNK_BYTES) throw new ProtocolError('bad-chunk-length');
  if (CHUNK_LEN_BYTES + chunkLen > payload.length) throw new ProtocolError('truncated');
  const end = CHUNK_LEN_BYTES + chunkLen;
  if (!isZero(payload.subarray(end))) throw new ProtocolError('bad-padding');
  return payload.subarray(CHUNK_LEN_BYTES, end);
}

/**
 * A symbol as read from a frame.
 * @typedef {object} DecodedSymbol
 * @property {'manifest' | 'data' | 'repair'} type
 * @property {number} K the number of source symbols
 * @property {number} [index] of a source symbol
 * @property {number} [repairNumber] of a repair symbol
 * @property {Uint8Array} payload the bytes after the header; a repair symbol's is its XOR, a source symbol's its fields
 * @property {DecryptedManifest3} [manifest]
 * @property {Uint8Array} [lead]
 * @property {Uint8Array} [chunk]
 */

/**
 * Reads a symbol's header and, for a source symbol, its fields. Throws ProtocolError on anything malformed.
 * A repair symbol's payload is returned as it is: what it should be is not known until it is solved.
 * @param {Uint8Array} plain
 * @returns {DecodedSymbol}
 */
export function decodeSymbol(plain) {
  if (plain.length < SYMBOL_HEADER_LEN + CHUNK_LEN_BYTES) throw new ProtocolError('truncated');
  const view = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
  const number = view.getUint32(0);
  const K = view.getUint16(4);
  if (K === 0) throw new ProtocolError('bad-index');
  const payload = plain.subarray(SYMBOL_HEADER_LEN);
  if (number >= K) return { type: 'repair', K, repairNumber: number - K, payload };
  if (number === 0) {
    const { manifest, lead } = decodeManifestPayload(payload);
    return { type: 'manifest', K, index: 0, manifest, lead, payload };
  }
  return { type: 'data', K, index: number, chunk: decodeDataPayload(payload), payload };
}
