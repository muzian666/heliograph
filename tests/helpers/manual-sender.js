/**
 * A second, deliberately simple implementation of the sender, built directly
 * on the protocol primitives. The tests use it to check that ReceiverSession
 * interoperates with more than SenderSession, and to forge transfers that a
 * real sender would never produce.
 *
 * `manualFrames` makes the frames of protocol versions 1 and 2 (see
 * message.js), which are still received; `manualSymbols` the symbols of
 * version 3 (see symbol.js). Both leave the version byte to the caller, and
 * default to the version whose layout they build.
 */

import { buildIv, deriveIvPrefix, deriveNonceMask, seal, sha256 } from '../../web/assets/js/protocol/cipher.js';
import { KDF_ID, KDF_IDS, buildFrame, buildHeader, encodeFrameText, nonceForIndex, plainNonceForIndex } from '../../web/assets/js/protocol/frame.js';
import { deriveKeyBytes, importAesKey, passwordBytes } from '../../web/assets/js/protocol/kdf.js';
import { KIND, dataPlaintextLength, encodeData, encodeManifest, encodeName, manifestPlaintextLength } from '../../web/assets/js/protocol/message.js';
import { COMPRESSION, SYMBOL_HEADER_LEN, dataSymbolLength, encodeDataSymbol, encodeManifestSymbol, manifestSymbolLength } from '../../web/assets/js/protocol/symbol.js';
import { frameCapacity, planTransfer } from '../../web/assets/js/qr/capacity.js';
import { bytesToHex, hexToBytes, randomBytes } from '../../web/assets/js/util/bytes.js';

const DEFAULT_SALT = '000102030405060708090a0b0c0d0e0f';
/** The last version whose frames carry the layout of message.js. */
const LAST_FRAME_VERSION = 0x02;

/** Key material of a transfer made the way both senders make it. */
async function material(salt, passphrase, kdfId) {
  const unencrypted = kdfId === KDF_IDS.NONE;
  const rawKey = unencrypted ? null : await deriveKeyBytes(passwordBytes(passphrase, kdfId), salt);
  const key = unencrypted ? null : await importAesKey(rawKey, 'encrypt');
  const ivPrefix = unencrypted ? null : await deriveIvPrefix(salt);
  const nonceMask = unencrypted ? null : await deriveNonceMask(key, ivPrefix);
  return { unencrypted, key, ivPrefix, nonceMask };
}

export async function manualFrames({
  kind = KIND.TEXT,
  name = '',
  bytes,
  passphrase = null,
  version = 20,
  ecc = 'M',
  saltHex = DEFAULT_SALT,
  // Forging options:
  hashBytes, // replaces the real content hash
  declaredSize, // replaces the real content size
  corruptChunkAt, // index of a data frame whose chunk is altered after hashing
  padFill, // byte the padding is filled with, where a real sender puts zeros
  // KDF_IDS.ARGON2ID_V1 makes the frames the way the first version of the page did;
  // KDF_IDS.NONE makes them unencrypted, as a sender without a passphrase does.
  kdfId = KDF_ID,
  // The protocol version the frames say they are: 1 or 2, the two this layout has.
  protocolVersion = LAST_FRAME_VERSION,
}) {
  const unencrypted = kdfId === KDF_IDS.NONE;
  const capacity = frameCapacity(version, ecc, { encrypted: !unencrypted });
  const salt = hexToBytes(saltHex);
  const nameBytes = kind === KIND.FILE ? encodeName(name, 200) : new Uint8Array(0);
  const plan = planTransferStored(bytes.length, capacity, nameBytes.length);
  const keys = await material(salt, passphrase, kdfId);
  const hash = hashBytes ?? (await sha256(bytes));

  const frames = [];
  for (let index = 0; index < plan.count; index += 1) {
    let plain;
    let fieldsEnd;
    if (index === 0) {
      plain = encodeManifest({
        count: plan.count,
        kind,
        nameBytes,
        size: declaredSize ?? bytes.length,
        hash,
        lead: bytes.subarray(0, plan.leadBytes),
        plaintextLength: capacity.plaintextBytes,
      });
      fieldsEnd = manifestPlaintextLength(nameBytes.length, plan.leadBytes);
    } else {
      const start = plan.leadBytes + (index - 1) * plan.chunkSize;
      const chunk = bytes.slice(start, Math.min(bytes.length, start + plan.chunkSize));
      if (corruptChunkAt === index) chunk[0] ^= 0xff;
      plain = encodeData({ index, count: plan.count, chunk, plaintextLength: capacity.plaintextBytes });
      fieldsEnd = dataPlaintextLength(chunk.length);
    }
    if (padFill !== undefined) plain.fill(padFill, fieldsEnd);
    frames.push(await put(keys, salt, index, plain, capacity, kdfId, protocolVersion));
  }
  return { frames, saltHex, hashHex: bytesToHex(hash), plan, nonceMask: keys.nonceMask, capacity, protocolVersion };
}

/** How versions 1 and 2 cut the content: every chunk as long as the manifest's lead. */
function planTransferStored(size, capacity, nameByteLength) {
  const leadRoom = capacity.plaintextBytes - manifestPlaintextLength(nameByteLength, 0);
  const chunkSize = Math.min(size, leadRoom);
  const count = size <= chunkSize ? 1 : 1 + Math.ceil((size - chunkSize) / chunkSize);
  return { count, leadBytes: chunkSize, chunkSize };
}

/** The header and body of a frame, sealed as this transfer's frames are. */
function put(keys, salt, number, plain, capacity, kdfId, protocolVersion) {
  const nonce = keys.unencrypted ? plainNonceForIndex(number) : nonceForIndex(number, keys.nonceMask);
  const header = buildHeader(salt, nonce, kdfId, protocolVersion);
  if (keys.unencrypted) return encodeFrameText(buildFrame(header, plain, capacity.frameBytes));
  return seal(keys.key, buildIv(keys.ivPrefix, nonce), header, plain).then((cipher) => encodeFrameText(buildFrame(header, cipher, capacity.frameBytes)));
}

/**
 * The source symbols of a transfer of protocol version 3, built the way a
 * sender builds them, each in a frame of its own. Besides the forging options
 * of manualFrames: `compression` and `stored` for a transfer that travels
 * compressed (or claims to), and `seal`, with which a test makes a frame of
 * its own for the same transfer, a forged repair symbol say.
 */
export async function manualSymbols({
  kind = KIND.TEXT,
  name = '',
  bytes,
  passphrase = null,
  version = 20,
  ecc = 'M',
  saltHex = DEFAULT_SALT,
  hashBytes,
  declaredSize,
  declaredStoredSize,
  corruptChunkAt,
  padFill,
  kdfId = KDF_ID,
  protocolVersion = 0x03,
  compression = COMPRESSION.NONE,
  stored = null,
}) {
  const unencrypted = kdfId === KDF_IDS.NONE;
  const capacity = frameCapacity(version, ecc, { encrypted: !unencrypted });
  const salt = hexToBytes(saltHex);
  const nameBytes = kind === KIND.FILE ? encodeName(name, 200) : new Uint8Array(0);
  const carried = stored ?? bytes;
  const plan = planTransfer(carried.length, capacity, nameBytes.length);
  const keys = await material(salt, passphrase, kdfId);
  const hash = hashBytes ?? (await sha256(bytes));

  const frames = [];
  for (let index = 0; index < plan.count; index += 1) {
    let plain;
    let fieldsEnd;
    if (index === 0) {
      plain = encodeManifestSymbol({
        K: plan.count,
        kind,
        compression,
        nameBytes,
        size: declaredSize ?? bytes.length,
        storedSize: declaredStoredSize ?? carried.length,
        hash,
        lead: carried.subarray(0, plan.leadBytes),
        plaintextLength: capacity.plaintextBytes,
      });
      fieldsEnd = manifestSymbolLength(nameBytes.length, plan.leadBytes);
    } else {
      const start = plan.leadBytes + (index - 1) * plan.chunkSize;
      const chunk = carried.slice(start, Math.min(carried.length, start + plan.chunkSize));
      if (corruptChunkAt === index) chunk[0] ^= 0xff;
      plain = encodeDataSymbol({ K: plan.count, index, chunk, plaintextLength: capacity.plaintextBytes });
      fieldsEnd = dataSymbolLength(chunk.length);
    }
    if (padFill !== undefined) plain.fill(padFill, fieldsEnd);
    frames.push(await put(keys, salt, index, plain, capacity, kdfId, protocolVersion));
  }
  return {
    frames,
    saltHex,
    hashHex: bytesToHex(hash),
    plan,
    capacity,
    nonceMask: keys.nonceMask,
    K: plan.count,
    salt,
    /** A frame of this transfer around a plaintext of the test's making, at symbol number `number`. Always a promise. */
    seal: async (number, plain) => put(keys, salt, number, plain, capacity, kdfId, protocolVersion),
  };
}

export { DEFAULT_SALT, KIND, randomBytes, SYMBOL_HEADER_LEN };
