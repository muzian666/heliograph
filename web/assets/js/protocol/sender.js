/**
 * SenderSession: turns text or a file into the symbols of a transfer,
 * encrypted with a passphrase or left in the clear.
 *
 * Usage:
 *   const session = await SenderSession.create({ kind, name, bytes, passphrase, version, ecc });
 *   for (let position = 0; ; position += 1) {
 *     const { number } = symbolAt(session.count, position);   // schedule.js: sources, then repairs
 *     showQr(await session.frameText(number));
 *   }
 *   session.dispose();
 *
 * The passphrase may be typed in any form: case and symbols are ignored, here
 * as on the receiving side. It is used once to derive the key and then
 * dropped; the session keeps only a non-extractable CryptoKey and a 4-byte
 * nonce mask derived from it.
 *
 * A weak passphrase is refused unless `allowWeakPassphrase` is set, which the
 * interface does only after the operator has confirmed that they know the risk.
 *
 * No passphrase at all is an unencrypted transfer: the symbols carry the
 * plaintext, and anyone who photographs the code can read it. It is refused
 * unless `allowUnencrypted` is set, so that no caller can send in the clear
 * without having decided to.
 *
 * From protocol version 3 a transfer is K source symbols followed by repair
 * symbols (see symbol.js, fountain.js and schedule.js), and `frameText` takes
 * a symbol number: 0 to K − 1 for a source symbol, K and up for repair
 * symbol n − K. The content may first be compressed, when `compress` is set
 * and compression makes it smaller; the manifest then says so. Compression
 * comes before the key, before anything is cut and before anything is
 * encrypted.
 *
 * The coding is Fountain-then-encrypt. A repair symbol is worked out from the
 * plaintext source symbols and then sealed like any other, each under the
 * nonce of its own symbol number. So nothing unauthenticated ever reaches a
 * decoder, and the rule that has always held for a frame holds for a repair
 * symbol too: its plaintext is fixed by the transfer, so when the sending
 * screen shows it again it encrypts to the same bytes under the same nonce.
 *
 * The session also holds the check code the sending screen shows (see
 * checkcode.js): it is made from the name, the type, the length and the hash
 * of the content, none of which depends on the passphrase or on compression,
 * so it is the same whether the transfer is encrypted or not, compressed or not.
 */

import { checkCodeHex } from './checkcode.js';
import { CompressionError, compressionAvailable, deflateRaw } from './compression.js';
import { deriveIvPrefix, deriveNonceMask, buildIv, seal, sha256 } from './cipher.js';
import { buildFrame, buildHeader, encodeFrameText, nonceForIndex, plainNonceForIndex, PROTOCOL_VERSION, SALT_LEN, KDF_ID, KDF_IDS } from './frame.js';
import { MAX_REPAIR_NUMBER, repairRow } from './fountain.js';
import { deriveKeyBytes, importAesKey, passwordBytes } from './kdf.js';
import { KIND, encodeName } from './message.js';
import { estimateStrength } from './passphrase.js';
import { COMPRESSION, CHUNK_LEN_BYTES, SYMBOL_HEADER_LEN, encodeDataSymbol, encodeManifestSymbol, encodeRepairSymbol, manifestSymbolLength } from './symbol.js';
import { frameCapacity, planTransfer, MIN_CHUNK_BYTES } from '../qr/capacity.js';
import { bytesToHex, hexToBytes, randomBytes, utf8Decode, wipe } from '../util/bytes.js';

const CACHE_ENTRIES = 8;
const ROW_ENTRIES = 64;
/** Content shorter than this is not offered for compression: there is nothing to gain. */
const MIN_COMPRESS_BYTES = 128;

/** The passphrase is one of the common ones, or too short to stand up to guessing. */
export class WeakPassphraseError extends Error {
  constructor() {
    super('passphrase is too weak');
    this.name = 'WeakPassphraseError';
  }
}

export class SenderSession {
  /**
   * @param {{ kind: number, name?: string, bytes: Uint8Array, passphrase?: string | null, version: number, ecc: string, allowWeakPassphrase?: boolean, allowUnencrypted?: boolean, compress?: boolean, saltHex?: string }} fields
   *   `compress` asks for the content to be compressed when that makes it smaller.
   *   `saltHex` fixes the transfer salt, for tests; a transfer of the page always draws its own.
   */
  static async create({ kind, name, bytes, passphrase = null, version, ecc, allowWeakPassphrase = false, allowUnencrypted = false, compress = false, saltHex = null }) {
    if (kind !== KIND.TEXT && kind !== KIND.FILE) throw new TypeError('bad content kind');
    if (!(bytes instanceof Uint8Array) || bytes.length === 0) throw new TypeError('content is empty');
    // No passphrase at all means no encryption. That is a decision too, and it is enforced here.
    const encrypted = passphrase !== undefined && passphrase !== null;
    if (!encrypted && !allowUnencrypted) throw new TypeError('passphrase is required');
    let password = null;
    if (encrypted) {
      if (typeof passphrase !== 'string') throw new TypeError('passphrase is required');
      // One function turns the typed passphrase into what the KDF derives from, here and on the receiving side.
      password = passwordBytes(passphrase);
      if (!password) throw new TypeError('passphrase is required');
      // The interface warns about a weak passphrase and asks for confirmation.
      // Here that decision is enforced, so that no caller can forget to make it.
      if (!allowWeakPassphrase && !estimateStrength(passphrase).acceptable) throw new WeakPassphraseError();
    }
    const capacity = frameCapacity(version, ecc, { encrypted });

    // Compression comes first, and only when it is worth a receiver's while to undo it.
    let stored = bytes;
    let compression = COMPRESSION.NONE;
    if (compress) {
      const packed = await pack(bytes);
      if (packed) {
        stored = packed;
        compression = COMPRESSION.DEFLATE;
      }
    }

    const nameBytes =
      kind === KIND.FILE
        ? encodeName(name ?? '', capacity.plaintextBytes - manifestSymbolLength(0, 0) - MIN_CHUNK_BYTES)
        : new Uint8Array(0);
    const plan = planTransfer(stored.length, capacity, nameBytes.length);

    const salt = saltHex === null ? randomBytes(SALT_LEN) : hexToBytes(saltHex);
    let key = null;
    let ivPrefix = null;
    let nonceMask = null;
    if (encrypted) {
      let rawKey;
      try {
        rawKey = await deriveKeyBytes(password, salt);
      } finally {
        wipe(password);
      }
      key = await importAesKey(rawKey, 'encrypt');
      ivPrefix = await deriveIvPrefix(salt);
      nonceMask = await deriveNonceMask(key, ivPrefix);
    }
    const hash = await sha256(bytes);
    const checkHex = await checkCodeHex({ kind, nameBytes, size: bytes.length, contentHash: hash });
    // The manifest symbol is made once: every repair symbol that covers it needs its payload as it is.
    const manifestSymbol = encodeManifestSymbol({
      K: plan.count,
      kind,
      compression,
      nameBytes,
      size: bytes.length,
      storedSize: stored.length,
      hash,
      lead: stored.subarray(0, plan.leadBytes),
      plaintextLength: capacity.plaintextBytes,
    });
    return new SenderSession({
      kind,
      nameBytes,
      bytes,
      stored,
      compression,
      plan,
      capacity,
      salt,
      key,
      ivPrefix,
      nonceMask,
      hash,
      hashHex: bytesToHex(hash),
      checkHex,
      manifestSymbol,
    });
  }

  constructor(fields) {
    this.kind = fields.kind;
    this.nameBytes = fields.nameBytes;
    /** SHA-256 of the content, as lowercase hex: what a relay keeps across hops. */
    this.hashHex = fields.hashHex;
    /** The check code of the sending screen, as lowercase hex. */
    this.checkHex = fields.checkHex;
    this._bytes = fields.bytes;
    /** What the symbols carry: the content, or the content compressed. */
    this._stored = fields.stored;
    this._compression = fields.compression;
    this._plan = fields.plan;
    this._capacity = fields.capacity;
    this._salt = fields.salt;
    this._key = fields.key;
    this._ivPrefix = fields.ivPrefix;
    this._nonceMask = fields.nonceMask;
    this._hash = fields.hash;
    this._manifestSymbol = fields.manifestSymbol;
    this._cache = new Map();
    this._rows = new Map();
    this._disposed = false;
  }

  /** The number of source symbols: the first K symbol numbers, and the manifest among them. */
  get count() {
    return this._plan.count;
  }

  /** The name as it goes out: sanitised, and cut short where the manifest leaves no room. Empty for a text. */
  get name() {
    return this.kind === KIND.FILE && this.nameBytes ? utf8Decode(this.nameBytes) : '';
  }

  /** The protocol version every frame of this session goes out with. */
  get version() {
    return PROTOCOL_VERSION;
  }

  /** The most a data symbol carries of the stored content. */
  get chunkSize() {
    return this._plan.chunkSize;
  }

  /** How much of the stored content the manifest symbol carries. */
  get leadBytes() {
    return this._plan.leadBytes;
  }

  /** Content size in bytes, as it is before any compression. */
  get size() {
    return this._bytes.length;
  }

  /** How many bytes the symbols carry: the content, or the content compressed. */
  get storedSize() {
    return this._stored.length;
  }

  /** Whether the content travels compressed. */
  get compressed() {
    return this._compression !== COMPRESSION.NONE;
  }

  get capacity() {
    return this._capacity;
  }

  /** Whether a passphrase is needed to read this transfer. */
  get encrypted() {
    return this._key !== null;
  }

  /** What protects the frames, as byte 4 of each of them says. */
  get kdfId() {
    return this.encrypted ? KDF_ID : KDF_IDS.NONE;
  }

  /**
   * The wire bytes of the symbol with number `number`: a source symbol below
   * `count`, from `count` up repair symbol `number − count`. Do not mutate the result.
   * @param {number} number
   * @returns {Promise<Uint8Array>}
   */
  async frameBytes(number) {
    if (this._disposed) throw new Error('session disposed');
    if (!Number.isInteger(number) || number < 0) throw new RangeError('symbol number out of range');
    if (number >= this._plan.count + MAX_REPAIR_NUMBER) throw new RangeError('symbol number out of range');
    const cached = this._cache.get(number);
    if (cached) return cached;

    const plain = number < this._plan.count ? this.sourceSymbol(number) : await this.repairSymbol(number - this._plan.count);

    if (!this._key) {
      // Nothing to encrypt: the frame is its header and the plaintext. It is the
      // same every time it is built, so there is nothing to keep in a cache.
      const frame = buildFrame(buildHeader(this._salt, plainNonceForIndex(number), KDF_IDS.NONE), plain, this._capacity.frameBytes);
      return frame;
    }

    const nonce = nonceForIndex(number, this._nonceMask);
    const header = buildHeader(this._salt, nonce);
    const cipher = await seal(this._key, buildIv(this._ivPrefix, nonce), header, plain);
    const frame = buildFrame(header, cipher, this._capacity.frameBytes);

    this._cache.set(number, frame);
    if (this._cache.size > CACHE_ENTRIES) {
      const oldest = this._cache.keys().next().value;
      this._cache.delete(oldest);
    }
    return frame;
  }

  /** The plaintext of source symbol `index`, padded to the full length of the frame. */
  sourceSymbol(index) {
    if (this._disposed) throw new Error('session disposed');
    if (!Number.isInteger(index) || index < 0 || index >= this._plan.count) throw new RangeError('source index out of range');
    if (index === 0) return this._manifestSymbol;
    const { leadBytes, chunkSize } = this._plan;
    const start = leadBytes + (index - 1) * chunkSize;
    return encodeDataSymbol({
      K: this._plan.count,
      index,
      chunk: this._stored.subarray(start, Math.min(this._stored.length, start + chunkSize)),
      plaintextLength: this._capacity.plaintextBytes,
    });
  }

  /** The payload of a source symbol, without its header: what a repair symbol is made of. */
  sourcePayload(index) {
    return this.sourceSymbol(index).subarray(SYMBOL_HEADER_LEN);
  }

  /**
   * The plaintext of repair symbol `repairNumber`: the XOR of the payloads of
   * the source symbols its row covers. The payload of each is worked out from
   * the stored content where it lies, not built first: a repair may cover
   * several hundred sources, and the frame has room for one.
   */
  async repairSymbol(repairNumber) {
    if (this._disposed) throw new Error('session disposed');
    if (!Number.isInteger(repairNumber) || repairNumber < 0 || repairNumber >= MAX_REPAIR_NUMBER) {
      throw new RangeError('repair number out of range');
    }
    const row = await this.repairRow(repairNumber);
    const payload = new Uint8Array(this._capacity.symbolBytes);
    const { leadBytes, chunkSize } = this._plan;
    for (const index of row.indices) {
      if (index === 0) {
        const manifest = this._manifestSymbol.subarray(SYMBOL_HEADER_LEN);
        for (let i = 0; i < manifest.length; i += 1) payload[i] ^= manifest[i];
        continue;
      }
      const start = leadBytes + (index - 1) * chunkSize;
      const chunk = this._stored.subarray(start, Math.min(this._stored.length, start + chunkSize));
      payload[0] ^= chunk.length >> 8;
      payload[1] ^= chunk.length & 0xff;
      for (let i = 0; i < chunk.length; i += 1) payload[CHUNK_LEN_BYTES + i] ^= chunk[i];
    }
    return encodeRepairSymbol({ K: this._plan.count, repairNumber, payload });
  }

  /** The sources that repair symbol `repairNumber` covers, as the receiver will work them out too. */
  async repairRow(repairNumber) {
    if (this._disposed) throw new Error('session disposed');
    if (!Number.isInteger(repairNumber) || repairNumber < 0 || repairNumber >= MAX_REPAIR_NUMBER) {
      throw new RangeError('repair number out of range');
    }
    const cached = this._rows.get(repairNumber);
    if (cached) return cached;
    const row = await repairRow(this._salt, this._plan.count, repairNumber);
    if (this._disposed) throw new Error('session disposed');
    this._rows.set(repairNumber, row);
    if (this._rows.size > ROW_ENTRIES) {
      const oldest = this._rows.keys().next().value;
      this._rows.delete(oldest);
    }
    return row;
  }

  /** The frame as the text to put in a QR code. */
  async frameText(number) {
    return encodeFrameText(await this.frameBytes(number));
  }

  /**
   * Lets go of the key and of what the session made itself: the compressed
   * copy of the content, if there is one, and the manifest symbol. The
   * content is not the session's to zero: whoever handed it in still owns it
   * and wipes it when the sending screen goes.
   */
  dispose() {
    this._cache.clear();
    this._rows.clear();
    this._disposed = true;
    this._key = null;
    if (this._stored !== this._bytes) wipe(this._stored);
    wipe(this._manifestSymbol);
    this._bytes = null;
    this._stored = null;
    this._hash = null;
    this._salt = null;
    this._ivPrefix = null;
    wipe(this._nonceMask);
    this._nonceMask = null;
    this._manifestSymbol = null;
    this.nameBytes = null;
  }
}

/**
 * The content compressed, or null when it is not worth it: the browser cannot,
 * the content is too short to gain, or what came out is not smaller by enough
 * to be worth a receiver's undoing it.
 */
async function pack(bytes) {
  if (!compressionAvailable() || bytes.length < MIN_COMPRESS_BYTES) return null;
  let packed;
  try {
    packed = await deflateRaw(bytes);
  } catch (error) {
    if (!(error instanceof CompressionError)) throw error;
    return null;
  }
  const gain = bytes.length - packed.length;
  if (gain < 32 || gain < bytes.length >> 6) {
    wipe(packed);
    return null;
  }
  return packed;
}
