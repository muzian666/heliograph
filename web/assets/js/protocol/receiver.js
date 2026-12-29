/**
 * ReceiverSession: reassembles transfers from QR text, in any order.
 *
 *   const receiver = new ReceiverSession();
 *   receiver.on('complete', ({ item }) => { ... });     // item: { kind, name, bytes, size, sha256, fingerprint, legacyCheck, encrypted }
 *   receiver.on('progress', ({ transfer }) => { ... }); // snapshot, see snapshot()
 *   receiver.setPassphrase(textAsTyped);                // may be called before or after scanning starts
 *   await receiver.ingestText(qrText);                   // for every QR code the camera reads
 *   receiver.lock();                                    // on leaving the receiving page: forgets what has not arrived
 *   receiver.dispose();
 *
 * A transfer is encrypted with a passphrase, or not encrypted at all, and
 * every frame says which. An unencrypted frame needs no passphrase: it is read
 * as it is.
 *
 * For an encrypted frame the passphrase is taken as it was typed, in any case
 * and with or without symbols. The frame carries the KDF id it was made with,
 * and the passphrase is brought into the form that id was defined on: the
 * current one, which ignores case and symbols, or the first one, which used
 * the typed text as it was. So a receiver on this version still reads what the
 * first version sent.
 *
 * Encrypted frames are authenticated and decrypted one by one; a frame the
 * passphrase does not open is dropped. Three such failures without a single
 * success mark the transfer as rejected and the passphrase is reported as
 * wrong. The key is kept all the same: the frames that did not open may have
 * been forged by someone who photographed the transfer's salt, and the first
 * frame that really belongs to the transfer then picks it up again by itself.
 *
 * Keys are expensive to derive (Argon2id, 64 MiB), so stray QR codes must not
 * cost much:
 *
 *   - At most 8 derivations a minute, and one at a time, whichever transfer
 *     asks. The limit is looked at before anything of a transfer is touched.
 *   - A transfer keeps a key for each passphrase form a frame of its has asked
 *     for. A frame that claims the other form never costs the transfer the key
 *     that works.
 *   - A transfer that has proved nothing yet, no authenticated frame and no
 *     content in the clear, is owed nothing: two minutes without one of its
 *     frames and it is gone, and when the table is full it is the first to
 *     make room. Transfers are tracked six at a time.
 *   - A transfer that has begun keeps its keys and its decrypted chunks for as
 *     long as its frames keep coming, and for fifteen minutes after the last.
 *
 * A transfer is only delivered when its manifest and every other source symbol
 * have arrived and the SHA-256 of the assembled content matches the manifest.
 *
 * From protocol version 3 a transfer is source symbols followed by repair
 * symbols (see symbol.js and fountain.js), and a source symbol counts as
 * arrived whether it came as a frame of its own or was worked out from repair
 * symbols. The decoder is given nothing but symbols that have already been
 * authenticated, or, in a transfer in the clear, read as they are; what it
 * works out is checked like any frame before anything is stored. Should it
 * ever work out something that is not a symbol of the transfer, the frames
 * that arrived stay and everything worked out is forgotten, and the decoder
 * starts again: the sender shows the source symbols again after every burst
 * of repairs (see schedule.js), so the transfer still comes home. A manifest
 * that says the content travels compressed is decompressed at assembly, and
 * no further than the length it declares.
 *
 * An unencrypted frame proves nothing about itself: anyone can make one, and
 * the same salt is printed in every frame of a transfer for all to read. So no
 * such frame is ever allowed to spoil a transfer:
 *
 *   - A transfer that has accepted an authenticated frame is that kind of
 *     transfer for good. Frames of any other kind are ignored for it.
 *   - An unencrypted frame that does not hold together is dropped on the spot,
 *     and the transfer is left exactly as it was. (What such frames stored
 *     counts as held together only until it is used: when repair symbols in
 *     the clear work out to nothing, the clear content of the transfer, which
 *     was owed nothing, is forgotten and starts over.)
 *   - Whatever unencrypted frames have stored is forgotten the moment an
 *     authenticated frame of the same transfer arrives, and before that frame is
 *     compared with any of it.
 *   - A transfer that is over with nothing but clear content, arrived or
 *     failed, is not over for an authenticated frame of its salt: the frame
 *     takes the transfer over.
 *
 * What cannot be prevented is simpler: an unencrypted frame that does hold
 * together is received as what it claims to be, from whoever shows it. That is
 * what sending without a passphrase means.
 *
 * Frames of protocol versions 1 and 2, with their own layout, are still
 * received by the same rules, on a path of their own.
 *
 * Nothing here touches storage; everything lives in this object and is
 * discarded by dispose(), or by lock() for what has not arrived yet.
 */

import { checkCodeHex } from './checkcode.js';
import { CompressionError, compressionAvailable, inflateRaw } from './compression.js';
import { buildIv, deriveIvPrefix, open, sha256 } from './cipher.js';
import { ENCRYPTED_KDF_IDS, KDF_IDS, parseFrameText } from './frame.js';
import { DecoderError, FountainDecoder, MAX_REPAIR_NUMBER, repairRow } from './fountain.js';
import { deriveKeyBytes, importAesKey, passwordBytes } from './kdf.js';
import { decodePlaintext, FRAME_TYPE, KIND, ProtocolError, sanitizeName } from './message.js';
import { COMPRESSION, decodeDataPayload, decodeManifestPayload, decodeSymbol } from './symbol.js';
import { bytesToHex, constantTimeEqual, wipe } from '../util/bytes.js';

/** @typedef {import('./frame.js').KdfId} KdfId */

export const MAX_PLAINTEXT_BYTES = 64 * 1024 * 1024;

export const LIMITS = Object.freeze({
  /** Transfers tracked at once; completed ones still absorb repeated frames. */
  maxTransfers: 6,
  /** Argon2id is expensive, so stray QR codes cannot trigger endless derivations. */
  maxDerivationsPerMinute: 8,
  /** Consecutive authentication failures, without a success, that mean "wrong passphrase". */
  rejectionThreshold: 3,
  /** Frames already accepted, to skip the same QR code read several times. */
  acceptedFrames: 64,
  /** Minimum interval between two prompts about the same transfer. */
  promptIntervalMs: 1500,
  /** How long a transfer that has proved nothing is kept without one of its frames. */
  unprovenIdleMs: 2 * 60_000,
  /** How long a transfer that has begun is kept without one of its frames, keys and chunks with it. */
  transferIdleMs: 15 * 60_000,
});

export const TRANSFER_STATE = Object.freeze({
  AWAITING: 'awaiting-passphrase',
  DERIVING: 'deriving',
  ACTIVE: 'active',
  REJECTED: 'bad-passphrase',
  ASSEMBLING: 'assembling',
  COMPLETE: 'complete',
  FAILED: 'failed',
});

const finished = (t) => t.state === TRANSFER_STATE.COMPLETE || t.state === TRANSFER_STATE.FAILED;
/** A frame has vouched for this transfer: an authenticated one, or clear content it has stored. */
const begun = (t) => t.locked || t.unauthenticated;

/**
 * One transfer as the session tracks it.
 * @typedef {object} Transfer
 * @property {string} id
 * @property {Uint8Array} salt
 * @property {number} protocolVersion
 * @property {KdfId} kdfId
 * @property {string} state
 * @property {Map<KdfId, { key: CryptoKey, ivPrefix: Uint8Array }>} keys one for each passphrase form a frame has asked for
 * @property {KdfId | null} derivingKdfId the form whose key is being derived right now
 * @property {boolean} locked
 * @property {boolean} unauthenticated
 * @property {number} epoch
 * @property {number} count the frame count up to version 2, the number of source symbols from version 3
 * @property {{ kind: number, size: number, hash: Uint8Array, storedSize?: number, compression?: number } | null} manifest
 * @property {string} safeName
 * @property {Uint8Array | null} nameBytes the name as it travelled, which the check code is made from
 * @property {Map<number, Uint8Array>} chunks
 * @property {number} receivedData
 * @property {number} bytesReceived
 * @property {number} failures
 * @property {number} successes
 * @property {string | null} error
 * @property {number} startedAt
 * @property {number} lastSeenAt
 * @property {number | null} completedAt
 * @property {number} lastPromptAt
 * @property {boolean} dropped forgotten by lock(), a sweep or eviction: nothing more is stored in it
 * @property {FountainDecoder | null} decoder from version 3: the repair decoder of the transfer
 * @property {Uint8Array | null} direct from version 3: which source symbols arrived as frames of their own
 * @property {number} repairFrames from version 3: how many repair symbols were taken in
 */

/**
 * @param {Uint8Array} salt
 * @param {KdfId} kdfId
 * @param {number} protocolVersion
 * @param {number} now
 * @returns {Transfer}
 */
function newTransfer(salt, kdfId, protocolVersion, now) {
  return {
    id: bytesToHex(salt),
    salt,
    protocolVersion,
    /** The kind of the last frame handled for this transfer: unencrypted, or the form of the passphrase. */
    kdfId,
    state: TRANSFER_STATE.AWAITING,
    keys: new Map(),
    derivingKdfId: null,
    /** An authenticated frame has been accepted: the transfer is that kind for good. */
    locked: false,
    /** What is stored so far came from unencrypted frames, and is owed nothing. */
    unauthenticated: false,
    /** Passphrase generation the keys were derived with. */
    epoch: -1,
    count: 0,
    manifest: null,
    safeName: '',
    nameBytes: null,
    chunks: new Map(),
    receivedData: 0,
    bytesReceived: 0,
    failures: 0,
    successes: 0,
    error: null,
    startedAt: now,
    lastSeenAt: now,
    completedAt: null,
    lastPromptAt: 0,
    dropped: false,
    decoder: null,
    direct: null,
    repairFrames: 0,
  };
}

/** Plain description of a transfer for the interface. @param {Transfer} t */
function snapshot(t) {
  const complete = t.state === TRANSFER_STATE.COMPLETE;
  const total = t.count > 0 ? t.count - 1 : null;
  return {
    id: t.id,
    state: t.state,
    /** The kind of the last frame handled: 0 when the transfer is unencrypted, else the form of the passphrase. */
    kdfId: t.kdfId,
    /** Whether a frame of this transfer has been authenticated, which fixes its kind. */
    authenticated: t.locked,
    kind: t.manifest ? t.manifest.kind : null,
    name: t.safeName,
    size: t.manifest ? t.manifest.size : null,
    totalDataFrames: total,
    receivedDataFrames: t.receivedData,
    /** From version 3: repair symbols taken in so far. They are not counted in the frames above. */
    repairFrames: t.repairFrames,
    hasManifest: t.manifest !== null,
    /** Fraction of data frames received; 1 once complete. */
    progress: complete ? 1 : total === null ? 0 : t.receivedData / total,
    error: t.error,
    startedAt: t.startedAt,
    /** When a frame of this transfer was last seen. */
    lastSeenAt: t.lastSeenAt,
    completedAt: t.completedAt,
  };
}

export class ReceiverSession {
  /**
   * @param {{ maxPlaintextBytes?: number, now?: () => number, limits?: Partial<typeof LIMITS>, kdf?: (password: Uint8Array, salt: Uint8Array) => Promise<Uint8Array> }} [options]
   *   `kdf` is the key derivation, Argon2id unless a test puts a counter in its place
   */
  constructor({ maxPlaintextBytes = MAX_PLAINTEXT_BYTES, now = Date.now, limits = {}, kdf = deriveKeyBytes } = {}) {
    this._maxBytes = maxPlaintextBytes;
    this._now = now;
    this._limits = Object.freeze({ ...LIMITS, ...limits });
    this._kdf = kdf;
    this._handlers = new Map();
    this._transfers = new Map();
    this._accepted = new Set();
    this._derivations = [];
    /** Derivations run one after another: each waits for the one before it. */
    this._derivationTail = Promise.resolve();
    /** The passphrase as UTF-8 bytes, in the form each encrypted KDF id derives from. */
    this._passwords = new Map();
    this._epoch = 0;
    this._disposed = false;
  }

  /**
   * Events: 'complete' { item }, 'progress' { transfer }, 'error' { transferId, code },
   * 'passphrase-required' { transferId }, 'passphrase-rejected' { transferId },
   * 'passphrase-accepted' { transferId }, 'forget' { transferId }, 'notice' { code }.
   * Returns a function that removes the handler.
   */
  on(event, handler) {
    if (!this._handlers.has(event)) this._handlers.set(event, new Set());
    this._handlers.get(event).add(handler);
    return () => this._handlers.get(event)?.delete(handler);
  }

  _emit(event, payload) {
    for (const handler of this._handlers.get(event) ?? []) {
      try {
        handler(payload);
      } catch (error) {
        // A listener bug must not stop the receive pipeline.
        console.error(error);
      }
    }
  }

  /**
   * The passphrase as it was typed, or null to clear it. Safe to call at any time.
   * @param {string | null | undefined} passphrase
   */
  setPassphrase(passphrase) {
    if (this._disposed) return;
    this._wipePasswords();
    if (typeof passphrase === 'string') {
      for (const kdfId of ENCRYPTED_KDF_IDS) {
        const password = passwordBytes(passphrase, kdfId);
        if (password) this._passwords.set(kdfId, password);
      }
    }
    this._epoch += 1;
    // A key that never opened a frame was made from a passphrase that is gone, and
    // may have been the wrong one: the next passphrase is derived in its place. A key
    // that has opened a frame is the right one, whatever is typed from now on.
    for (const transfer of this._transfers.values()) {
      if (transfer.successes === 0) this._dropKeys(transfer);
    }
  }

  _wipePasswords() {
    for (const password of this._passwords.values()) wipe(password);
    this._passwords.clear();
  }

  /** Snapshots of the tracked transfers, oldest first. */
  snapshot() {
    return [...this._transfers.values()].map(snapshot);
  }

  /**
   * The transfers still being received, oldest first. Those that have gone
   * stale are forgotten first, so nothing is reported that is already gone.
   * @returns {object[]}
   */
  pending() {
    if (this._disposed) return [];
    this._sweep();
    return [...this._transfers.values()].filter((t) => !finished(t)).map(snapshot);
  }

  /**
   * Forgets every transfer that has not arrived, with its keys and its
   * decrypted chunks, and the passphrase with them. Called when the receiving
   * page is left: what was partly received does not sit in memory behind
   * another page. Transfers that are over stay, so that their frames, shown
   * again, are still recognised and not delivered a second time.
   */
  lock() {
    if (this._disposed) return;
    for (const transfer of this._transfers.values()) if (!finished(transfer)) this._drop(transfer);
    this._wipePasswords();
    this._epoch += 1;
  }

  /** Feeds one decoded QR text into the session. */
  async ingestText(text) {
    if (this._disposed || typeof text !== 'string') return null;
    // Only frames that were accepted are skipped. A frame the passphrase did
    // not open must be retried, or a wrong passphrase would never be reported.
    if (this._accepted.has(text)) return null;

    const parsed = parseFrameText(text);
    if (!parsed.ok) {
      if (parsed.reason !== 'foreign') this._notice(parsed.reason);
      return null;
    }
    const { version, kdfId, salt, nonce, header, body } = parsed.frame;
    const id = bytesToHex(salt);
    this._sweep();
    let transfer = this._transfers.get(id);
    if (!transfer) {
      transfer = this._openTransfer(salt, id, kdfId, version);
      if (!transfer) {
        this._notice('busy');
        return null;
      }
    }
    transfer.lastSeenAt = this._now();
    if (transfer.state === TRANSFER_STATE.ASSEMBLING) return null;
    // A transfer is over for good once an authenticated frame has made it so.
    // One that is over with nothing but clear content, arrived or failed, is owed
    // nothing: an authenticated frame of its salt takes the transfer over, as it
    // would have before anything of the clear had come.
    if (finished(transfer) && (transfer.locked || kdfId === KDF_IDS.NONE)) return null;
    if (finished(transfer)) {
      this._reopen(transfer);
      this._emit('progress', { transfer: snapshot(transfer) });
    }
    // A transfer that has accepted an authenticated frame is that kind for good.
    // A frame of any other kind is left alone, whatever it says about itself.
    if (transfer.locked && transfer.kdfId !== kdfId) return null;

    try {
      return await this._take(transfer, { version, kdfId, nonce, header, body, text });
    } catch (error) {
      // Nothing may leave a transfer half dealt with, or throw at the page: a
      // frame that got past the rules above is dropped, and the transfer with it.
      if (!(error instanceof ProtocolError)) console.error(error);
      if (transfer.dropped) return null;
      return this._fail(transfer, 'malformed');
    }
  }

  dispose() {
    this._disposed = true;
    for (const transfer of this._transfers.values()) {
      transfer.dropped = true;
      this._dropChunks(transfer);
      transfer.keys.clear();
    }
    this._transfers.clear();
    this._accepted.clear();
    this._handlers.clear();
    this._wipePasswords();
  }

  /**
   * Deals with one frame of a transfer that is still being received.
   * @param {Transfer} transfer
   * @param {{ version: number, kdfId: KdfId, nonce: Uint8Array, header: Uint8Array, body: Uint8Array, text: string }} frame
   * @returns {Promise<object | null>} the item, when this frame completed the transfer
   */
  async _take(transfer, { version, kdfId, nonce, header, body, text }) {
    const unauthenticated = kdfId === KDF_IDS.NONE;
    if (unauthenticated) transfer.kdfId = kdfId;
    const plain = unauthenticated ? body : await this._open(transfer, kdfId, nonce, header, body);
    // The wait above gave other frames their turn: the transfer may be over, gone, or being put
    // together. A frame that arrives for a transfer that is being put together is not wanted, even
    // if it is the manifest again: a second assembly of a transfer whose chunks are being let go
    // would find them gone and fail it.
    if (this._disposed || transfer.dropped || !plain) return null;
    if (transfer.state === TRANSFER_STATE.ASSEMBLING || finished(transfer)) return null;
    if (version >= 3) return this._takeSymbol(transfer, { version, kdfId, plain, unauthenticated, text });

    let decoded;
    try {
      decoded = decodePlaintext(plain);
    } catch (error) {
      if (!(error instanceof ProtocolError)) console.error(error);
      return this._reject(transfer, unauthenticated, 'malformed');
    }
    // An authenticated frame that got this far is real, and the transfer is its
    // own from here: whatever unencrypted frames put there first is forgotten,
    // before anything of theirs is held against it. Otherwise a forged frame in
    // the clear, claiming another frame count or showing a manifest first, would
    // make the transfer's own first frame look inconsistent. The clear may even
    // have finished the transfer while this frame was waiting for its key: then
    // the transfer is taken back first.
    this._takeOver(transfer, unauthenticated);
    if (!this._ofVersion(transfer, version)) return this._reject(transfer, unauthenticated, 'inconsistent');
    if (transfer.count !== 0 && decoded.count !== transfer.count) return this._reject(transfer, unauthenticated, 'inconsistent');

    let manifest = null;
    let safeName = '';
    let index;
    let chunk;
    if (decoded.type === FRAME_TYPE.MANIFEST) {
      if (transfer.manifest) return null; // already have it
      if (decoded.manifest.size > this._maxBytes) return this._reject(transfer, unauthenticated, 'too-large');
      if (decoded.manifest.kind === KIND.FILE) {
        try {
          safeName = sanitizeName(decoded.manifest.nameBytes);
        } catch {
          return this._reject(transfer, unauthenticated, 'malformed');
        }
      }
      manifest = decoded.manifest;
      index = 0;
      chunk = decoded.lead;
    } else {
      index = decoded.index;
      chunk = decoded.chunk;
    }

    transfer.count = decoded.count;
    this._claim(transfer, unauthenticated, kdfId);
    if (manifest) {
      transfer.manifest = { kind: manifest.kind, size: manifest.size, hash: manifest.hash };
      transfer.safeName = safeName;
      transfer.nameBytes = manifest.kind === KIND.FILE ? manifest.nameBytes.slice() : new Uint8Array(0);
    }
    if (!this._storeChunk(transfer, index, chunk, unauthenticated)) return null;

    this._accept(text);
    this._emit('progress', { transfer: snapshot(transfer) });
    return this._completeIfThere(transfer);
  }

  /**
   * An authenticated frame that got this far is real, and the transfer is its
   * own from here: whatever unencrypted frames put there first is forgotten,
   * before anything of theirs is held against it. Otherwise a forged frame in
   * the clear, claiming another frame count or showing a manifest first, would
   * make the transfer's own first frame look inconsistent. The clear may even
   * have finished the transfer while this frame was waiting for its key: then
   * the transfer is taken back first.
   */
  _takeOver(transfer, unauthenticated) {
    if (!unauthenticated && finished(transfer) && !transfer.locked) this._reopen(transfer);
    if (!unauthenticated && transfer.unauthenticated) this._forgetContent(transfer);
  }

  /**
   * A transfer is of one protocol version, whatever is shown under its salt.
   * One that holds nothing yet takes the version of the frame before it; one
   * that has begun is not read into from another version, which no sender of
   * it would speak, and whoever else does is not to be trusted.
   */
  _ofVersion(transfer, version) {
    if (transfer.count === 0) {
      transfer.protocolVersion = version;
      return true;
    }
    return transfer.protocolVersion === version;
  }

  /** Notes that a frame vouched for the transfer, and of which kind. */
  _claim(transfer, unauthenticated, kdfId) {
    if (unauthenticated) transfer.unauthenticated = true;
    else {
      // An authenticated frame has been accepted: from here on the transfer is this kind for good.
      transfer.locked = true;
      transfer.kdfId = kdfId;
    }
  }

  /**
   * Deals with one symbol of a transfer of protocol version 3, after it has
   * been opened and found to hold together as a frame.
   * @param {Transfer} transfer
   * @param {{ version: number, kdfId: KdfId, plain: Uint8Array, unauthenticated: boolean, text: string }} frame
   * @returns {Promise<object | null>} the item, when this symbol completed the transfer
   */
  async _takeSymbol(transfer, { version, kdfId, plain, unauthenticated, text }) {
    let symbol;
    try {
      symbol = decodeSymbol(plain);
    } catch (error) {
      if (!(error instanceof ProtocolError)) console.error(error);
      const unsupported = error instanceof ProtocolError && error.code === 'unsupported-compression';
      return this._reject(transfer, unauthenticated, unsupported ? 'unsupported-compression' : 'malformed');
    }
    // Only an authenticated frame can take a transfer over: it has proved that it belongs. A frame in
    // the clear changes nothing until every check below has passed, so that one that does not hold
    // together leaves the transfer exactly as it was.
    if (!unauthenticated) this._takeOver(transfer, unauthenticated);
    // Checked against the transfer as it stands: of which version it is, how many source symbols it
    // has, whether it is the same shape as the symbols before it, and a repair symbol that no sender
    // of this version would show. What the frame says of the transfer is written down only by the
    // path that takes it, after that path's own checks.
    if (transfer.count !== 0 && symbol.K !== transfer.count) return this._reject(transfer, unauthenticated, 'inconsistent');
    if (transfer.count !== 0 && transfer.protocolVersion !== version) return this._reject(transfer, unauthenticated, 'inconsistent');
    if (symbol.type === 'repair' && symbol.repairNumber >= MAX_REPAIR_NUMBER) return this._reject(transfer, unauthenticated, 'malformed');
    if (transfer.decoder && (transfer.decoder.K !== symbol.K || transfer.decoder.payloadBytes !== symbol.payload.length)) {
      return this._reject(transfer, unauthenticated, 'inconsistent');
    }

    const frame = { K: symbol.K, version, kdfId, unauthenticated, text };
    if (symbol.type === 'repair') return this._takeRepair(transfer, { ...frame, symbol });
    return this._takeSource(transfer, { ...frame, index: symbol.index, payload: symbol.payload, manifest: symbol.manifest, lead: symbol.lead, chunk: symbol.chunk });
  }

  /**
   * Writes down what a symbol that has passed its checks says of its transfer:
   * how many source symbols it has, of which protocol version, and a decoder
   * for them. Returns the decoder, or null when the transfer already has one
   * of another shape.
   */
  _describe(transfer, { K, version }, payloadBytes) {
    if (!transfer.decoder) {
      transfer.decoder = new FountainDecoder({ K, payloadBytes });
      transfer.direct = new Uint8Array(K);
    } else if (transfer.decoder.K !== K || transfer.decoder.payloadBytes !== payloadBytes) {
      return null;
    }
    transfer.count = K;
    transfer.protocolVersion = version;
    return transfer.decoder;
  }

  /**
   * A source symbol that arrived as a frame of its own, already decoded. It is
   * checked before anything of the transfer is touched; then the decoder is
   * told of it, so that whatever it solves from it is dealt with before the
   * transfer is looked at as a whole.
   * @returns {Promise<object | null>} the item, when this symbol completed the transfer
   */
  _takeSource(transfer, { K, version, index, payload, manifest, lead, chunk, kdfId, unauthenticated, text }) {
    const checked = this._checkSource(transfer, { index, manifest, lead, chunk, unauthenticated });
    if (checked === 'have') return null; // already have it, as a frame or worked out
    if (checked) return this._reject(transfer, unauthenticated, checked);
    const decoder = this._describe(transfer, { K, version }, payload.length);
    if (!decoder) return this._reject(transfer, unauthenticated, 'inconsistent');
    try {
      decoder.addSource(index, payload);
    } catch (error) {
      if (!(error instanceof DecoderError)) console.error(error);
      return this._discardWork(transfer, unauthenticated);
    }
    this._keepSource(transfer, { index, manifest, lead, chunk, kdfId, unauthenticated });
    if (transfer.decoder && !transfer.dropped && !finished(transfer)) this._drain(transfer, unauthenticated);
    return this._settled(transfer, text);
  }

  /**
   * A repair symbol that arrived as a frame of its own. The row it was made
   * from is worked out by the same rules the sender used, and the decoder is
   * given the symbol; whatever it solves from then on is dealt with here.
   * @returns {Promise<object | null>} the item, when this symbol completed the transfer
   */
  async _takeRepair(transfer, { K, version, symbol, kdfId, unauthenticated, text }) {
    let row;
    try {
      row = await repairRow(transfer.salt, K, symbol.repairNumber);
    } catch (error) {
      if (!(error instanceof RangeError)) console.error(error);
      return this._reject(transfer, unauthenticated, 'malformed');
    }
    // The wait above gave other frames their turn: the transfer may be over, gone, or started over
    // by a frame that took it, in which case this symbol no longer describes anything that is there.
    if (this._disposed || transfer.dropped || finished(transfer) || transfer.state === TRANSFER_STATE.ASSEMBLING) return null;
    if (transfer.count !== 0 && (transfer.count !== K || transfer.protocolVersion !== version)) return null;
    // Checked, and waited: only now is anything of the transfer touched.
    const decoder = this._describe(transfer, { K, version }, symbol.payload.length);
    if (!decoder) return this._reject(transfer, unauthenticated, 'inconsistent');
    if (decoder.blocks[row.block].done) return null; // nothing left for it to mend
    this._claim(transfer, unauthenticated, kdfId);
    try {
      decoder.addRepair(row, symbol.payload);
    } catch (error) {
      if (!(error instanceof DecoderError)) console.error(error);
      return this._discardWork(transfer, unauthenticated);
    }
    transfer.repairFrames += 1;
    if (transfer.decoder && !transfer.dropped && !finished(transfer)) this._drain(transfer, unauthenticated);
    return this._settled(transfer, text);
  }

  /**
   * Whether a source symbol may be stored, looked into before anything of the
   * transfer is touched. Returns null when it may, 'have' when the transfer
   * already has it, and otherwise the reason it may not: an error code for a
   * frame that is the transfer's own, 'drop' for one in the clear that is to
   * be dropped and leave the transfer as it was.
   */
  _checkSource(transfer, { index, manifest, lead, chunk, unauthenticated }) {
    let length = index === 0 ? lead.length : chunk.length;
    if (index === 0) {
      if (transfer.manifest) return 'have';
      if (manifest.size > this._maxBytes || manifest.storedSize > this._maxBytes) return unauthenticated ? 'drop' : 'too-large';
      // Said at the first frame, not after the whole transfer has been read for nothing.
      if (manifest.compression !== COMPRESSION.NONE && !compressionAvailable()) return unauthenticated ? 'drop' : 'unsupported-compression';
      if (manifest.kind === KIND.FILE) {
        try {
          sanitizeName(manifest.nameBytes);
        } catch {
          return unauthenticated ? 'drop' : 'malformed';
        }
      }
    }
    if (transfer.chunks.has(index)) return 'have';
    // More than the manifest, or the limit, allows: a frame of a transfer that
    // lies about its length. An authenticated one damns the transfer; a clear
    // one is just the frame that goes.
    if (transfer.bytesReceived + length > this._maxBytes) return unauthenticated ? 'drop' : 'too-large';
    if (transfer.manifest && transfer.bytesReceived + length > this._storedLimit(transfer)) return unauthenticated ? 'drop' : 'size-mismatch';
    return null;
  }

  /**
   * Stores a source symbol that has been checked, and that the decoder holds.
   * For one that arrived as a frame its fields are passed as they were read;
   * for one the decoder worked out, they were read from its payload. Says
   * nothing to the page, and never completes the transfer: the caller does both.
   */
  _keepSource(transfer, { index, manifest, lead, chunk, kdfId, unauthenticated, derived }) {
    let stored = chunk;
    if (index === 0) {
      let safeName = '';
      if (manifest.kind === KIND.FILE) safeName = sanitizeName(manifest.nameBytes);
      // The hash is copied: it is read from a payload that the repair decoder may have worked out,
      // and zeroes when it lets go of it.
      transfer.manifest = { kind: manifest.kind, size: manifest.size, hash: manifest.hash.slice(), storedSize: manifest.storedSize, compression: manifest.compression };
      transfer.safeName = safeName;
      transfer.nameBytes = manifest.kind === KIND.FILE ? manifest.nameBytes.slice() : new Uint8Array(0);
      stored = lead;
    }
    if (!derived) this._claim(transfer, unauthenticated, kdfId);
    this._storeChunk(transfer, index, stored, unauthenticated);
    if (!derived) transfer.direct[index] = 1;
  }

  /**
   * Deals with every source symbol the decoder has worked out since its last
   * call: each is checked like a frame, and anything that does not hold
   * together discards the decoder's work. The decoder already holds what it
   * worked out, so a symbol that does not hold together cannot simply be
   * dropped: what is the decoder's goes.
   */
  _drain(transfer, unauthenticated) {
    for (const [index, payload] of transfer.decoder.takeSolved()) {
      if (!transfer.decoder || transfer.dropped || finished(transfer)) return;
      let fields;
      try {
        if (index === 0) {
          const decoded = decodeManifestPayload(payload);
          fields = { index, manifest: decoded.manifest, lead: decoded.lead, chunk: decoded.lead };
        } else {
          fields = { index, chunk: decodeDataPayload(payload) };
        }
      } catch (error) {
        if (!(error instanceof ProtocolError)) console.error(error);
        return this._discardWork(transfer, unauthenticated);
      }
      // Checked like a frame of the transfer's own, which it is: the decoder is given nothing else.
      const checked = this._checkSource(transfer, { ...fields, unauthenticated: false });
      if (checked === 'have') continue;
      if (checked) return this._discardWork(transfer, unauthenticated, checked);
      this._keepSource(transfer, { ...fields, kdfId: transfer.kdfId, unauthenticated, derived: true });
    }
  }

  /**
   * One accepted frame: its text is kept so that the same code is not dealt
   * with twice, the page hears how the transfer stands, and if everything has
   * arrived the transfer is put together.
   * @returns {Promise<object | null>} the item, when the transfer is complete
   */
  _settled(transfer, text) {
    if (transfer.dropped || !transfer.decoder) return null;
    if (text) this._accept(text);
    this._emit('progress', { transfer: snapshot(transfer) });
    return this._completeIfThere(transfer);
  }

  /**
   * The decoder worked out something that does not hold together, or that the
   * transfer cannot take. In a transfer begun by authenticated frames the
   * first can be no one's doing but a bug, or two ends that disagree on the
   * repair rules: the frames that arrived stay, everything worked out is
   * forgotten, and the decoder starts again from the frames. A manifest the
   * decoder worked out that the transfer cannot hold is the sender's own word
   * (the decoder is given authenticated frames only), and the transfer fails
   * for it as it would have at a frame. In the clear, anyone can have made the
   * repair symbol, and the transfer was owed nothing: all of it goes.
   * @param {string | null} [reason] the check a worked-out source symbol failed, when it failed one
   */
  _discardWork(transfer, unauthenticated, reason = null) {
    if (!transfer.decoder) return null;
    if (unauthenticated || transfer.unauthenticated) {
      this._forgetContent(transfer);
      this._notice('clear-reset');
      return null;
    }
    if (reason && reason !== 'malformed') return this._fail(transfer, reason);
    transfer.decoder.reset();
    for (const index of [...transfer.chunks.keys()]) {
      if (!transfer.direct[index]) transfer.chunks.delete(index);
    }
    let received = 0;
    let bytes = 0;
    for (const [index, chunk] of transfer.chunks) {
      bytes += chunk.length;
      if (index > 0) received += 1;
    }
    transfer.receivedData = received;
    transfer.bytesReceived = bytes;
    if (!transfer.direct[0]) {
      transfer.manifest = null;
      transfer.safeName = '';
      transfer.nameBytes = null;
    }
    this._notice('repair-discarded');
    return null;
  }

  /** The stored length a transfer's symbols may add up to: what the manifest declares, or the receive limit until it arrives. */
  _storedLimit(transfer) {
    if (transfer.manifest && transfer.manifest.storedSize !== undefined) return transfer.manifest.storedSize;
    return this._maxBytes;
  }

  /**
   * Authenticates and decrypts one encrypted frame, deriving the key for its
   * kind when there is none. Returns the plaintext, or null when the frame is
   * refused, still waiting for a passphrase, or failed.
   * @param {Transfer} transfer
   * @param {KdfId} kdfId
   * @param {Uint8Array} nonce
   * @param {Uint8Array} header
   * @param {Uint8Array} body
   * @returns {Promise<Uint8Array | null>}
   */
  async _open(transfer, kdfId, nonce, header, body) {
    // The passphrase takes the form of the frame's KDF id, so a frame made with
    // the other one needs a key of its own, and leaves this one's key alone.
    let material = transfer.keys.get(kdfId) ?? null;
    if (!material) {
      if (transfer.derivingKdfId === kdfId) return null;
      if (!this._passwords.get(kdfId)) {
        this._prompt(transfer, 'passphrase-required');
        return null;
      }
      // The passphrase that was found wrong is not derived again until another one is entered.
      if (transfer.state === TRANSFER_STATE.REJECTED && transfer.epoch === this._epoch) return null;
      // The limit comes before anything of the transfer is touched: a refused
      // derivation must leave a working transfer exactly as it was.
      if (!this._takeDerivationSlot()) {
        this._notice('derivation-throttled');
        return null;
      }
      material = await this._derive(transfer, kdfId);
      if (!material) return null;
    }

    const plain = await open(material.key, buildIv(material.ivPrefix, nonce), header, body);
    if (this._disposed || transfer.dropped) return null;
    if (!plain) {
      transfer.failures += 1;
      // Said once per passphrase. The key stays: the frames that did not open may
      // have been forged, and the first real one then picks the transfer up again.
      if (
        transfer.successes === 0 &&
        transfer.failures >= this._limits.rejectionThreshold &&
        transfer.state !== TRANSFER_STATE.REJECTED
      ) {
        transfer.state = TRANSFER_STATE.REJECTED;
        this._prompt(transfer, 'passphrase-rejected');
        this._emit('progress', { transfer: snapshot(transfer) });
      }
      return null;
    }
    transfer.failures = 0;
    transfer.successes += 1;
    if (transfer.state === TRANSFER_STATE.REJECTED) {
      // It was the frames that were wrong, not the passphrase.
      transfer.state = TRANSFER_STATE.ACTIVE;
      this._emit('passphrase-accepted', { transferId: transfer.id });
      this._emit('progress', { transfer: snapshot(transfer) });
    }
    return plain;
  }

  /**
   * Derives the key for one passphrase form, one derivation at a time.
   * Returns the key and its IV prefix, or null when the derivation failed, or
   * when it no longer belongs to anything: the passphrase changed, the
   * transfer was forgotten, or the session was disposed while it ran.
   * @param {Transfer} transfer
   * @param {KdfId} kdfId
   * @returns {Promise<{ key: CryptoKey, ivPrefix: Uint8Array } | null>}
   */
  async _derive(transfer, kdfId) {
    const epoch = this._epoch;
    const password = this._passwords.get(kdfId);
    transfer.epoch = epoch;
    transfer.derivingKdfId = kdfId;
    transfer.failures = 0;
    transfer.successes = 0;
    const first = transfer.keys.size === 0;
    if (first) transfer.state = TRANSFER_STATE.DERIVING;
    this._emit('progress', { transfer: snapshot(transfer) });
    const stale = () => this._disposed || transfer.dropped || transfer.epoch !== this._epoch;
    try {
      // One at a time, so that stray codes cannot pile up blocks of 64 MiB.
      const run = this._derivationTail.then(() => (stale() ? null : this._kdf(password, transfer.salt)));
      this._derivationTail = run.then(
        () => {},
        () => {},
      );
      const rawKey = await run;
      if (!rawKey) return null;
      const material = { key: await importAesKey(rawKey, 'decrypt'), ivPrefix: await deriveIvPrefix(transfer.salt) };
      if (stale()) return null;
      transfer.keys.set(kdfId, material);
      return material;
    } catch {
      return this._fail(transfer, 'key-derivation-failed');
    } finally {
      transfer.derivingKdfId = null;
      if (transfer.state === TRANSFER_STATE.DERIVING && !this._disposed && !transfer.dropped) transfer.state = TRANSFER_STATE.ACTIVE;
    }
  }

  _accept(text) {
    this._accepted.add(text);
    if (this._accepted.size > this._limits.acceptedFrames) {
      this._accepted.delete(this._accepted.values().next().value);
    }
  }

  /**
   * Makes room for a new transfer when the table is full.
   * @param {Uint8Array} salt
   * @param {string} id
   * @param {KdfId} kdfId
   * @param {number} protocolVersion
   * @returns {Transfer | null}
   */
  _openTransfer(salt, id, kdfId, protocolVersion) {
    if (this._transfers.size >= this._limits.maxTransfers) {
      const transfers = [...this._transfers.values()];
      const oldest = (list) => list.sort((a, b) => a.startedAt - b.startedAt)[0];
      // Room is made first for a transfer that is over, then for one that has
      // proved nothing yet: neither is owed anything, and one that has begun keeps its place.
      const spare = oldest(transfers.filter((t) => finished(t))) ?? oldest(transfers.filter((t) => !begun(t)));
      if (!spare) return null;
      this._drop(spare);
    }
    const transfer = newTransfer(salt, kdfId, protocolVersion, this._now());
    this._transfers.set(id, transfer);
    return transfer;
  }

  /** Forgets the transfers that no frame has come for in a long while. */
  _sweep() {
    const now = this._now();
    for (const transfer of this._transfers.values()) {
      if (finished(transfer)) continue;
      const idle = now - transfer.lastSeenAt;
      if (idle > (begun(transfer) ? this._limits.transferIdleMs : this._limits.unprovenIdleMs)) this._drop(transfer);
    }
  }

  _takeDerivationSlot() {
    const now = this._now();
    this._derivations = this._derivations.filter((at) => now - at < 60_000);
    if (this._derivations.length >= this._limits.maxDerivationsPerMinute) return false;
    this._derivations.push(now);
    return true;
  }

  _prompt(transfer, event) {
    const now = this._now();
    if (now - transfer.lastPromptAt < this._limits.promptIntervalMs) return;
    transfer.lastPromptAt = now;
    this._emit(event, { transferId: transfer.id });
  }

  _notice(code) {
    this._emit('notice', { code });
  }

  /**
   * A frame that does not hold together. An authenticated one has proved that
   * it belongs to the transfer, so something is wrong with the transfer itself
   * and it is dropped. An unencrypted one has proved nothing, and it is the
   * frame that is dropped: the transfer stays as it was.
   * @param {Transfer} transfer
   * @param {boolean} unauthenticated
   * @param {string} code
   * @returns {null}
   */
  _reject(transfer, unauthenticated, code) {
    return unauthenticated ? this._dropFrame() : this._fail(transfer, code);
  }

  _dropFrame() {
    this._notice('malformed-frame');
    return null;
  }

  /**
   * @param {Transfer} transfer
   * @param {number} index
   * @param {Uint8Array} chunk
   * @param {boolean} [unauthenticated] the chunk came from a frame that proved nothing, so it may not fail the transfer
   * @returns {boolean} whether the chunk was stored
   */
  _storeChunk(transfer, index, chunk, unauthenticated = false) {
    if (transfer.chunks.has(index)) return false;
    // More than the manifest, or the limit, allows: a frame of a transfer that
    // lies about its length. An authenticated one damns the transfer; a clear
    // one is just the frame that goes.
    if (transfer.bytesReceived + chunk.length > this._maxBytes) {
      if (unauthenticated) return false;
      this._fail(transfer, 'too-large');
      return false;
    }
    if (transfer.manifest && transfer.bytesReceived + chunk.length > this._storedLimit(transfer)) {
      if (unauthenticated) return false;
      this._fail(transfer, 'size-mismatch');
      return false;
    }
    transfer.chunks.set(index, chunk);
    transfer.bytesReceived += chunk.length;
    if (index > 0) transfer.receivedData += 1;
    return true;
  }

  _forgetContent(transfer) {
    this._dropChunks(transfer);
    transfer.manifest = null;
    transfer.safeName = '';
    transfer.nameBytes = null;
    transfer.count = 0;
    transfer.receivedData = 0;
    transfer.bytesReceived = 0;
    transfer.unauthenticated = false;
    transfer.repairFrames = 0;
  }

  /**
   * Takes back a transfer that is over with nothing of it ever authenticated:
   * what the clear frames left is forgotten, and it waits as a new one does.
   * @param {Transfer} transfer
   */
  _reopen(transfer) {
    this._forgetContent(transfer);
    transfer.state = TRANSFER_STATE.AWAITING;
    transfer.error = null;
    transfer.completedAt = null;
  }

  _dropChunks(transfer) {
    for (const chunk of transfer.chunks.values()) wipe(chunk);
    transfer.chunks.clear();
    // What the repair decoder holds of its own goes with the chunks; what it holds that is a chunk is zeroed above.
    if (transfer.decoder) {
      transfer.decoder.dispose();
      transfer.decoder = null;
    }
    transfer.direct = null;
  }

  _dropKeys(transfer) {
    transfer.keys.clear();
  }

  /**
   * Forgets a transfer for good: its decrypted chunks are zeroed and its keys
   * let go. The texts of the frames already accepted go with it, since for a
   * transfer in the clear they are the content itself.
   * @param {Transfer} transfer
   */
  _drop(transfer) {
    transfer.dropped = true;
    this._dropChunks(transfer);
    this._dropKeys(transfer);
    transfer.derivingKdfId = null;
    this._transfers.delete(transfer.id);
    this._accepted.clear();
    this._emit('forget', { transferId: transfer.id });
  }

  _fail(transfer, code) {
    this._dropChunks(transfer);
    this._dropKeys(transfer);
    transfer.state = TRANSFER_STATE.FAILED;
    transfer.error = code;
    this._emit('error', { transferId: transfer.id, code });
    this._emit('progress', { transfer: snapshot(transfer) });
    return null;
  }

  /**
   * Whether everything has arrived, and the transfer is to be put together.
   * @param {Transfer} transfer
   * @returns {Promise<object | null>} the item
   */
  _completeIfThere(transfer) {
    if (!transfer.manifest || transfer.receivedData < transfer.count - 1) return null;
    transfer.state = TRANSFER_STATE.ASSEMBLING;
    return this._assemble(transfer);
  }

  /**
   * Puts the chunks together in index order and checks the result against the
   * manifest. The lengths are checked before a byte is copied, so a transfer
   * that lies about its length ends as a failed one, never as a stuck one.
   * From version 3 what is put together is the stored content, which is then
   * decompressed when the manifest says so, and no further than its length.
   * @param {Transfer} transfer
   * @returns {Promise<object | null>} the item
   */
  async _assemble(transfer) {
    const { size, hash } = transfer.manifest;
    const version3 = transfer.protocolVersion >= 3;
    const storedSize = version3 ? transfer.manifest.storedSize : size;
    let total = 0;
    for (let i = 0; i < transfer.count; i += 1) {
      const chunk = transfer.chunks.get(i);
      if (!chunk) return this._fail(transfer, 'inconsistent');
      total += chunk.length;
      if (total > storedSize) return this._fail(transfer, 'size-mismatch');
    }
    if (total !== storedSize) return this._fail(transfer, 'size-mismatch');

    let out = new Uint8Array(storedSize);
    let offset = 0;
    for (let i = 0; i < transfer.count; i += 1) {
      const chunk = transfer.chunks.get(i);
      out.set(chunk, offset);
      offset += chunk.length;
    }
    this._dropChunks(transfer);
    if (version3 && transfer.manifest.compression === COMPRESSION.DEFLATE) {
      let content;
      try {
        content = await inflateRaw(out, Math.min(size, this._maxBytes));
      } catch (error) {
        wipe(out);
        if (!(error instanceof CompressionError)) console.error(error);
        return this._fail(transfer, error instanceof CompressionError && error.code === 'unsupported' ? 'unsupported-compression' : 'decompress-failed');
      }
      if (out !== content) wipe(out);
      out = content;
      if (this._disposed || transfer.dropped) {
        wipe(out);
        return null;
      }
      if (out.length !== size) {
        wipe(out);
        return this._fail(transfer, 'size-mismatch');
      }
    }
    const digest = await sha256(out);
    if (this._disposed || transfer.dropped) {
      wipe(out);
      return null;
    }
    if (!constantTimeEqual(digest, hash)) {
      wipe(out);
      return this._fail(transfer, 'hash-mismatch');
    }
    // The check code is the one the sending screen showed. A sender on protocol
    // version 1 showed the content hash itself and nothing more.
    const contentHash = bytesToHex(digest);
    const check = transfer.protocolVersion >= 2 ? await checkCodeHex({ kind: transfer.manifest.kind, nameBytes: transfer.nameBytes, size, contentHash: digest }) : null;
    if (this._disposed || transfer.dropped) {
      wipe(out);
      return null;
    }
    const item = {
      kind: transfer.manifest.kind,
      name: transfer.safeName,
      bytes: out,
      size,
      /** SHA-256 of the content, as lowercase hex. */
      sha256: contentHash,
      /** What the check code is read from on the sending screen, as lowercase hex. */
      fingerprint: check ?? contentHash,
      /** True when the sender showed the plain content hash, being on protocol version 1. */
      legacyCheck: check === null,
      /** False when the frames were in the clear, so no passphrase protected them. */
      encrypted: !transfer.unauthenticated,
      receivedAt: this._now(),
    };
    transfer.state = TRANSFER_STATE.COMPLETE;
    transfer.completedAt = item.receivedAt;
    this._dropKeys(transfer);
    this._emit('progress', { transfer: snapshot(transfer) });
    this._emit('complete', { item });
    return item;
  }
}
