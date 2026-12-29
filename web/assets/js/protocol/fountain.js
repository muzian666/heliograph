/**
 * Repair coding for protocol version 3: the rateless code that lets a receiver
 * do without any frame it never saw.
 *
 * The channel is one-way, so a sender cannot learn which frames were lost.
 * Up to version 2 it simply looped over its frames, and a frame the receiver
 * missed was not seen again until the whole transfer had come round. From
 * version 3 a transfer is K source symbols (see symbol.js), shown once each
 * and then followed for as long as the sender runs by repair symbols: each the
 * XOR of a pseudo-random set of source symbols. Whichever frames were lost,
 * about K (1 + a few percent) distinct symbols are enough to rebuild it.
 *
 *   const row = await repairRow(salt, K, repairNumber);   // which sources a repair symbol covers
 *   const decoder = new FountainDecoder({ K, payloadBytes });
 *   decoder.addSource(5, payload);                        // a source symbol as it arrived
 *   decoder.addRepair(row, payload);                      // a repair symbol as it arrived
 *   for (const [index, bytes] of decoder.takeSolved()) { ... }   // symbols it worked out
 *
 * The coding is Fountain-then-encrypt: it is done on the plaintext symbols,
 * before each symbol is sealed on its own (see SenderSession). So the decoder
 * is only ever given symbols that have already been authenticated, a repair
 * symbol can never carry anything an attacker chose, and what it works out is
 * the sender's own source symbol or nothing.
 *
 * Blocks. The source symbols are cut into blocks of at most BLOCK_SYMBOLS,
 * as equal in size as they can be, each coded on its own; repair symbols go
 * round robin over the blocks. The receiver's work to solve a block grows with
 * the square of the block, so this bounds it however large the file, and what
 * a block held is let go as soon as that block is done. Equal blocks matter
 * for more than tidiness: with round robin, each block gets the same share of
 * repair symbols, which is no more than its due only if no block is much
 * smaller than the others.
 *
 * Every rule here is integer arithmetic on numbers that any two
 * implementations compute alike, so another implementation (the iOS one)
 * draws the same rows from the same bytes; the tests pin a few.
 */

import { sha256 } from './cipher.js';

/** The most source symbols a block holds; the blocks of a transfer differ in size by at most one. */
export const BLOCK_SYMBOLS = 1024;
/** Repair symbols are numbered from 0; after this many the sender starts over at 0. */
export const MAX_REPAIR_NUMBER = 0x1000000;
/** A 32-bit word becomes a source of the block by rejection sampling, below this many times the block size. */
const WORD_LIMIT = 4294967296;
/** Degrees are drawn from integer weights, in multiples of 2^-20. */
const DEGREE_SCALE = 1 << 20;
/**
 * The most source symbols one repair symbol covers, and never more than half
 * a block: a set that nearly is the block takes far too many draws to pick,
 * and says little that a smaller set does not.
 */
export const MAX_DEGREE = 1024;

/** How many blocks a transfer of `K` source symbols is cut into. */
export function blockCount(K) {
  if (!Number.isSafeInteger(K) || K < 1 || K > 0xffff) throw new RangeError('bad symbol count');
  return Math.ceil(K / BLOCK_SYMBOLS);
}

/**
 * Where block `block` of a transfer of `K` source symbols begins, and how
 * many symbols it holds: the K symbols are shared out as equally as they can be.
 * @returns {{ first: number, size: number }}
 */
export function blockRange(K, block) {
  const count = blockCount(K);
  if (!Number.isSafeInteger(block) || block < 0 || block >= count) throw new RangeError('bad block');
  const share = Math.floor(K / count);
  const extras = K - share * count;
  return { first: block * share + Math.min(block, extras), size: share + (block < extras ? 1 : 0) };
}

/** The block that source symbol `index` of a transfer of `K` symbols belongs to. */
export function blockOf(K, index) {
  const count = blockCount(K);
  if (!Number.isSafeInteger(index) || index < 0 || index >= K) throw new RangeError('bad source index');
  const share = Math.floor(K / count);
  const extras = K - share * count;
  if (index < extras * (share + 1)) return Math.floor(index / (share + 1));
  return extras + Math.floor((index - extras * (share + 1)) / share);
}

/** Which block repair symbol `repairNumber` belongs to: round robin, so every block gets the same share. */
export function repairBlock(K, repairNumber) {
  if (!Number.isSafeInteger(repairNumber) || repairNumber < 0 || repairNumber >= MAX_REPAIR_NUMBER) {
    throw new RangeError('bad repair number');
  }
  return repairNumber % blockCount(K);
}

/**
 * The degree distribution for a block of `size` source symbols: cumulative
 * integer weights over the degrees 1 to D, and their total.
 *
 * A repair symbol is of most use when, of the sources it covers, all but one
 * are already known, so it solves the last one at once. The share of sources a
 * receiver has lost is anywhere from nothing to everything, so the useful
 * degree ranges from a handful to hundreds, and the distribution gives each
 * octave of degrees about the same weight: the weight of degree d is 1/d.
 * Only whole numbers are used, so every implementation draws the same degree
 * from the same word.
 *
 * @returns {{ cumulative: Uint32Array, total: number }} cumulative[d - 1] is the weight of all degrees up to d
 */
export function degreeWeights(size) {
  if (!Number.isSafeInteger(size) || size < 1) throw new RangeError('bad block size');
  const top = Math.max(1, Math.min(Math.floor(size / 2), MAX_DEGREE));
  const cumulative = new Uint32Array(top);
  let total = 0;
  for (let d = 1; d <= top; d += 1) {
    total += Math.floor(DEGREE_SCALE / d);
    cumulative[d - 1] = total;
  }
  return { cumulative, total };
}

/** The degree a 32-bit word draws: the smallest d whose cumulative weight is greater than the word's share of the total. */
export function drawDegree(size, word) {
  const { cumulative, total } = degreeWeights(size);
  // The top 24 bits of the word, spread over the weights. A product of two numbers under 2^24, so exact.
  const pick = Math.floor((word >>> 8) * total / 16777216);
  let low = 0;
  let high = cumulative.length - 1;
  while (low < high) {
    const middle = (low + high) >>> 1;
    if (cumulative[middle] > pick) high = middle;
    else low = middle + 1;
  }
  return low + 1;
}

/**
 * The pseudo-random words of one repair symbol, in order. They are the
 * big-endian 32-bit words of SHA-256(salt ‖ K ‖ repairNumber ‖ counter),
 * eight to a hash, the counter counting the hashes from 0.
 */
class WordStream {
  constructor(salt, K, repairNumber) {
    this._input = new Uint8Array(salt.length + 7);
    this._input.set(salt, 0);
    const view = new DataView(this._input.buffer);
    view.setUint16(salt.length, K);
    view.setUint32(salt.length + 2, repairNumber);
    this._counter = salt.length + 6;
    this._words = new Uint32Array(0);
    this._next = 0;
  }

  /** The next `count` words. */
  async take(count) {
    const out = new Uint32Array(count);
    let done = 0;
    while (done < count) {
      if (this._next >= this._words.length) {
        const digest = new Uint8Array(await sha256(this._input));
        const view = new DataView(digest.buffer);
        this._words = new Uint32Array(8);
        for (let i = 0; i < 8; i += 1) this._words[i] = view.getUint32(i * 4);
        this._next = 0;
        this._input[this._counter] = (this._input[this._counter] + 1) & 0xff;
      }
      const copy = Math.min(count - done, this._words.length - this._next);
      out.set(this._words.subarray(this._next, this._next + copy), done);
      this._next += copy;
      done += copy;
    }
    return out;
  }
}

/**
 * The source symbols that repair symbol `repairNumber` of a transfer covers,
 * in the order they were drawn, each once: its degree from the first word,
 * then one word a draw, until that many distinct sources of the block are drawn.
 * @param {Uint8Array} salt the transfer salt
 * @param {number} K the number of source symbols
 * @param {number} repairNumber
 * @returns {Promise<{ block: number, indices: Uint16Array }>}
 */
export async function repairRow(salt, K, repairNumber) {
  if (!(salt instanceof Uint8Array) || salt.length < 8) throw new RangeError('bad salt');
  const block = repairBlock(K, repairNumber);
  const { first, size } = blockRange(K, block);
  const stream = new WordStream(salt, K, repairNumber);
  const degree = drawDegree(size, (await stream.take(1))[0]);
  // Rejection sampling keeps every source of the block equally likely, whatever the block size.
  const limit = Math.floor(WORD_LIMIT / size) * size;
  const indices = [];
  const seen = new Set();
  while (indices.length < degree) {
    for (const word of await stream.take(degree - indices.length)) {
      if (word >= limit) continue;
      const index = first + (word % size);
      if (seen.has(index)) continue;
      seen.add(index);
      indices.push(index);
    }
  }
  return { block, indices: Uint16Array.from(indices) };
}

function xorInto(target, source) {
  for (let i = 0; i < target.length; i += 1) target[i] ^= source[i];
}

function isZero(bytes) {
  for (let i = 0; i < bytes.length; i += 1) if (bytes[i] !== 0) return false;
  return true;
}

/** Whether the a-th bit of a mask is set. */
function hasBit(mask, a) {
  return (mask[a >>> 5] & (1 << (a & 31))) !== 0;
}

/** The decoder was given something no sender of this transfer would show. It is for the session to deal with. */
export class DecoderError extends Error {
  constructor(code) {
    super(code);
    this.name = 'DecoderError';
    this.code = code;
  }
}

/**
 * One block: its source symbols, the repair rows still waiting, and the
 * symbols carried through as unknowns (see inactivate).
 *
 * A source's value is unknown (null), a concrete byte array, or symbolic,
 * { mask, payload }: payload XOR the carried symbols its mask names. Carried
 * symbols are numbered in the order they were carried. A symbolic value is
 * one the block counts as known without holding: the decoder goes on from it,
 * and the carried symbols are solved once every one of them has an equation.
 */
export class BlockDecoder {
  constructor({ first, size, payloadBytes }) {
    this.first = first;
    this.size = size;
    this.payloadBytes = payloadBytes;
    this.val = new Array(size).fill(null);
    /** Which sources arrived as frames of their own, and stay whatever the decoder works out. */
    this.direct = new Uint8Array(size);
    this.known = 0;
    this.rows = [];
    this.queue = [];
    /** [index, payload] of every source worked out since the last takeSolved(), concrete ones only. */
    this.solved = [];
    this.carried = 0;
    /** How many symbols were carried in all, resets included: a measure of the work this has been. */
    this.carriedTotal = 0;
    this.words = 1;
    /** Equations reduced to one pivot each, keyed by the carried symbol they determine: { mask, payload }. */
    this.pivots = new Map();
    this.done = false;
    this.resetCount = 0;
  }

  /** How many sources the block still waits for. */
  get missing() {
    return this.size - this.known;
  }

  /** Whether the source at `local` is there as a value: arrived as a frame, or worked out and solved. Not so for one merely carried or worked out as an unknown. */
  has(local) {
    return this.val[local] instanceof Uint8Array;
  }

  /**
   * A source symbol as it arrived, `local` counted from the block's first.
   * The decoder takes the payload over. One that arrives for a symbol it had
   * only worked out as an unknown is worth more than its face: what it worked
   * out and what arrived have to agree, and that is an equation.
   */
  addSource(local, payload) {
    if (this.done) return;
    const v = this.val[local];
    if (v instanceof Uint8Array) return; // already there, as a frame of its own
    if (v !== null) {
      const equation = v.payload;
      xorInto(equation, payload);
      this.pushEquation(v.mask, equation);
    } else {
      this.known += 1;
    }
    this.val[local] = payload;
    this.direct[local] = 1;
    this.queue.push(local);
    this.drain();
  }

  /** A repair symbol covering the block's sources `locals`, with its payload; the decoder takes it over. */
  addRepair(locals, payload) {
    if (this.done) return;
    const row = { ids: [...locals], mask: null, payload };
    this.absorb(row);
    this.file(row);
    this.drain();
  }

  /** Every source the block has worked out since the last call: [index, payload]. */
  takeSolved() {
    const out = this.solved;
    this.solved = [];
    return out;
  }

  /** Zeroes what the block holds that the session does not also hold as a chunk. */
  _wipeWorked() {
    for (let local = 0; local < this.size; local += 1) {
      const v = this.val[local];
      if (v !== null && !this.direct[local]) {
        this._wipe(v);
        this.val[local] = null;
      }
    }
    for (const row of this.rows) this._wipe(row);
    for (const pivot of this.pivots.values()) this._wipe(pivot);
    this.rows = [];
    this.pivots.clear();
    this.queue = [];
    this.solved = [];
  }

  _wipe(holder) {
    if (holder instanceof Uint8Array) holder.fill(0);
    else {
      holder.payload.fill(0);
      if (holder.mask) holder.mask.fill(0);
    }
  }

  /** Forgets everything worked out. The frames that arrived stay, for a block whose work added up to nothing. */
  reset() {
    this.resetCount += 1;
    this._wipeWorked();
    this.carried = 0;
    this.words = 1;
    this.known = 0;
    for (let local = 0; local < this.size; local += 1) this.known += this.direct[local];
    this.done = false;
  }

  /** Zeroes everything the block holds that the session does not keep as a chunk. */
  dispose() {
    this._wipeWorked();
    this.carried = 0;
  }

  /** Takes every already known source out of a row. */
  absorb(row) {
    const waiting = [];
    for (const local of row.ids) {
      const v = this.val[local];
      if (v === null) {
        waiting.push(local);
        continue;
      }
      xorInto(row.payload, v instanceof Uint8Array ? v : v.payload);
      if (!(v instanceof Uint8Array) && v.mask) {
        row.mask ??= new Uint32Array(this.words);
        for (let w = 0; w < this.words; w += 1) row.mask[w] ^= v.mask[w];
      }
    }
    row.ids = waiting;
  }

  /** Files a reduced row: an equation, a solved source, or one still waiting. */
  file(row) {
    if (row.ids.length === 0) {
      if (row.mask) this.pushEquation(row.mask, row.payload);
      else if (!isZero(row.payload)) throw new DecoderError('inconsistent-stream');
    } else if (row.ids.length === 1) {
      const local = row.ids[0];
      // With a mask the solution still names carried symbols: it is not concrete until finish().
      this.val[local] = row.mask ? { mask: row.mask, payload: row.payload } : row.payload;
      this.known += 1;
      if (!row.mask) this.solved.push([this.first + local, row.payload]);
      this.queue.push(local);
    } else this.rows.push(row);
  }

  /**
   * Reduces an equation against the pivots there are; what is left becomes a
   * pivot itself, at the lowest carried symbol it names. A pivot has no bit
   * below its own, so one pass in rising order clears the whole shared part.
   */
  pushEquation(mask, payload) {
    for (let a = 0; a < this.carried; a += 1) {
      if (!hasBit(mask, a)) continue;
      const pivot = this.pivots.get(a);
      if (!pivot) continue;
      for (let w = 0; w < this.words; w += 1) mask[w] ^= pivot.mask[w];
      xorInto(payload, pivot.payload);
    }
    let lowest = -1;
    for (let a = 0; a < this.carried && lowest < 0; a += 1) if (hasBit(mask, a)) lowest = a;
    if (lowest < 0) {
      if (!isZero(payload)) throw new DecoderError('inconsistent-equations');
      return; // says nothing new
    }
    this.pivots.set(lowest, { mask, payload });
  }

  drain() {
    for (;;) {
      while (this.queue.length > 0) {
        const local = this.queue.pop();
        const keep = [];
        for (const row of this.rows) {
          if (!row.ids.includes(local)) {
            keep.push(row);
            continue;
          }
          this.absorb(row);
          if (row.ids.length >= 2) keep.push(row);
          else this.file(row);
        }
        this.rows = keep;
      }
      if (this.known >= this.size || this.rows.length === 0 || this.carried >= this.size) break;
      this.inactivate();
    }
    this.finish();
  }

  /**
   * Stuck, with rows waiting and nothing left to solve one of them: one more
   * source is carried through as unknown, as if it were known. It costs an
   * equation later, which is cheaper than a frame is now.
   */
  inactivate() {
    let best = this.rows[0];
    for (const row of this.rows) if (row.ids.length < best.ids.length) best = row;
    const local = best.ids[0];
    if (this.carried === this.words * 32) this.widen();
    const mask = new Uint32Array(this.words);
    mask[this.carried >>> 5] = 1 << (this.carried & 31);
    this.val[local] = { mask, payload: new Uint8Array(this.payloadBytes) };
    this.carried += 1;
    this.carriedTotal += 1;
    this.known += 1;
    this.queue.push(local);
  }

  /** One more word for every mask in play. */
  widen() {
    const words = this.words + 1;
    const grow = (mask) => {
      const wider = new Uint32Array(words);
      wider.set(mask);
      return wider;
    };
    for (const row of this.rows) if (row.mask) row.mask = grow(row.mask);
    for (const v of this.val) if (v && !(v instanceof Uint8Array) && v.mask) v.mask = grow(v.mask);
    for (const pivot of this.pivots.values()) pivot.mask = grow(pivot.mask);
    this.words = words;
  }

  /**
   * Once every source is known and every carried symbol has its equation,
   * the carried symbols are solved and every symbolic value made concrete.
   */
  finish() {
    if (this.done || this.known < this.size || this.carried > this.pivots.size) return;
    if (this.carried > 0) {
      const x = new Array(this.carried);
      // A pivot names no carried symbol below its own, so they solve from the last back.
      for (let a = this.carried - 1; a >= 0; a -= 1) {
        const pivot = this.pivots.get(a);
        const out = pivot.payload.slice();
        for (let b = a + 1; b < this.carried; b += 1) if (hasBit(pivot.mask, b)) xorInto(out, x[b]);
        x[a] = out;
      }
      for (let local = 0; local < this.size; local += 1) {
        const v = this.val[local];
        if (v instanceof Uint8Array) continue;
        const out = v.payload.slice();
        for (let a = 0; a < this.carried; a += 1) if (hasBit(v.mask, a)) xorInto(out, x[a]);
        this._wipe(v);
        this.val[local] = out;
        this.solved.push([this.first + local, out]);
      }
      for (const pivot of this.pivots.values()) this._wipe(pivot);
      for (const a of x) a.fill(0);
    }
    this.pivots.clear();
    this.carried = 0;
    this.done = true;
  }
}

/**
 * The repair decoder of one transfer: one block decoder per block, fed with
 * every symbol as it arrives and is authenticated.
 */
export class FountainDecoder {
  /**
   * @param {{ K: number, payloadBytes: number }} fields `payloadBytes` is the length of one symbol's payload, the same for every symbol of a transfer
   */
  constructor({ K, payloadBytes }) {
    blockCount(K); // refuses anything but a count of source symbols
    this.K = K;
    if (!Number.isSafeInteger(payloadBytes) || payloadBytes < 1) throw new RangeError('bad payload length');
    this.payloadBytes = payloadBytes;
    this.blocks = [];
    for (let b = 0; b < blockCount(K); b += 1) {
      const { first, size } = blockRange(K, b);
      this.blocks.push(new BlockDecoder({ first, size, payloadBytes }));
    }
  }

  /** Whether every source symbol is there. */
  get complete() {
    return this.blocks.every((block) => block.done);
  }

  /** How many source symbols are still missing. */
  get missing() {
    return this.blocks.reduce((n, block) => n + block.missing, 0);
  }

  /** The block that source symbol `index` of the transfer belongs to. */
  blockOf(index) {
    return this.blocks[blockOf(this.K, index)];
  }

  /** A source symbol as it arrived, `index` counted from 0 over the transfer. The decoder takes the payload over. */
  addSource(index, payload) {
    if (!Number.isSafeInteger(index) || index < 0 || index >= this.K) throw new RangeError('bad source index');
    if (payload.length !== this.payloadBytes) throw new RangeError('bad payload length');
    const block = this.blockOf(index);
    block.addSource(index - block.first, payload);
  }

  /** Whether a source symbol is there as a value: arrived as a frame of its own, or worked out and solved. */
  has(index) {
    const block = this.blockOf(index);
    return block.has(index - block.first);
  }

  /**
   * A repair symbol as it arrived, with the row it was made from (see repairRow).
   * A repair for a block that is already complete is not needed, and is dropped.
   */
  addRepair(row, payload) {
    if (payload.length !== this.payloadBytes) throw new RangeError('bad payload length');
    const block = this.blocks[row.block];
    if (block.done) return;
    const locals = [];
    for (const index of row.indices) locals.push(index - block.first);
    block.addRepair(locals, payload);
  }

  /** Every source symbol worked out since the last call: [index, payload]. */
  takeSolved() {
    const out = [];
    for (const block of this.blocks) out.push(...block.takeSolved());
    return out;
  }

  /** Forgets everything that was worked out rather than arrived; what arrived as frames of their own stays. */
  reset() {
    for (const block of this.blocks) block.reset();
  }

  /** Zeroes what the decoder holds beyond the frames the session keeps as chunks. */
  dispose() {
    for (const block of this.blocks) block.dispose();
    this.blocks = [];
  }
}
