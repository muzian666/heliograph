/**
 * The repair coding of protocol version 3: blocks, the degree distribution,
 * the rows a repair symbol is made from, and the decoder that rebuilds a
 * transfer from whatever arrived.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  BLOCK_SYMBOLS,
  MAX_DEGREE,
  MAX_REPAIR_NUMBER,
  BlockDecoder,
  DecoderError,
  FountainDecoder,
  blockCount,
  blockOf,
  blockRange,
  degreeWeights,
  drawDegree,
  repairBlock,
  repairRow,
} from '../web/assets/js/protocol/fountain.js';
import { symbolAt } from '../web/assets/js/protocol/schedule.js';
import { hexToBytes, randomBytes } from '../web/assets/js/util/bytes.js';

/** Deterministic pseudo-random numbers, so that a failing run can be reproduced. */
function prng(seed) {
  let x = seed >>> 0;
  return () => {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    return (x >>> 0) / 4294967296;
  };
}

const SALT = hexToBytes('000102030405060708090a0b0c0d0e0f');

test('the symbols are cut into blocks of at most 1024, as equal as they can be, each symbol in exactly one', () => {
  for (const K of [1, 2, 3, 25, 1023, 1024, 1025, 2047, 2048, 2049, 3000, 6317, 65535]) {
    const count = blockCount(K);
    assert.equal(count, Math.ceil(K / BLOCK_SYMBOLS), `K=${K}`);
    let covered = 0;
    const sizes = new Set();
    for (let b = 0; b < count; b += 1) {
      const { first, size } = blockRange(K, b);
      assert.equal(first, covered, `K=${K}, block ${b} begins where the last ended`);
      assert.ok(size >= 1 && size <= BLOCK_SYMBOLS, `K=${K}, block ${b} has ${size}`);
      sizes.add(size);
      for (let i = first; i < first + size; i += 1) assert.equal(blockOf(K, i), b, `K=${K}: symbol ${i}`);
      covered += size;
    }
    assert.equal(covered, K, `K=${K}: every symbol in a block`);
    assert.ok(Math.max(...sizes) - Math.min(...sizes) <= 1, `K=${K}: blocks differ by at most one`);
  }
  assert.deepEqual(blockRange(1025, 0), { first: 0, size: 513 });
  assert.deepEqual(blockRange(1025, 1), { first: 513, size: 512 });
  assert.deepEqual(blockRange(25, 0), { first: 0, size: 25 });
  for (const bad of [0, -1, 1.5, 65536, NaN]) assert.throws(() => blockCount(bad), RangeError, String(bad));
  assert.throws(() => blockRange(25, 1), RangeError);
  assert.throws(() => blockRange(25, -1), RangeError);
  assert.throws(() => blockOf(25, 25), RangeError);
});

test('repair symbols go round robin over the blocks, and are numbered no further than the sender goes', () => {
  for (const K of [1, 25, 1025, 3000, 65535]) {
    const count = blockCount(K);
    for (let j = 0; j < count * 3 + 2; j += 1) assert.equal(repairBlock(K, j), j % count, `K=${K}, repair ${j}`);
  }
  assert.equal(repairBlock(3000, MAX_REPAIR_NUMBER - 1), (MAX_REPAIR_NUMBER - 1) % blockCount(3000));
  for (const bad of [-1, MAX_REPAIR_NUMBER, 1.5, NaN]) assert.throws(() => repairBlock(25, bad), RangeError, String(bad));
});

test('the degree distribution is whole numbers only, the same from any implementation', () => {
  // The weight of degree d is ⌊2²⁰ / d⌋, up to half the block and never beyond 1024.
  const expectedTotal = (size) => {
    const top = Math.max(1, Math.min(Math.floor(size / 2), MAX_DEGREE));
    let total = 0;
    for (let d = 1; d <= top; d += 1) total += Math.floor((1 << 20) / d);
    return total;
  };
  for (const size of [1, 2, 3, 4, 25, 372, 1024, 2048]) {
    const { cumulative, total } = degreeWeights(size);
    const top = Math.max(1, Math.min(Math.floor(size / 2), MAX_DEGREE));
    assert.equal(cumulative.length, top, `block of ${size}`);
    assert.equal(total, expectedTotal(size));
    assert.equal(cumulative[top - 1], total);
    for (let d = 1; d < top; d += 1) assert.ok(cumulative[d] > cumulative[d - 1], 'every degree has some weight');
    assert.equal(drawDegree(size, 0), 1, 'the first word draws the smallest degree');
    assert.equal(drawDegree(size, 0xffffffff), top, 'the last word draws the largest');
    // Rising words draw rising degrees, and the weights are honoured to within the word's grain.
    let last = 0;
    for (let w = 0; w < 0xffffffff; w += 0x01010101) {
      const d = drawDegree(size, w);
      assert.ok(d >= last, `block of ${size}: word ${w}`);
      last = d;
    }
  }
  // Pinned: the total weight for a block of 25 (degrees 1 to 12).
  assert.equal(degreeWeights(25).total, 3253949);
  assert.equal(degreeWeights(1).total, 1 << 20);
  for (const bad of [0, -1, 1.5, NaN]) assert.throws(() => degreeWeights(bad), RangeError, String(bad));
});

test('a repair row is fixed by the salt, the symbol count and its number', async () => {
  for (const [K, j] of [[25, 0], [25, 7], [372, 100], [1025, 3], [6317, 2000]]) {
    const a = await repairRow(SALT, K, j);
    const b = await repairRow(SALT, K, j);
    assert.deepEqual([...a.indices], [...b.indices], `K=${K}, repair ${j}: the same every time`);
    assert.equal(a.block, repairBlock(K, j));
    const { first, size } = blockRange(K, a.block);
    const top = Math.max(1, Math.min(Math.floor(size / 2), MAX_DEGREE));
    assert.ok(a.indices.length >= 1 && a.indices.length <= top, `K=${K}, repair ${j}: degree ${a.indices.length}`);
    assert.equal(new Set(a.indices).size, a.indices.length, 'each source once');
    for (const index of a.indices) assert.ok(index >= first && index < first + size, 'and all from its own block');
    assert.ok(a.indices instanceof Uint16Array);
  }
  // Another salt, another row.
  const elsewhere = await repairRow(hexToBytes('ff'.repeat(16)), 25, 0);
  assert.notDeepEqual([...elsewhere.indices], [...(await repairRow(SALT, 25, 0)).indices]);
  // Pinned: the rows the specification names, for another implementation to be held to.
  const first = await repairRow(SALT, 25, 0);
  const second = await repairRow(SALT, 25, 1);
  assert.deepEqual([...first.indices], [6]);
  assert.deepEqual([...second.indices], [10, 14, 16, 19, 13, 1, 11, 2]);
  for (const bad of [0, -1, 65536, 1.5, NaN]) await assert.rejects(repairRow(SALT, bad, 0), RangeError, String(bad));
  await assert.rejects(repairRow(SALT, 25, MAX_REPAIR_NUMBER), RangeError);
  await assert.rejects(repairRow(new Uint8Array(4), 25, 0), RangeError, 'the salt is what a frame carries, 16 bytes at the least 8');
});

/** One transfer of K symbols of `payloadBytes`, each shown frame lost with probability `loss`, rebuilt from what arrives. */
async function rebuild({ K, payloadBytes, loss, seed }) {
  const chance = prng(seed);
  const fill = prng(seed ^ 0x9e3779b9);
  const source = [];
  for (let i = 0; i < K; i += 1) {
    const s = new Uint8Array(payloadBytes);
    for (let j = 0; j < payloadBytes; j += 1) s[j] = Math.floor(fill() * 256);
    source.push(s);
  }
  const decoder = new FountainDecoder({ K, payloadBytes });
  let shown = 0;
  let received = 0;
  let repairs = 0;
  const solved = new Map();
  for (let position = 0; !decoder.complete; position += 1) {
    shown += 1;
    assert.ok(shown < 50 * K, 'it ends');
    if (chance() < loss) continue;
    received += 1;
    const at = symbolAt(K, position);
    if (at.kind === 'source') {
      decoder.addSource(at.number, source[at.number].slice());
    } else {
      repairs += 1;
      const row = await repairRow(SALT, K, at.number);
      const payload = new Uint8Array(payloadBytes);
      for (const index of row.indices) for (let j = 0; j < payloadBytes; j += 1) payload[j] ^= source[index][j];
      decoder.addRepair(row, payload);
    }
    for (const [index, payload] of decoder.takeSolved()) {
      assert.equal(payload instanceof Uint8Array, true, 'only concrete values are handed out');
      assert.deepEqual([...payload], [...source[index]], `symbol ${index} as it was, the moment it is handed out`);
      solved.set(index, payload);
    }
  }
  // Everything the decoder holds is the sender's own, and it said so of every symbol.
  for (let i = 0; i < K; i += 1) assert.ok(solved.has(i) || decoder.has(i), `symbol ${i}`);
  for (let i = 0; i < K; i += 1) {
    const block = decoder.blockOf(i);
    assert.deepEqual([...block.val[i - block.first]], [...source[i]]);
  }
  const carried = decoder.blocks.reduce((n, b) => n + b.carriedTotal, 0);
  decoder.dispose();
  return { shown, received, repairs, carried };
}

test('whatever is lost, a few percent more than K symbols rebuild the transfer', async () => {
  // A single block of 372 symbols (1 MiB in the largest frames), at a few bytes a symbol for speed.
  for (const loss of [0, 0.02, 0.1, 0.3, 0.5, 0.9]) {
    const r = await rebuild({ K: 372, payloadBytes: 32, loss, seed: 7919 + Math.round(loss * 1000) });
    assert.ok(r.received <= 1.2 * 372, `loss ${loss}: ${r.received} symbols received for 372`);
    if (loss === 0) {
      assert.equal(r.received, 372, 'nothing lost, nothing more than the sources');
      assert.equal(r.repairs, 0);
    } else {
      assert.ok(r.repairs > 0, `loss ${loss}: repairs were needed and served`);
    }
  }
  // Several blocks: 6317 symbols in seven, the shape of 1 MiB in the default frames.
  for (const loss of [0.1, 0.3, 0.9]) {
    const r = await rebuild({ K: 6317, payloadBytes: 8, loss, seed: 104729 + Math.round(loss * 1000) });
    assert.ok(r.received <= 1.2 * 6317, `loss ${loss}: ${r.received} symbols received for 6317`);
  }
  // Tiny transfers are served too, by repairs or by the sources coming round again.
  const tiny = await rebuild({ K: 25, payloadBytes: 40, loss: 0.3, seed: 3 });
  assert.ok(tiny.received <= 4 * 25, `${tiny.received} symbols for 25`);
});

test('carried symbols are solved exactly, and the work stays with the block', async () => {
  // Half of a block lost: the decoder has to carry symbols through and solve them.
  const K = 512;
  const payloadBytes = 24;
  const fill = prng(42);
  const source = [];
  for (let i = 0; i < K; i += 1) {
    const s = new Uint8Array(payloadBytes);
    for (let j = 0; j < payloadBytes; j += 1) s[j] = Math.floor(fill() * 256);
    source.push(s);
  }
  const chance = prng(4242);
  const decoder = new FountainDecoder({ K, payloadBytes });
  for (let i = 0; i < K; i += 1) if (chance() >= 0.5) decoder.addSource(i, source[i].slice());
  assert.ok(decoder.missing > K * 0.35, 'about half is missing');
  let position = K;
  const solved = new Set();
  while (!decoder.complete) {
    const at = symbolAt(K, position);
    if (at.kind === 'repair') {
      const row = await repairRow(SALT, K, at.number);
      const payload = new Uint8Array(payloadBytes);
      for (const index of row.indices) for (let j = 0; j < payloadBytes; j += 1) payload[j] ^= source[index][j];
      decoder.addRepair(row, payload);
    } else {
      decoder.addSource(at.number, source[at.number].slice());
    }
    position += 1;
    assert.ok(position < 20 * K);
    for (const [index, payload] of decoder.takeSolved()) {
      const block = decoder.blockOf(index);
      assert.equal(block.direct[index - block.first], 0, 'only what was worked out is handed out');
      assert.deepEqual([...payload], [...source[index]]);
      solved.add(index);
    }
  }
  assert.equal(decoder.blocks.length, 1);
  assert.ok(decoder.blocks[0].carriedTotal > 0, 'symbols were carried through as unknowns');
  assert.ok(solved.size > 100, `${solved.size} symbols worked out`);
  // A block that is done wants nothing more.
  const row = await repairRow(SALT, K, 0);
  decoder.addRepair(row, new Uint8Array(payloadBytes));
  assert.deepEqual(decoder.takeSolved(), []);
  decoder.dispose();
});

test('what arrives as a frame stays when the work is thrown away; dispose zeroes the rest', async () => {
  const K = 6;
  const payloadBytes = 12;
  const source = [];
  for (let i = 0; i < K; i += 1) {
    const s = new Uint8Array(payloadBytes);
    s.fill(i + 1);
    source.push(s);
  }
  const decoder = new FountainDecoder({ K, payloadBytes });
  const kept = [source[0].slice(), source[1].slice(), source[2].slice()];
  decoder.addSource(0, kept[0]);
  decoder.addSource(1, kept[1]);
  decoder.addSource(2, kept[2]);
  // A repair that covers 3, 4 and 5: with none of them known, all three are carried, and nothing is solved until the block is complete.
  const payload = new Uint8Array(payloadBytes);
  for (const i of [3, 4, 5]) for (let j = 0; j < payloadBytes; j += 1) payload[j] ^= source[i][j];
  decoder.addRepair({ block: 0, indices: Uint16Array.of(3, 4, 5) }, payload);
  assert.equal(decoder.blocks[0].known, K, 'carried symbols count as known to the decoder');
  assert.equal(decoder.complete, false, 'but nothing is solved while they have no equations');
  assert.deepEqual(decoder.takeSolved(), []);
  // The work is thrown away: the three frames stay, and only them.
  decoder.reset();
  assert.equal(decoder.blocks[0].known, 3);
  assert.equal(decoder.blocks[0].carried, 0);
  assert.deepEqual([...kept[0]], [...source[0]], 'a frame of its own is left as it is');
  assert.equal(decoder.has(3), false);
  // A repair that covers 3, 4 and 5 again, but this time the receiver saw 4 and 5.
  const four = source[4].slice();
  decoder.addSource(4, four);
  const again = new Uint8Array(payloadBytes);
  for (const i of [3, 4, 5]) for (let j = 0; j < payloadBytes; j += 1) again[j] ^= source[i][j];
  decoder.addRepair({ block: 0, indices: Uint16Array.of(3, 4, 5) }, again);
  // 5 is not there yet, so 3 and 5 are carried and the block waits for an equation.
  assert.equal(decoder.complete, false);
  const five = source[5].slice();
  decoder.addSource(5, five);
  const solved = decoder.takeSolved();
  assert.deepEqual(solved.map(([index]) => index), [3], 'the one symbol left was worked out');
  assert.deepEqual([...solved[0][1]], [...source[3]]);
  assert.equal(decoder.complete, true);
  // Disposal zeroes what is the decoder's own, and leaves what the session keeps.
  const worked = solved[0][1];
  decoder.dispose();
  assert.ok(worked.every((byte) => byte === 0), 'the worked-out value is zeroed');
  assert.ok(kept[0].some((byte) => byte !== 0), 'a frame of its own is the session\'s to zero');
});

test('a stream that contradicts itself is refused, not solved', () => {
  const K = 3;
  const decoder = new FountainDecoder({ K, payloadBytes: 4 });
  const one = new Uint8Array([1, 1, 1, 1]);
  decoder.addSource(0, one.slice());
  // Two repairs that each cover only symbol 0, and say different things: at least one is not the sender's.
  const a = one.slice();
  const b = one.slice();
  b[0] ^= 0xff;
  decoder.addRepair({ block: 0, indices: Uint16Array.of(0) }, a);
  assert.throws(() => decoder.addRepair({ block: 0, indices: Uint16Array.of(0) }, b), (e) => e instanceof DecoderError && e.code === 'inconsistent-stream');
});

test('the decoder refuses what is not a symbol of the transfer', () => {
  const decoder = new FountainDecoder({ K: 3000, payloadBytes: 8 });
  assert.equal(decoder.blocks.length, 3);
  assert.throws(() => new FountainDecoder({ K: 0, payloadBytes: 8 }), RangeError);
  assert.throws(() => new FountainDecoder({ K: 65536, payloadBytes: 8 }), RangeError);
  assert.throws(() => new FountainDecoder({ K: 10, payloadBytes: 0 }), RangeError);
  for (const bad of [-1, 3000, 1.5, NaN]) assert.throws(() => decoder.addSource(bad, new Uint8Array(8)), RangeError, String(bad));
  assert.throws(() => decoder.addSource(0, new Uint8Array(7)), RangeError, 'a payload has the one length of the transfer');
  assert.throws(() => decoder.addRepair({ block: 0, indices: Uint16Array.of(0) }, new Uint8Array(9)), RangeError);
  // A repair for a block that is not.
  assert.throws(() => decoder.addRepair({ block: 3, indices: Uint16Array.of(0) }, new Uint8Array(8)), TypeError);
});

test('a block decoder on its own carries what it must, and no further than its size', () => {
  const block = new BlockDecoder({ first: 100, size: 40, payloadBytes: 6 });
  assert.equal(block.missing, 40);
  // Twenty rows of two unknowns each: every symbol of the block is carried or solved before any equation turns up.
  for (let i = 0; i < 20; i += 1) {
    const payload = randomBytes(6);
    block.addRepair([2 * i, 2 * i + 1], payload);
  }
  assert.equal(block.known, 40);
  assert.equal(block.carried, 20, 'one of each pair');
  assert.equal(block.done, false, 'and nothing is determined until an equation says which');
  assert.deepEqual(block.takeSolved(), []);
  const direct = randomBytes(6);
  block.addSource(0, direct);
  assert.equal(block.resetCount, 0);
  block.reset();
  assert.equal(block.resetCount, 1);
  assert.equal(block.known, 1, 'the frame that arrived is all that is left');
});
