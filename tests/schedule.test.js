/**
 * The order in which the sending screen shows the symbols of a transfer.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { MAX_REPAIR_NUMBER } from '../web/assets/js/protocol/fountain.js';
import { REPAIRS_PER_SOURCE, symbolAt, symbolNumber } from '../web/assets/js/protocol/schedule.js';

test('the sources come first, each once, in order', () => {
  for (const K of [1, 2, 25, 373, 1025]) {
    for (let position = 0; position < K; position += 1) assert.deepEqual(symbolAt(K, position), { kind: 'source', number: position });
  }
  assert.equal(REPAIRS_PER_SOURCE, 7);
});

test('then seven repair symbols to a source again, the repair numbers never repeating, the sources coming round in order', () => {
  const K = 25;
  const seen = new Map();
  for (let position = K; position < K + 8 * 12; position += 1) {
    const at = symbolAt(K, position);
    const round = Math.floor((position - K) / 8);
    const seat = (position - K) % 8;
    if (seat < 7) {
      assert.deepEqual(at, { kind: 'repair', number: round * 7 + seat }, `position ${position}`);
      assert.equal(seen.has(`repair ${at.number}`), false, 'a repair number is used once');
    } else {
      assert.deepEqual(at, { kind: 'source', number: round % K }, `position ${position}`);
    }
    seen.set(`${at.kind} ${at.number}`, position);
  }
  // In K rounds of eight the sources have all come round once, and 7K repairs were shown.
  const kinds = { source: 0, repair: 0 };
  const sources = new Set();
  for (let position = K; position < K + 8 * K; position += 1) {
    const at = symbolAt(K, position);
    kinds[at.kind] += 1;
    if (at.kind === 'source') sources.add(at.number);
  }
  assert.deepEqual(kinds, { source: K, repair: 7 * K });
  assert.equal(sources.size, K);
});

test('the symbol number is the source index, or the repair number past the sources', () => {
  for (const K of [1, 2, 25]) {
    for (let position = 0; position < 400; position += 1) {
      const at = symbolAt(K, position);
      assert.equal(symbolNumber(K, position), at.kind === 'repair' ? K + at.number : at.number);
    }
  }
  assert.equal(symbolNumber(25, 25 + 7), 0, 'the first source again, as the very frame it was');
  assert.equal(symbolNumber(25, 25), 25 + 0, 'the first repair symbol');
  assert.equal(symbolNumber(25, 25 + 6), 25 + 6);
  assert.equal(symbolNumber(25, 25 + 8), 25 + 7, 'and the repairs go on from where they left off');
  // Far on, the repair numbers are still whole numbers under the limit the sender keeps to.
  const far = symbolAt(25, 25 + 8 * Math.floor((MAX_REPAIR_NUMBER - 100) / 7));
  assert.equal(far.kind === 'repair' ? far.number < MAX_REPAIR_NUMBER : true, true);
});

test('a transfer of one symbol has nothing to repair, and the smallest ones make sense too', () => {
  assert.deepEqual(symbolAt(1, 0), { kind: 'source', number: 0 });
  assert.deepEqual(symbolAt(1, 1), { kind: 'repair', number: 0 });
  assert.deepEqual(symbolAt(1, 8), { kind: 'source', number: 0 });
  assert.deepEqual(symbolAt(2, 2), { kind: 'repair', number: 0 });
  assert.deepEqual(symbolAt(2, 9), { kind: 'source', number: 0 });
  assert.deepEqual(symbolAt(2, 17), { kind: 'source', number: 1 });
});

test('nothing but whole numbers of symbols and positions', () => {
  for (const bad of [0, -1, 1.5, NaN]) assert.throws(() => symbolAt(bad, 0), RangeError, String(bad));
  for (const bad of [-1, 1.5, NaN]) assert.throws(() => symbolAt(25, bad), RangeError, String(bad));
});
