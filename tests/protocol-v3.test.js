/**
 * Protocol version 3: source symbols and repair symbols, compression, and
 * the receiver's rules for them. (Versions 1 and 2 are in protocol.test.js,
 * where their frames are still received from.)
 */

import assert from 'node:assert/strict';
import { createCipheriv, createHash } from 'node:crypto';
import { deflateRawSync } from 'node:zlib';
import { test } from 'node:test';

import { HEADER_LEN, KDF_ID, KDF_IDS, TAG_LEN, buildFrame, buildHeader, plainNonceForIndex } from '../web/assets/js/protocol/frame.js';
import { COMPRESSION, SYMBOL_HEADER_LEN, encodeDataSymbol, encodeManifestSymbol, encodeRepairSymbol } from '../web/assets/js/protocol/symbol.js';
import { repairRow } from '../web/assets/js/protocol/fountain.js';
import { symbolAt, symbolNumber } from '../web/assets/js/protocol/schedule.js';
import { ReceiverSession, TRANSFER_STATE } from '../web/assets/js/protocol/receiver.js';
import { SenderSession } from '../web/assets/js/protocol/sender.js';
import { KIND, encodeData } from '../web/assets/js/protocol/message.js';
import { frameCapacity } from '../web/assets/js/qr/capacity.js';
import { base45Decode, base45Encode } from '../web/assets/js/util/base45.js';
import { hexToBytes, randomBytes, utf8Decode, utf8Encode } from '../web/assets/js/util/bytes.js';
import { DEFAULT_SALT, manualSymbols } from './helpers/manual-sender.js';

// Test inputs only; these strings are not credentials for anything.
const PASSPHRASE = 'unit-test pass phrase';
const EVENTS = ['complete', 'progress', 'error', 'passphrase-required', 'passphrase-rejected', 'passphrase-accepted', 'forget', 'notice'];
/** The manifest's fixed bytes, as the symbol layout counts them. */
const MANIFEST_FIXED = 51;

function listen(receiver) {
  const events = [];
  for (const name of EVENTS) receiver.on(name, (payload) => events.push({ name, payload }));
  return {
    events,
    of(name) {
      return events.filter((e) => e.name === name);
    },
    codes(name) {
      return this.of(name).map((e) => e.payload.code);
    },
    item() {
      return this.of('complete')[0]?.payload.item ?? null;
    },
  };
}

/**
 * Shows the sender's sequence to the receiver until the transfer has arrived.
 * A frame is lost when `lost(position)` says so, and not shown at all when
 * `skip(symbol, number, position)` does. Returns what it took.
 */
async function show(session, receiver, { lost = () => false, skip = () => false, from = 0, until = Infinity } = {}) {
  let shown = 0;
  let fed = 0;
  let repairs = 0;
  let item = null;
  const cache = new Map();
  for (let position = from; position < until; position += 1) {
    shown += 1;
    assert.ok(shown < 60 * session.count + 5000, 'the transfer comes to an end');
    if (lost(position)) continue;
    const at = symbolAt(session.count, position);
    const number = symbolNumber(session.count, position);
    if (skip(at, number, position)) continue;
    if (!cache.has(number)) cache.set(number, await session.frameText(number));
    fed += 1;
    if (at.kind === 'repair') repairs += 1;
    item = (await receiver.ingestText(cache.get(number))) ?? item;
    if (item) break;
  }
  return { fed, repairs, item, cache };
}

/** The first repair numbers whose symbol covers exactly one of `missing`: one noise payload each solves, wrongly. */
async function singles(K, missing, count, saltHex = DEFAULT_SALT) {
  const salt = hexToBytes(saltHex);
  const found = [];
  for (let j = 0; found.length < count && j < 4000; j += 1) {
    const row = await repairRow(salt, K, j);
    if (row.indices.filter((index) => missing.includes(index)).length === 1) found.push(j);
  }
  assert.equal(found.length, count, 'repair symbols that cover exactly one missing source');
  return found;
}

test('nothing lost: the sources alone are enough, and no repair symbol is wanted', async () => {
  const bytes = randomBytes(60_000);
  const session = await SenderSession.create({ kind: KIND.FILE, name: 'as-is.bin', bytes, passphrase: PASSPHRASE, version: 20, ecc: 'M' });
  assert.ok(session.count > 20);
  const receiver = new ReceiverSession();
  receiver.setPassphrase(PASSPHRASE);
  const log = listen(receiver);
  const { fed, repairs, item } = await show(session, receiver);
  assert.equal(fed, session.count, 'the sources, each once');
  assert.equal(repairs, 0);
  assert.deepEqual(item.bytes, bytes);
  assert.equal(item.sha256, session.hashHex);
  assert.equal(item.fingerprint, session.checkHex);
  assert.equal(item.name, 'as-is.bin');
  assert.equal(receiver.snapshot()[0].repairFrames, 0);
  assert.deepEqual(log.codes('error'), []);
  session.dispose();
  receiver.dispose();
});

test('a third of the source symbols lost: the repair symbols finish it in about a tenth more frames', async () => {
  // 800 KB in the largest frames: about 285 symbols in one block.
  const bytes = randomBytes(800_000);
  const session = await SenderSession.create({ kind: KIND.FILE, name: 'third.bin', bytes, passphrase: PASSPHRASE, version: 40, ecc: 'L' });
  assert.ok(session.count > 250 && session.count < 320, `${session.count} symbols`);
  const receiver = new ReceiverSession();
  receiver.setPassphrase(PASSPHRASE);
  const log = listen(receiver);
  const progress = [];
  receiver.on('progress', ({ transfer }) => progress.push(transfer));
  const { fed, repairs, item } = await show(session, receiver, { lost: (position) => position % 3 === 1 });
  assert.ok(fed <= 1.25 * session.count, `${fed} frames shown for ${session.count} symbols, a third of the sources lost`);
  assert.ok(repairs > 60, `${repairs} repair symbols served`);
  assert.deepEqual(item.bytes, bytes);
  assert.equal(item.sha256, session.hashHex);
  assert.equal(item.name, 'third.bin');
  assert.deepEqual(log.codes('error'), []);
  assert.equal(log.of('complete').length, 1);
  // The page heard of the repairs, and never saw the count of frames go past the whole.
  assert.ok(progress.some((t) => t.repairFrames > 0));
  assert.ok(progress.every((t) => t.receivedDataFrames <= t.totalDataFrames));
  assert.equal(progress.at(-1).progress, 1);
  // The loop of versions 1 and 2 would have had to come round twice for this: about twice the frames.
  assert.ok(fed < 1.9 * session.count);
  session.dispose();
  receiver.dispose();
});

test('a receiver that saw one frame in ten is rebuilt by repair symbols', async () => {
  const bytes = randomBytes(180_000);
  const session = await SenderSession.create({ kind: KIND.TEXT, bytes, passphrase: PASSPHRASE, version: 20, ecc: 'M' });
  assert.ok(session.count > 250);
  const receiver = new ReceiverSession();
  receiver.setPassphrase(PASSPHRASE);
  const log = listen(receiver);
  const { fed, repairs, item } = await show(session, receiver, { lost: (position) => position % 10 !== 0 });
  assert.ok(fed <= 1.25 * session.count, `${fed} frames received for ${session.count} symbols, nine in ten lost`);
  assert.ok(repairs > session.count * 0.7, `${repairs} repair symbols did most of it`);
  assert.deepEqual(item.bytes, bytes);
  assert.deepEqual(log.codes('error'), []);
  session.dispose();
  receiver.dispose();
});

test('the manifest lost: a repair symbol brings it back', async () => {
  const bytes = randomBytes(30_000);
  const session = await SenderSession.create({ kind: KIND.FILE, name: '回执.pdf', bytes, passphrase: PASSPHRASE, version: 15, ecc: 'M' });
  const receiver = new ReceiverSession();
  receiver.setPassphrase(PASSPHRASE);
  const log = listen(receiver);
  const progress = [];
  receiver.on('progress', ({ transfer }) => progress.push(transfer));
  // The manifest is never shown as a frame; the sources that are shown are stored without it.
  const first = await show(session, receiver, { skip: (at, number) => number === 0, until: session.count });
  assert.equal(first.item, null);
  assert.equal(receiver.snapshot()[0].hasManifest, false);
  assert.equal(receiver.snapshot()[0].kind, null, 'nothing says yet what it is');
  assert.ok(receiver.snapshot()[0].receivedDataFrames > 10, 'the data symbols were kept all the same');
  const { item, repairs } = await show(session, receiver, { from: session.count, skip: (at) => at.kind === 'source' });
  assert.ok(item, 'the repair symbols worked the manifest out');
  assert.equal(item.name, '回执.pdf');
  assert.deepEqual(item.bytes, bytes);
  assert.equal(item.fingerprint, session.checkHex);
  assert.ok(repairs > 0);
  assert.deepEqual(log.codes('error'), []);
  assert.equal(log.of('complete').length, 1);
  assert.ok(progress.some((t) => t.hasManifest), 'and the page heard of it');
  session.dispose();
  receiver.dispose();
});

test('a repair symbol is a frame like any other: one changed bit and it is refused', async () => {
  const bytes = randomBytes(9000);
  const session = await SenderSession.create({ kind: KIND.TEXT, bytes, passphrase: PASSPHRASE, version: 20, ecc: 'M' });
  assert.ok(session.count > 8);
  const receiver = new ReceiverSession();
  receiver.setPassphrase(PASSPHRASE);
  const log = listen(receiver);
  // All but two sources are in.
  await show(session, receiver, { skip: (at, number) => number === 5 || number === 8, until: session.count });
  const before = receiver.snapshot()[0].receivedDataFrames;

  // The first repair symbol, with every byte of its body and its nonce changed in turn.
  const raw = base45Decode(await session.frameText(session.count));
  assert.ok(raw.length > HEADER_LEN + TAG_LEN);
  for (let offset = HEADER_LEN; offset < raw.length; offset += 1) {
    const copy = raw.slice();
    copy[offset] ^= 0x80;
    assert.equal(await receiver.ingestText(base45Encode(copy)), null, `offset ${offset}`);
  }
  for (const offset of [21, 22, 23, 24]) {
    const copy = raw.slice();
    copy[offset] ^= 0x01;
    await receiver.ingestText(base45Encode(copy));
  }
  assert.equal(receiver.snapshot()[0].receivedDataFrames, before, 'nothing of a changed repair reached the decoder');
  assert.equal(receiver.snapshot()[0].repairFrames, 0);
  assert.equal(receiver.snapshot()[0].state, TRANSFER_STATE.ACTIVE);
  assert.deepEqual(log.codes('error'), []);
  assert.equal(log.of('passphrase-rejected').length, 0, 'and the passphrase is not blamed');
  // The genuine repairs finish it.
  const { item } = await show(session, receiver, { from: session.count, skip: (at) => at.kind === 'source' });
  assert.deepEqual(item.bytes, bytes);
  session.dispose();
  receiver.dispose();
});

test('a forged repair symbol in the clear forgets the clear content, says so, and the real frames complete the transfer', async () => {
  // Whoever photographed the codes knows the salt, and the rules a repair symbol is made by are
  // public: a forged one can be shown to a transfer that was not encrypted. It proves nothing, and
  // the clear content of a transfer is owed nothing: it goes, and the transfer starts over.
  const bytes = randomBytes(6000);
  const session = await SenderSession.create({ kind: KIND.TEXT, bytes, version: 20, ecc: 'M', allowUnencrypted: true, saltHex: DEFAULT_SALT });
  assert.ok(session.count > 8);
  const twin = await manualSymbols({ bytes, version: 20, ecc: 'M', kdfId: KDF_IDS.NONE, saltHex: DEFAULT_SALT });
  assert.equal(session.count, twin.K, 'the same transfer, to the byte of its layout');
  assert.equal(await session.frameText(0), twin.frames[0]);
  const receiver = new ReceiverSession();
  const log = listen(receiver);
  const missing = [2, 4, 6];
  await show(session, receiver, { skip: (at, number) => missing.includes(number), until: session.count });
  const before = receiver.snapshot()[0].receivedDataFrames;
  assert.equal(before, session.count - 1 - missing.length);

  // A repair symbol whose payload is whoever's, covering one of the missing sources: what the decoder
  // works out from it is no symbol of the transfer.
  const [single] = await singles(twin.K, missing, 1);
  const noise = await twin.seal(twin.K + single, encodeRepairSymbol({ K: twin.K, repairNumber: single, payload: randomBytes(twin.capacity.symbolBytes) }));
  assert.equal(await receiver.ingestText(noise), null);
  assert.deepEqual(log.codes('notice'), ['clear-reset'], 'said once, in its own words');
  const after = receiver.snapshot()[0];
  assert.equal(after.receivedDataFrames, 0, 'what the clear had was owed nothing, and is gone');
  assert.equal(after.hasManifest, false);
  assert.notEqual(after.state, TRANSFER_STATE.FAILED, 'and the transfer is not failed: it starts over');
  assert.equal(after.repairFrames, 0);
  assert.deepEqual(log.codes('error'), []);
  // The real frames arrive, and the transfer is received as what it is.
  const { item } = await show(session, receiver);
  assert.deepEqual(item.bytes, bytes);
  assert.equal(item.encrypted, false);
  assert.equal(item.fingerprint, session.checkHex);
  assert.deepEqual(log.codes('error'), []);
  session.dispose();
  receiver.dispose();
});

test('authenticated repairs that come to nothing: the work is thrown away, the frames stay, and the right repairs finish it', async () => {
  // Two ends that disagree on the repair rules would do this to each other: every frame authentic,
  // and what the decoder works out no symbol of the transfer. The frames that arrived are the
  // sender's, so they stay; the work is forgotten, and the page is told.
  const bytes = randomBytes(9000);
  const session = await SenderSession.create({ kind: KIND.TEXT, bytes, passphrase: PASSPHRASE, version: 15, ecc: 'M', saltHex: DEFAULT_SALT });
  assert.ok(session.count > 14);
  const twin = await manualSymbols({ bytes, passphrase: PASSPHRASE, version: 15, ecc: 'M', saltHex: DEFAULT_SALT });
  assert.equal(twin.K, session.count);
  const payloadBytes = twin.capacity.symbolBytes;
  const receiver = new ReceiverSession();
  receiver.setPassphrase(PASSPHRASE);
  const log = listen(receiver);
  const missing = [5, 9, 13];
  await show(session, receiver, { skip: (at, number) => missing.includes(number), until: session.count });
  const before = receiver.snapshot()[0].receivedDataFrames;

  // Sealed with the right key, so they pass authentication, and made of nothing.
  for (const j of await singles(twin.K, missing, 3)) {
    const noise = await twin.seal(twin.K + j, encodeRepairSymbol({ K: twin.K, repairNumber: j, payload: randomBytes(payloadBytes) }));
    assert.equal(await receiver.ingestText(noise), null);
    assert.ok(log.codes('notice').every((code) => code === 'repair-discarded'), 'said in its own words, and nothing else');
  }
  assert.equal(log.codes('notice').length, 3);
  assert.deepEqual(log.codes('error'), [], 'a transfer is not failed for it');
  const kept = receiver.snapshot()[0];
  assert.equal(kept.state, TRANSFER_STATE.ACTIVE);
  assert.equal(kept.receivedDataFrames, before, 'the frames that arrived are still there');
  assert.equal(kept.hasManifest, true, 'the manifest among them');
  assert.equal(kept.repairFrames, 3, 'and the repairs were taken in, for all they were worth');

  // The repairs of a sender that agrees, made here by the sender's own rules from the source payloads.
  for (let j = 0; !log.item() && j < 300; j += 1) {
    const row = await repairRow(twin.salt, twin.K, j);
    const payload = new Uint8Array(payloadBytes);
    for (const index of row.indices) {
      const source = session.sourcePayload(index);
      for (let i = 0; i < source.length; i += 1) payload[i] ^= source[i];
    }
    await receiver.ingestText(await twin.seal(twin.K + j, encodeRepairSymbol({ K: twin.K, repairNumber: j, payload })));
  }
  const item = log.item();
  assert.ok(item, 'completed');
  assert.deepEqual(item.bytes, bytes);
  assert.equal(item.encrypted, true);
  assert.equal(item.fingerprint, session.checkHex);
  session.dispose();
  receiver.dispose();
});

test('a forged frame in the clear that does not hold together leaves the transfer exactly as it was, even before its first real frame', async () => {
  // Found under load on 2026-12-29: a frame is read before anything is checked, and what it says of
  // the transfer (how many symbols, of which version, a decoder for them) must not be written down
  // until it has held together, or the next real frame is held against a forged word and refused.
  const bytes = randomBytes(9000);
  const session = await SenderSession.create({ kind: KIND.TEXT, bytes, passphrase: PASSPHRASE, version: 15, ecc: 'M', saltHex: DEFAULT_SALT });
  assert.ok(session.count > 6);
  const forgedIn = await manualSymbols({ bytes, version: 15, ecc: 'M', kdfId: KDF_IDS.NONE, saltHex: DEFAULT_SALT });
  const receiver = new ReceiverSession();
  receiver.setPassphrase(PASSPHRASE);
  const log = listen(receiver);
  const room = forgedIn.capacity.plaintextBytes;

  // A repair symbol no sender of this version would show: its number is past the end.
  const pastEnd = forgedIn.seal(0xffffffff, encodeRepairSymbol({ K: session.count, repairNumber: 0xffffffff - session.count, payload: randomBytes(room - SYMBOL_HEADER_LEN) }));
  assert.equal(await receiver.ingestText(await pastEnd), null);
  // A manifest claiming more than the receiver will hold.
  const huge = await forgedIn.seal(
    0,
    encodeManifestSymbol({ K: session.count, kind: KIND.TEXT, compression: COMPRESSION.NONE, nameBytes: new Uint8Array(0), size: 0xffffffff, storedSize: 0xffffffff, hash: randomBytes(32), lead: new Uint8Array(8), plaintextLength: room }),
  );
  assert.equal(await receiver.ingestText(huge), null);
  assert.deepEqual(log.codes('notice'), ['malformed-frame', 'malformed-frame']);
  assert.deepEqual(log.codes('error'), []);
  const [only] = receiver.snapshot();
  assert.equal(only.state, TRANSFER_STATE.AWAITING);
  assert.equal(only.receivedDataFrames, 0);
  assert.equal(only.totalDataFrames, null, 'nothing says yet how many symbols the transfer has');
  const transfer = [...receiver._transfers.values()][0];
  assert.equal(transfer.count, 0, 'not a word of the forged frames was taken down');
  assert.equal(transfer.decoder, null, 'and no decoder was made for them');
  assert.equal(transfer.manifest, null);

  // A data symbol that holds together is read for the moment, as it always was: the transfer was
  // in the clear and owed nothing. It says the transfer has one symbol more than it has.
  const stray = await forgedIn.seal(1, encodeDataSymbol({ K: session.count + 1, index: 1, chunk: randomBytes(50), plaintextLength: room }));
  assert.equal(await receiver.ingestText(stray), null);
  assert.equal(receiver.snapshot()[0].receivedDataFrames, 1);
  assert.equal(transfer.count, session.count + 1);
  assert.ok(transfer.decoder, 'with a decoder to match, for the moment');

  // The real frames take the transfer over and are received as if none of that had been shown.
  const { item } = await show(session, receiver);
  assert.deepEqual(item.bytes, bytes);
  assert.equal(item.encrypted, true);
  assert.equal(receiver.snapshot()[0].totalDataFrames, session.count - 1);
  assert.deepEqual(log.codes('error'), []);
  session.dispose();
  receiver.dispose();
});

test('the manifest shown again while the transfer is being put together changes nothing', async () => {
  // Found under load on 2026-12-29: a second copy of the manifest that finishes opening while the
  // first is being assembled (the chunks already let go) used to start a second assembly, find the
  // chunks gone, and fail a transfer that was in fact complete.
  const bytes = randomBytes(2500);
  const session = await SenderSession.create({ kind: KIND.TEXT, bytes, passphrase: PASSPHRASE, version: 20, ecc: 'M' });
  assert.ok(session.count > 2);
  const receiver = new ReceiverSession();
  receiver.setPassphrase(PASSPHRASE);
  const log = listen(receiver);
  const text = await session.frameText(0);
  // Every other symbol first, so that the manifest is the frame that completes the transfer.
  for (let number = 1; number < session.count; number += 1) await receiver.ingestText(await session.frameText(number));
  // The manifest read twice in a row, as a camera does: the first read puts the transfer together,
  // the second finishes opening while the first is still hashing the content.
  const pair = await Promise.all([receiver.ingestText(text), receiver.ingestText(text)]);
  const items = pair.filter(Boolean);
  // And read again once it is over.
  for (let again = 0; again < 3; again += 1) assert.equal(await receiver.ingestText(text), null);
  assert.equal(items.length, 1, 'delivered once');
  assert.deepEqual(items[0].bytes, bytes);
  assert.equal(log.of('complete').length, 1);
  assert.deepEqual(log.codes('error'), [], 'and never failed for being assembled twice');
  assert.equal(receiver.snapshot()[0].state, TRANSFER_STATE.COMPLETE);
  assert.equal(receiver.snapshot()[0].error, null);
  session.dispose();
  receiver.dispose();
});

test('every symbol says how many there are: one that disagrees voids the transfer, or is dropped in the clear', async () => {
  const bytes = randomBytes(3000);
  // Authenticated: a symbol of the same key that claims another count voids the transfer.
  {
    const twin = await manualSymbols({ bytes, passphrase: PASSPHRASE, version: 15, ecc: 'M' });
    const receiver = new ReceiverSession();
    receiver.setPassphrase(PASSPHRASE);
    const log = listen(receiver);
    assert.equal(await receiver.ingestText(twin.frames[0]), null);
    const stray = await twin.seal(1, encodeDataSymbol({ K: twin.K + 1, index: 1, chunk: randomBytes(50), plaintextLength: twin.capacity.plaintextBytes }));
    assert.equal(await receiver.ingestText(stray), null);
    assert.deepEqual(log.codes('error'), ['inconsistent']);
    assert.equal(receiver.snapshot()[0].state, TRANSFER_STATE.FAILED);
    receiver.dispose();
  }
  // In the clear: the same frame is dropped, and the transfer is left as it was.
  {
    const twin = await manualSymbols({ bytes, version: 15, ecc: 'M', kdfId: KDF_IDS.NONE });
    const receiver = new ReceiverSession();
    const log = listen(receiver);
    assert.equal(await receiver.ingestText(twin.frames[0]), null);
    const stray = await twin.seal(1, encodeDataSymbol({ K: twin.K + 1, index: 1, chunk: randomBytes(50), plaintextLength: twin.capacity.plaintextBytes }));
    assert.equal(await receiver.ingestText(stray), null);
    assert.deepEqual(log.codes('notice'), ['malformed-frame']);
    assert.deepEqual(log.codes('error'), []);
    assert.notEqual(receiver.snapshot()[0].state, TRANSFER_STATE.FAILED);
    for (const frame of twin.frames) await receiver.ingestText(frame);
    assert.equal(log.of('complete').length, 1);
    receiver.dispose();
  }
});

test('a frame of another protocol version is not read into a transfer, whoever shows it', async () => {
  // A transfer in the clear under way, and a frame of version 2 shown under its salt. Read as a
  // version 3 symbol it would be a repair symbol of noise, and the clear content would be thrown
  // away for it; by its version byte it is known for what it is, and dropped.
  const bytes = randomBytes(3000);
  const session = await SenderSession.create({ kind: KIND.TEXT, bytes, version: 15, ecc: 'M', allowUnencrypted: true, saltHex: DEFAULT_SALT });
  const twin = await manualSymbols({ bytes, version: 15, ecc: 'M', kdfId: KDF_IDS.NONE, saltHex: DEFAULT_SALT });
  const capacity = twin.capacity;
  const receiver = new ReceiverSession();
  const log = listen(receiver);
  await receiver.ingestText(twin.frames[0]);
  await receiver.ingestText(twin.frames[1]);
  const before = receiver.snapshot()[0].receivedDataFrames;
  const old = base45Encode(
    buildFrame(buildHeader(twin.salt, plainNonceForIndex(1), KDF_IDS.NONE, 0x02), encodeData({ index: 1, count: twin.K, chunk: randomBytes(100), plaintextLength: capacity.plaintextBytes }), capacity.frameBytes),
  );
  assert.equal(await receiver.ingestText(old), null);
  assert.deepEqual(log.codes('notice'), ['malformed-frame']);
  assert.equal(receiver.snapshot()[0].receivedDataFrames, before, 'the clear content is left as it was');
  assert.equal(receiver.snapshot()[0].repairFrames, 0);
  // An authenticated frame of another version cannot be made without the passphrase, and a sender
  // on this version makes none; one that did would void the transfer as a frame that does not belong.
  const { item } = await show(session, receiver);
  assert.deepEqual(item.bytes, bytes);
  assert.equal(item.encrypted, false);
  assert.deepEqual(log.codes('error'), []);
  session.dispose();
  receiver.dispose();
});

test('a compressed transfer arrives whole, the manifest says how it travelled, and the check code is the content\'s', async () => {
  const text = '收款地址: bc1qxy2gdyedcjh09qwe\n金额: 0.042 BTC\n'.repeat(4000);
  const bytes = utf8Encode(text);
  const plain = await SenderSession.create({ kind: KIND.TEXT, bytes, passphrase: PASSPHRASE, version: 20, ecc: 'M' });
  const packed = await SenderSession.create({ kind: KIND.TEXT, bytes, passphrase: PASSPHRASE, version: 20, ecc: 'M', compress: true });
  assert.equal(packed.compressed, true);
  assert.equal(packed.size, bytes.length);
  assert.ok(packed.storedSize < bytes.length / 8, `${packed.storedSize} bytes carried of ${bytes.length}`);
  assert.ok(packed.count < plain.count / 8, `${packed.count} symbols against ${plain.count}`);
  // What a person compares is what the transfer is, however it travelled.
  assert.equal(packed.checkHex, plain.checkHex);
  assert.equal(packed.hashHex, plain.hashHex);
  // The compression is inside the seal: the frames look like any others.
  const raw = base45Decode(await packed.frameText(0));
  assert.equal(raw[3], 0x03);
  assert.equal(raw.length, frameCapacity(20, 'M').frameBytes);

  const receiver = new ReceiverSession();
  receiver.setPassphrase(PASSPHRASE);
  const log = listen(receiver);
  const { fed, item } = await show(packed, receiver, { lost: (position) => position % 4 === 2 });
  assert.ok(fed <= 1.3 * packed.count, `${fed} frames for ${packed.count} symbols`);
  assert.equal(utf8Decode(item.bytes), text);
  assert.equal(item.size, bytes.length);
  assert.equal(item.sha256, plain.hashHex);
  assert.equal(item.fingerprint, plain.checkHex, 'the code on the sending screen is the same one');

  // What is already compressed is sent as it is: a transfer that gained nothing says it travelled plain.
  const noise = await SenderSession.create({ kind: KIND.FILE, name: 'noise.bin', bytes: randomBytes(40_000), passphrase: PASSPHRASE, version: 20, ecc: 'M', compress: true });
  assert.equal(noise.compressed, false);
  assert.equal(noise.storedSize, 40_000);
  // A relay of what arrived keeps the content's hash and check code across the hop.
  const relay = await SenderSession.create({ kind: item.kind, name: item.name, bytes: item.bytes, passphrase: PASSPHRASE, version: 15, ecc: 'H', compress: true });
  assert.equal(relay.hashHex, packed.hashHex);
  assert.equal(relay.checkHex, packed.checkHex);
  assert.deepEqual(log.codes('error'), []);
  for (const s of [plain, packed, noise, relay]) s.dispose();
  receiver.dispose();
});

test('a compressed transfer is never let to expand past the length it declares', async () => {
  const bytes = utf8Encode('账户 8f3a-77c1 余额 0.042\n'.repeat(6000));
  const stored = new Uint8Array(deflateRawSync(Buffer.from(bytes)));
  assert.ok(stored.length < bytes.length / 4);
  // The manifest declares less than the content is: the stream is cut off, and nothing is delivered.
  {
    const { frames } = await manualSymbols({ bytes, passphrase: PASSPHRASE, version: 20, ecc: 'M', compression: COMPRESSION.DEFLATE, stored, declaredSize: 1000 });
    const receiver = new ReceiverSession();
    receiver.setPassphrase(PASSPHRASE);
    const log = listen(receiver);
    for (const frame of frames) await receiver.ingestText(frame);
    assert.deepEqual(log.of('complete'), []);
    assert.deepEqual(log.codes('error'), ['decompress-failed']);
    assert.equal(receiver.snapshot()[0].state, TRANSFER_STATE.FAILED);
    receiver.dispose();
  }
  // More than the content is: what comes out is not the length the manifest names.
  {
    const { frames } = await manualSymbols({ bytes, passphrase: PASSPHRASE, version: 20, ecc: 'M', compression: COMPRESSION.DEFLATE, stored, declaredSize: bytes.length + 1 });
    const receiver = new ReceiverSession();
    receiver.setPassphrase(PASSPHRASE);
    const log = listen(receiver);
    for (const frame of frames) await receiver.ingestText(frame);
    assert.deepEqual(log.of('complete'), []);
    assert.deepEqual(log.codes('error'), ['size-mismatch']);
    receiver.dispose();
  }
  // Truthful: it arrives.
  {
    const { frames, hashHex } = await manualSymbols({ bytes, passphrase: PASSPHRASE, version: 20, ecc: 'M', compression: COMPRESSION.DEFLATE, stored });
    const receiver = new ReceiverSession();
    receiver.setPassphrase(PASSPHRASE);
    const log = listen(receiver);
    for (const frame of frames) await receiver.ingestText(frame);
    assert.equal(log.of('complete').length, 1);
    assert.equal(log.item().sha256, hashHex);
    assert.equal(utf8Decode(log.item().bytes), utf8Decode(bytes));
    receiver.dispose();
  }
});

test('a browser that cannot decompress gives a compressed transfer up, and says why', async () => {
  const bytes = utf8Encode('一段会压缩的文本。'.repeat(2000));
  const session = await SenderSession.create({ kind: KIND.TEXT, bytes, passphrase: PASSPHRASE, version: 20, ecc: 'M', compress: true });
  assert.equal(session.compressed, true);
  const decompression = globalThis.DecompressionStream;
  try {
    globalThis.DecompressionStream = undefined;
    const receiver = new ReceiverSession();
    receiver.setPassphrase(PASSPHRASE);
    const log = listen(receiver);
    // Every symbol arrives and holds together; the transfer fails only when it is put together.
    let item = null;
    for (let number = 0; number < session.count; number += 1) item = (await receiver.ingestText(await session.frameText(number))) ?? item;
    assert.equal(item, null);
    assert.deepEqual(log.codes('error'), ['unsupported-compression']);
    assert.equal(receiver.snapshot()[0].state, TRANSFER_STATE.FAILED);
    assert.equal(log.of('complete').length, 0);
    receiver.dispose();
  } finally {
    globalThis.DecompressionStream = decompression;
  }
  // And a browser that cannot compress sends the content as it is.
  const compression = globalThis.CompressionStream;
  try {
    globalThis.CompressionStream = undefined;
    const plain = await SenderSession.create({ kind: KIND.TEXT, bytes, passphrase: PASSPHRASE, version: 20, ecc: 'M', compress: true });
    assert.equal(plain.compressed, false);
    assert.equal(plain.storedSize, bytes.length);
    plain.dispose();
  } finally {
    globalThis.CompressionStream = compression;
  }
  session.dispose();
});

test('leaving the page zeroes what the repair decoder worked out, and lets the keys go', async () => {
  const bytes = randomBytes(20_000);
  // The salt is fixed so that the test can look up which repair symbols cover exactly one missing source.
  const session = await SenderSession.create({ kind: KIND.TEXT, bytes, passphrase: PASSPHRASE, version: 15, ecc: 'M', saltHex: DEFAULT_SALT });
  const receiver = new ReceiverSession();
  receiver.setPassphrase(PASSPHRASE);
  const log = listen(receiver);
  const missing = [3, 7, 11, 15, 19, 23];
  await show(session, receiver, { skip: (at, number) => missing.includes(number), until: session.count });
  const received = receiver.snapshot()[0].receivedDataFrames;
  // Two repair symbols that each cover exactly one of the missing: each works that one out at once, and
  // the block is nowhere near complete, so the decoder holds what it worked out and work in hand.
  for (const j of await singles(session.count, missing, 2)) {
    await receiver.ingestText(await session.frameText(session.count + j));
  }
  const transfer = [...receiver._transfers.values()][0];
  const solved = [...transfer.chunks.entries()].filter(([index]) => missing.includes(index));
  assert.equal(solved.length, 2, 'two of the missing were worked out from repair symbols');
  assert.ok(solved.every(([, chunk]) => chunk.some((byte) => byte !== 0)));
  assert.ok(transfer.decoder, 'the decoder is there, holding what it worked with');
  assert.ok(receiver.snapshot()[0].repairFrames > 0);
  assert.equal(receiver.pending().length, 1);

  receiver.lock();
  assert.deepEqual(receiver.pending(), []);
  assert.deepEqual(receiver.snapshot(), []);
  assert.ok(solved.every(([, chunk]) => chunk.every((byte) => byte === 0)), 'zeroed, like any chunk');
  assert.equal(transfer.decoder, null, 'and the decoder let go');
  assert.equal(transfer.keys.size, 0);
  assert.equal(log.of('forget').length, 1);
  assert.equal(log.of('complete').length, 0);
  session.dispose();
  receiver.dispose();
});

test('a whole symbol, built from the specification with OpenSSL alone, is accepted', async () => {
  // The vector of the security documentation, rebuilt here step by step from the written rules with
  // nothing of this application but the receiver: the key comes from kdf.test.js.
  const salt = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex');
  const key = Buffer.from('14a6498a6a0a0067a67aa586a81a5f5292dd9e4df45159eaef2d3c286d12ee43', 'hex');
  const content = Buffer.from('interop test vector', 'utf8');
  const contentHash = '893172dfdcad692fac4bece098717fc451d4da2e054b694bc8e64f0c67361336';

  const ivPrefix = createHash('sha256').update(Buffer.concat([Buffer.from('QRT frame iv v1'), salt])).digest().subarray(0, 8);
  const maskCipher = createCipheriv('aes-256-gcm', key, Buffer.concat([Buffer.from(ivPrefix.map((b) => b ^ 0xff)), Buffer.alloc(4)]));
  maskCipher.setAAD(Buffer.from('QRT frame nonce mask v1'));
  maskCipher.final();
  const mask = maskCipher.getAuthTag().readUInt32BE(0);
  const mix32 = (x) => {
    x ^= x >>> 16;
    x = Math.imul(x, 0x21f0aaad);
    x ^= x >>> 15;
    x = Math.imul(x, 0x735a2d97);
    x ^= x >>> 15;
    return x >>> 0;
  };

  /** The manifest symbol of the text, the one source symbol of a transfer of one, padded with zeros. */
  const symbol = (plaintextLength) => {
    const plain = Buffer.alloc(plaintextLength);
    plain.writeUInt32BE(0, 0); // source symbol 0
    plain.writeUInt16BE(1, 4); // of one
    plain[6] = 1; // text
    plain[7] = 0; // not compressed
    plain[8] = 0; // no name
    plain.writeBigUInt64BE(BigInt(content.length), 9);
    plain.writeUInt32BE(content.length, 17); // as many bytes carried as the content is long
    plain[21] = 1; // SHA-256
    plain[22] = 32;
    createHash('sha256').update(content).digest().copy(plain, 23);
    plain.writeUInt16BE(content.length, 55);
    content.copy(plain, 57);
    return plain;
  };

  /** The frame of version 3: magic, version, KDF, salt, the nonce of symbol 0, then the sealed or plain plaintext. */
  const build = (kdfId) => {
    const header = Buffer.concat([Buffer.from([0x51, 0x54, 0x58, 0x03, kdfId]), salt, Buffer.alloc(4)]);
    if (kdfId === KDF_IDS.NONE) return Buffer.concat([header, symbol(207 - HEADER_LEN)]);
    header.writeUInt32BE(mix32(mask), 21);
    const cipher = createCipheriv('aes-256-gcm', key, Buffer.concat([ivPrefix, header.subarray(21)]));
    cipher.setAAD(header);
    return Buffer.concat([header, cipher.update(symbol(207 - HEADER_LEN - TAG_LEN)), cipher.final(), cipher.getAuthTag()]);
  };

  // Pinned: the frame byte for byte, by its checksum, so that another implementation can be held to it.
  const frame = build(KDF_ID);
  assert.equal(frame.length, 207);
  assert.equal(createHash('sha256').update(frame).digest('hex'), '642685af9480437430abd520f36f8541f392eec3112a441eb264d1db0459fbc3');
  // The sender of this page makes the very same frame: with the salt fixed, nothing in it is left to chance.
  const real = await SenderSession.create({ kind: KIND.TEXT, bytes: new Uint8Array(content), passphrase: PASSPHRASE, version: 10, ecc: 'M', saltHex: DEFAULT_SALT });
  assert.equal(real.checkHex, 'f702bd830a60c09dcc29fc6b6631e9d13724114e575af49433269ea55dfe9a23', 'the check code is the one versions 1 and 2 showed as well');
  assert.equal(await real.frameText(0), base45Encode(new Uint8Array(frame)), 'the sender and OpenSSL agree on version 3');
  real.dispose();
  // And the other test sender does too.
  const twin = await manualSymbols({ bytes: new Uint8Array(content), passphrase: PASSPHRASE, version: 10, ecc: 'M' });
  assert.equal(twin.frames[0], base45Encode(new Uint8Array(frame)));

  // The receiver takes it, and asks for the code the sending screen shows.
  const receiver = new ReceiverSession();
  receiver.setPassphrase(PASSPHRASE);
  const log = listen(receiver);
  const item = await receiver.ingestText(base45Encode(new Uint8Array(frame)));
  assert.equal(utf8Decode(item.bytes), 'interop test vector');
  assert.equal(item.sha256, contentHash);
  assert.equal(item.legacyCheck, false);
  assert.equal(item.fingerprint, real.checkHex);
  assert.deepEqual(log.codes('error'), []);
  receiver.dispose();

  // The same content as an unencrypted symbol: nothing to compute, the text is there to read.
  const clear = build(KDF_IDS.NONE);
  assert.equal(createHash('sha256').update(clear).digest('hex'), '365d1b71b979e1638281beb314592a9e3d55d1af70ade7cc68bb7b9a27266a7a');
  assert.equal(clear.subarray(HEADER_LEN + SYMBOL_HEADER_LEN + MANIFEST_FIXED).toString('utf8').replace(/\0+$/, ''), 'interop test vector');
  const open = new ReceiverSession();
  const plainItem = await open.ingestText(base45Encode(new Uint8Array(clear)));
  assert.equal(utf8Decode(plainItem.bytes), 'interop test vector');
  assert.equal(plainItem.encrypted, false);
  assert.equal(plainItem.fingerprint, item.fingerprint);
  open.dispose();
});

test('a symbol cut short, or with nowhere to put a chunk, is refused before anything is stored', async () => {
  const bytes = randomBytes(4000);
  const twin = await manualSymbols({ bytes, version: 20, ecc: 'M', kdfId: KDF_IDS.NONE });
  const receiver = new ReceiverSession();
  const log = listen(receiver);
  // Cut anywhere: the parser takes it as a frame, the symbol does not hold together. (A cut that is
  // not a whole number of Base45 characters is not a frame at all, and is ignored without a word.)
  const whole = twin.frames[0].length;
  assert.equal(whole % 3, 0);
  for (const length of [whole - 42, whole - 3, 132, 129, 96]) {
    await receiver.ingestText(twin.frames[0].slice(0, length));
  }
  // A chunk that would end past the symbol.
  const oversized = base45Decode(await twin.seal(1, encodeDataSymbol({ K: twin.K, index: 1, chunk: new Uint8Array(10), plaintextLength: twin.capacity.plaintextBytes })));
  oversized[HEADER_LEN + SYMBOL_HEADER_LEN] = 0xff;
  oversized[HEADER_LEN + SYMBOL_HEADER_LEN + 1] = 0xff;
  await receiver.ingestText(base45Encode(oversized));
  assert.deepEqual(log.codes('error'), []);
  assert.ok(log.codes('notice').length >= 2, 'each one is reported');
  assert.equal(receiver.snapshot().length, 1, 'one transfer, and it is still waiting');
  assert.equal(receiver.snapshot()[0].receivedDataFrames, 0);
  for (const frame of twin.frames) await receiver.ingestText(frame);
  assert.equal(log.of('complete').length, 1);
  receiver.dispose();
});
