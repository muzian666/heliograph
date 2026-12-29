/**
 * The order in which the sending screen shows the symbols of a transfer
 * (protocol version 3). The channel is one-way, so the sender cannot know
 * when the receiver has everything and simply goes on until it is stopped;
 * what it shows meanwhile decides how soon the receiver is done, and whether
 * it is ever done.
 *
 *   position 0 … K − 1   the K source symbols, each once
 *   then, without end:   seven repair symbols, one source symbol again, seven repairs, one source, …
 *
 * The sources come first because a receiver that loses nothing should get
 * the content in K frames and no more. What follows is nearly all repair
 * symbols, which put right whatever was lost, however much that was: a
 * receiver that missed a third of the sources is done about a tenth of the
 * way past them, and one that saw almost none is done a little after as many
 * repair symbols as there are sources. A receiver that can read only a share
 * of the frames costs its sender that share and nothing more, because
 * nearly every frame it does read is one it can use.
 *
 * One place in eight goes to a source symbol again, the next one in order,
 * so that the sources come round once every eight rounds of repairs. Repair
 * symbols are worked out by the receiver from rules of its own (see
 * fountain.js); were the two ends ever to disagree on those rules, every
 * repair would come to nothing, and the sources coming round is what would
 * still bring the transfer home, nine rounds at a time where versions 1 and 2
 * took one.
 *
 * A source shown again is the very frame it was the first time, so it costs
 * the receiver nothing but a glance: it has either got it already or it takes
 * it now.
 */

/** Repair symbols to a source symbol shown again, after the first pass of the sources. */
export const REPAIRS_PER_SOURCE = 7;

/**
 * The symbol at `position` of the sequence, counted from 0 without end.
 * @param {number} K the number of source symbols
 * @param {number} position
 * @returns {{ kind: 'source' | 'repair', number: number }} `number` is a source index or a repair number
 */
export function symbolAt(K, position) {
  if (!Number.isSafeInteger(K) || K < 1) throw new RangeError('bad symbol count');
  if (!Number.isSafeInteger(position) || position < 0) throw new RangeError('bad position');
  if (position < K) return { kind: 'source', number: position };
  const past = position - K;
  const round = Math.floor(past / (REPAIRS_PER_SOURCE + 1));
  const seat = past % (REPAIRS_PER_SOURCE + 1);
  if (seat < REPAIRS_PER_SOURCE) return { kind: 'repair', number: round * REPAIRS_PER_SOURCE + seat };
  return { kind: 'source', number: round % K };
}

/**
 * The symbol number of the symbol at `position`: what SenderSession.frameText
 * takes, and what the nonce of the frame is made from. A repair symbol's is
 * its repair number past the source symbols.
 * @param {number} K
 * @param {number} position
 */
export function symbolNumber(K, position) {
  const at = symbolAt(K, position);
  return at.kind === 'repair' ? K + at.number : at.number;
}
