/**
 * Compression before encryption, for protocol version 3 (see symbol.js).
 *
 * The browser's own streams do the work: `CompressionStream` and
 * `DecompressionStream` with the raw DEFLATE of RFC 1951, which needs no
 * third-party code and keeps the page's content security policy as it is.
 * Text, configuration, logs and the like shrink several times over; what is
 * already compressed does not, and is then sent as it is.
 *
 *   const stored = await deflateRaw(bytes);          // throws CompressionError when it cannot
 *   const bytes = await inflateRaw(stored, limit);   // never gives back more than `limit` bytes
 *
 * The content is handed to a stream as it is, from its own buffer, never
 * through a copy that nothing could zero afterwards. Two things are bounded on
 * the way in. A stream may claim to expand to far more than the manifest says
 * the content is long, so the decompressed bytes are counted as they come and
 * the stream is cut off the moment they pass the limit: a few kilobytes cannot
 * make the page hold gigabytes. And a browser too old to have the streams
 * cannot undo a compressed transfer; the receiver then says so and gives the
 * transfer up, rather than showing anything.
 */

/** What became of a compression or a decompression; `code` names it for the session. */
export class CompressionError extends Error {
  constructor(code) {
    super(code);
    this.name = 'CompressionError';
    this.code = code;
  }
}

/** Whether this browser can make and undo a compressed transfer. */
export function compressionAvailable() {
  return typeof CompressionStream === 'function' && typeof DecompressionStream === 'function';
}

/** A stream that gives `bytes` once, and ends. */
function ofBytes(bytes) {
  return new ReadableStream({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
}

/** Reads a stream to its end, or cuts it off when it has given more than `limit` bytes. */
async function readUpTo(stream, limit) {
  const reader = stream.getReader();
  const parts = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) {
        // Enough is enough: the stream is cut off here, and what it gave is forgotten.
        await reader.cancel().catch(() => {});
        throw new CompressionError('too-large');
      }
      parts.push(value);
    }
  } catch (error) {
    for (const part of parts) part.fill(0);
    if (error instanceof CompressionError) throw error;
    throw new CompressionError('corrupt');
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/**
 * Compresses `bytes` to a raw DEFLATE stream.
 * @param {Uint8Array} bytes
 * @returns {Promise<Uint8Array>}
 */
export async function deflateRaw(bytes) {
  if (typeof CompressionStream !== 'function') throw new CompressionError('unsupported');
  if (bytes.length === 0) return new Uint8Array(0);
  try {
    // DEFLATE cannot grow data by more than a few bytes in sixteen, so the limit is only arithmetic.
    return await readUpTo(ofBytes(bytes).pipeThrough(new CompressionStream('deflate-raw')), bytes.length + (bytes.length >>> 4) + 64);
  } catch (error) {
    throw error.code === 'too-large' ? new CompressionError('failed') : error;
  }
}

/**
 * Undoes a raw DEFLATE stream, and no further than `maxBytes` of output.
 * @param {Uint8Array} bytes
 * @param {number} maxBytes
 * @returns {Promise<Uint8Array>}
 */
export async function inflateRaw(bytes, maxBytes) {
  if (typeof DecompressionStream !== 'function') throw new CompressionError('unsupported');
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new RangeError('bad limit');
  if (bytes.length === 0) return new Uint8Array(0);
  return readUpTo(ofBytes(bytes).pipeThrough(new DecompressionStream('deflate-raw')), maxBytes);
}
