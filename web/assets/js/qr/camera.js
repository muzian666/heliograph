/**
 * Live camera scanning.
 *
 *   const scanner = await CameraScanner.start({ video, onText });
 *   ...
 *   scanner.stop();
 *
 * Frames are read one at a time: each read finishes before the next starts,
 * so a slow machine degrades the frame rate instead of piling up work. Where
 * the browser offers it (`requestVideoFrameCallback`, Chrome 83, Safari 15.4,
 * Firefox 132), a read starts with every new frame the camera delivers, and
 * never twice over one frame; elsewhere the camera is looked at by the clock.
 * A frame that takes long to read, because the camera is looking at a pattern
 * the built-in decoder chokes on, is followed by a pause as long as itself,
 * so that the page keeps its share of the time and can still be stopped.
 */

import { createDecoder, SLOW_DECODE_MS } from './decode.js';

/** The longest pause that follows a slow frame. */
const MAX_PAUSE_MS = 1500;
/** How often the camera is looked at by the clock, where the browser does not say when it has a new frame. */
const POLL_MS = 40;

/**
 * A camera that cannot be used. The `code` names the reason; the interface
 * translates it into words (see the `camera.*` keys of ui/i18n.js).
 */
export class CameraError extends Error {
  constructor(code) {
    super(code);
    this.name = 'CameraError';
    this.code = code;
  }
}

function classify(error) {
  if (!window.isSecureContext) return new CameraError('insecure');
  switch (error && error.name) {
    case 'NotAllowedError':
    case 'PermissionDeniedError':
    case 'SecurityError':
      return new CameraError('not-allowed');
    case 'NotFoundError':
    case 'DevicesNotFoundError':
      return new CameraError('not-found');
    case 'NotReadableError':
    case 'TrackStartError':
      return new CameraError('not-readable');
    case 'OverconstrainedError':
    case 'ConstraintNotSatisfiedError':
      return new CameraError('over-constrained');
    default:
      return new CameraError('unknown');
  }
}

export class CameraScanner {
  static async start(options) {
    const scanner = new CameraScanner(options);
    await scanner._start();
    return scanner;
  }

  constructor({ video, onText, onEnd, maxWidth = 960, intervalMs = POLL_MS }) {
    this._video = video;
    this._onText = onText;
    this._onEnd = onEnd ?? (() => {});
    this._maxWidth = maxWidth;
    this._intervalMs = intervalMs;
    this._decoder = createDecoder();
    this._stream = null;
    this._timer = null;
    this._stopped = false;
    /** How many frames have been read, for the page to tell how fast the camera is being kept up with. */
    this.reads = 0;
    /** How the camera is read: 'frame' once the browser says when it has a new one, else 'clock'. */
    this.mode = typeof video.requestVideoFrameCallback === 'function' ? 'frame' : 'clock';
  }

  /** 'native' or 'jsqr', once known. */
  get engine() {
    return this._decoder.engine;
  }

  async _start() {
    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== 'function') {
      throw new CameraError(window.isSecureContext ? 'unsupported' : 'insecure');
    }
    const preferred = {
      audio: false,
      video: { facingMode: 'environment', width: { ideal: 1920 }, height: { ideal: 1080 } },
    };
    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia(preferred);
    } catch (error) {
      const failure = classify(error);
      if (failure.code !== 'over-constrained') throw failure;
      try {
        stream = await navigator.mediaDevices.getUserMedia({ audio: false, video: true });
      } catch (fallbackError) {
        throw classify(fallbackError);
      }
    }
    if (this._stopped) {
      // stop() was called while the permission prompt was open.
      for (const track of stream.getTracks()) track.stop();
      return;
    }
    this._stream = stream;
    const video = this._video;
    video.srcObject = stream;
    video.setAttribute('playsinline', '');
    try {
      await video.play();
    } catch {
      // Autoplay of a muted camera stream can only fail if the page is hidden; frames resume later.
    }
    for (const track of stream.getVideoTracks()) {
      track.addEventListener('ended', () => this._end(), { once: true });
    }
    this._next();
  }

  /** Asks to be told when the camera has a frame to read. */
  _next(delay = this._intervalMs) {
    if (this._stopped) return;
    if (this.mode === 'frame') {
      this._video.requestVideoFrameCallback(() => void this._read(true));
    } else {
      this._timer = setTimeout(() => void this._read(false), delay);
    }
  }

  /** Reads one frame of the camera. `perFrame`: it was the camera that said there is one. */
  async _read(perFrame) {
    this._timer = null;
    if (this._stopped) return;
    let spent = 0;
    // readyState 2 = enough data to paint the current frame
    if (this._video.readyState >= 2 && this._video.videoWidth > 0) {
      const started = performance.now();
      this.reads += 1;
      try {
        const texts = await this._decoder.scan(this._video, { maxWidth: this._maxWidth });
        if (!this._stopped) for (const text of texts) this._onText(text);
      } catch {
        // A single failed read is normal (camera starting, frame switching). Try again on the next tick.
      }
      spent = performance.now() - started;
    }
    // A frame that took long to read is followed by a pause of the same length, so that the page stays usable meanwhile.
    if (this._stopped) return;
    if (spent <= SLOW_DECODE_MS) {
      this._next();
    } else if (this.mode === 'clock') {
      this._timer = setTimeout(() => void this._read(false), Math.min(spent, MAX_PAUSE_MS));
    } else {
      this._timer = setTimeout(() => {
        this._timer = null;
        this._next();
      }, Math.min(spent, MAX_PAUSE_MS));
    }
  }

  _end() {
    if (this._stopped) return;
    this.stop();
    this._onEnd();
  }

  stop() {
    this._stopped = true;
    if (this._timer !== null) clearTimeout(this._timer);
    this._timer = null;
    if (this._stream) for (const track of this._stream.getVideoTracks()) track.stop();
    this._stream = null;
    this._video.srcObject = null;
  }
}
