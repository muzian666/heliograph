/**
 * The sending stage: a full-screen QR code that goes through the symbols of a
 * transfer until the user ends it. The channel is one-way, so the sender
 * cannot know when the receiver is done; the receiver confirms on its own
 * screen and the operator stops it here.
 *
 * What is shown, and in what order, is laid down in protocol/schedule.js: the
 * source symbols once each, then repair symbols without end, with a source
 * coming round now and then. So a frame the receiver misses is not waited
 * for: the repair symbols that follow make up for it, and the receiver is
 * done a few percent past the frames it needed, whatever it lost.
 *
 * The codes are built ahead of the screen. Making a QR code is pure work on
 * the page's own thread (the page promises to use no worker), and a dense
 * code takes tens of milliseconds; built as it was shown, that work would set
 * the pace. So a few codes are kept ready, each made between two displays,
 * and the screen changes exactly when the interval says while the queue has
 * one, and waits otherwise: a slow machine shows each code a little longer
 * rather than missing its turn.
 *
 * The frame interval, the QR size and the error-correction level can be
 * changed while the codes are shown, for a receiver that struggles. The
 * interval takes effect at once. A size or a level changes what a frame can
 * carry, so the frames are made anew: under a fresh salt, since the same key
 * must never number its frames twice, which makes them another transfer to
 * the receiver, one that has to be scanned from its first frame.
 */

import { CHECK_CODE_CHARS } from '../../protocol/checkcode.js';
import { KIND } from '../../protocol/message.js';
import { SenderSession } from '../../protocol/sender.js';
import { symbolAt, symbolNumber } from '../../protocol/schedule.js';
import { SIZE_PRESETS, presetById } from '../../qr/capacity.js';
import { buildMatrix } from '../../qr/matrix.js';
import { drawMatrix, pixelsPerModule } from '../../qr/render.js';
import { wipe } from '../../util/bytes.js';
import { button, clear, h, icon, setText } from '../dom.js';
import { fingerprintParts, formatHash } from '../format.js';
import { t } from '../i18n.js';
import { ECC_OPTIONS, INTERVAL_OPTIONS, SIZE_OPTIONS, optionSelect } from '../options.js';

const MASK = '••••••••••••';
/** What is taken for granted around the code when the browser reports no layout (the test stand-ins). */
const CHROME_HEIGHT = 372;
/** Below this many CSS pixels a code is too small to be filmed, whatever the density of the screen. */
const CODE_LEAST = 160;
/** What the foot of a narrow window keeps for itself: the check code, and the controls come up under it; the rest scrolls. */
const FOOT_ROOM = 160;
/** Below this the foot is not squeezed, though the window be too short to show all of it. */
const FOOT_LEAST = 120;
/** A foot shorter than this cannot show the controls where they are: they come up under the check code. */
const FOOT_SHORT = 220;
/** A window narrower than this many CSS pixels is a phone held upright, or as narrow as one. */
const PHONE_SIDE = 600;
/** How many codes are made ahead of the screen. */
const LOOK_AHEAD = 4;

/**
 * How the window is shared out between the code and the foot.
 *
 * Measured rather than guessed: the title bar and the foot take what they
 * need, and the code takes the rest. The code never goes below two device
 * pixels per module, the least a camera can film, nor below 160 CSS pixels; on
 * a short window the foot gives way instead and scrolls.
 *
 * Not in a window as narrow as a phone's. With the settings wrapped over
 * several rows its foot is taller than half its screen, and what that leaves
 * over is a code of a centimetre, which no camera reads. There the code takes
 * the width of the window, and the foot keeps room for the check code and the
 * controls, and scrolls for the rest.
 *
 * @param {{ width: number, height: number, dpr: number, top: number, natural: number, modules: number }} measured
 *   the window in CSS pixels and its density, the title bar and the foot as laid out, and the modules along a side of the code
 * @returns {{ code: number, foot: number }} the CSS size of the code, and the height the foot may take
 */
export function fitStage({ width, height, dpr, top, natural, modules }) {
  const available = height - top - 36;
  const widest = Math.min(width - 32, 760);
  // The code is drawn in whole device pixels a module, so the least is too, or rounding would take it below.
  const side = modules + 8;
  const least = (Math.max(2, Math.ceil((CODE_LEAST * dpr) / side)) * side) / dpr;
  const narrow = width < PHONE_SIDE;
  const code = narrow
    ? Math.max(least, Math.min(widest, available - FOOT_ROOM))
    : Math.max(least, Math.min(widest, available - natural, 760));
  return { code, foot: Math.max(FOOT_LEAST, available - code) };
}

/** @param {import('../app.js').App} app */
export function createSendStageView(app, params) {
  const { passphraseText, pinId } = params;
  /** The transfer as it is being shown. Replaced when the QR size or the error-correction level is changed. */
  let session = params.session;
  /** The content, in a copy the transfer owns: nothing else wipes it, and every new set of frames is made from it. */
  const bytes = params.bytesToWipe;
  // Without a passphrase nothing is encrypted: the codes say so, and so does this screen.
  const encrypted = session.encrypted;
  if (pinId) app.staging.pin(pinId);
  let running = true;
  let paused = false;
  let shown = 0;
  let matrix = null;
  let passRevealed = false;
  let hashRevealed = false;
  let fullscreen = false;
  let replanToken = 0;

  // --- the sequence, built ahead of the screen --------------------------------
  /** Where the screen is in the sequence: how many symbols it has shown. */
  let position = 0;
  /** How many symbols of the sequence have been made into codes. */
  let built = 0;
  /** Codes made and waiting to be shown, in order. */
  const ready = [];
  let making = false;
  /** When the next code is due on the screen. */
  let dueAt = 0;
  /** The screen's refresh asked for, or the timer that stands in for it. */
  let frame = null;
  /** The timer that makes the next code once the page has had its turn. */
  let maker = null;

  const canvases = [
    h('canvas', { class: 'stage__canvas', role: 'img', 'aria-label': encrypted ? t('stage.aria.encrypted') : t('stage.aria.plain') }),
    h('canvas', { class: 'stage__canvas', hidden: true }),
  ];
  const pausedCover = h('div', { class: 'stage__paused' }, t('stage.paused'));
  const counter = h('span', { class: 'stage__counter' });
  const nameText = h('span');
  const codeText = h('span', { class: 'fingerprint' });

  const fullHash = h('p', { class: 'hash stage__hint', hidden: true, style: { textAlign: 'center' } });
  const densityWarn = h(
    'p',
    { class: 'stage__warn', role: 'status', hidden: true },
    t('stage.densityWarning'),
  );
  const hashToggle = button(t('stage.fullHash'), { size: 'sm', variant: 'ghost', onClick: () => {
    hashRevealed = !hashRevealed;
    fullHash.hidden = !hashRevealed;
    clear(hashToggle);
    hashToggle.append(icon(hashRevealed ? 'eye-off' : 'eye', 16), hashRevealed ? t('stage.hideHash') : t('stage.fullHash'));
    // The foot has grown or shrunk, and the code takes what is left.
    redraw();
  } });
  const passValue = h('span', { class: 'fingerprint' });
  const passToggle = button(t('act.show'), { size: 'sm', variant: 'ghost', onClick: () => {
    passRevealed = !passRevealed;
    renderPass();
  } });
  // Where an encrypted transfer shows its passphrase, an unencrypted one says that it has none.
  const protectionRow = encrypted
    ? h('div', { class: 'passrow' }, h('span', null, t('stage.pass')), passValue, passToggle)
    : h(
        'p',
        { class: 'stage__warn', role: 'status' },
        t('stage.plainWarning'),
      );
  const pauseButton = button(t('stage.pause'), { iconName: 'pause', onClick: () => setPaused(!paused), hidden: session.count === 1 });
  const fullscreenButton = button(t('stage.fullscreen'), { iconName: 'expand', onClick: () => {
    if (document.fullscreenElement) document.exitFullscreen?.();
    else document.documentElement.requestFullscreen?.().catch(() => {});
  } });
  const stopButton = button(t('stage.stop'), { variant: 'danger', iconName: 'stop', onClick: () => stop() });

  // The QR settings, changed here while the codes are shown. The size and the
  // level remake the frames; the interval does not.
  const sizeSelect = optionSelect(SIZE_OPTIONS, sizeIdOf(session), () => void replan(), { label: t('opt.size.label') });
  const eccSelect = optionSelect(ECC_OPTIONS, session.capacity.ecc, () => void replan(), { label: t('opt.ecc.label') });
  const intervalSelect = optionSelect(INTERVAL_OPTIONS, app.settings.intervalMs, () => {
    app.settings.intervalMs = Number(intervalSelect.value);
  }, { label: t('opt.interval.label') });
  const option = (labelText, control) => h('label', { class: 'stage__option' }, h('span', null, labelText), control);
  if (!bytes) {
    // Without the content at hand no other frames can be made; the interval still can be changed.
    sizeSelect.disabled = true;
    eccSelect.disabled = true;
  }
  const optionsHint = h('p', { class: 'stage__hint stage__options-hint' }, t('stage.options.hint'));
  const regenerating = h('p', { class: 'stage__hint stage__regenerating', role: 'status', hidden: true }, t('stage.regenerating'));
  const hint = h('p', { class: 'stage__hint' });

  const element = h(
    'div',
    { class: 'stage' },
    h(
      'div',
      { class: 'stage__top' },
      h('div', { class: 'stage__title' }, h('small', null, t('stage.sending')), nameText),
      counter,
    ),
    h('div', { class: 'stage__body' }, h('div', { class: 'stage__qrbox' }, canvases[0], canvases[1], pausedCover)),
    h(
      'div',
      { class: 'stage__foot' },
      densityWarn,
      // The check code: its label and the full-code toggle on one line, the code in large type, the whole code on request.
      h(
        'div',
        { class: 'check' },
        h('div', { class: 'check__head' }, h('small', null, session.kind === KIND.FILE ? t('stage.check.file') : encrypted ? t('stage.check.encrypted') : t('stage.check.plain')), hashToggle),
        codeText,
        fullHash,
      ),
      protectionRow,
      h('div', { class: 'stage__controls' }, pauseButton, fullscreenButton, stopButton),
      h('div', { class: 'stage__options' }, option(t('opt.size.label'), sizeSelect), option(t('opt.interval.label'), intervalSelect), option(t('opt.ecc.label'), eccSelect)),
      optionsHint,
      regenerating,
      hint,
    ),
  );

  /** The interface's size preset a transfer is made for. */
  function sizeIdOf(aSession) {
    return SIZE_PRESETS.find((preset) => preset.version === aSession.capacity.version)?.id ?? app.settings.qrSize;
  }

  /**
   * How the window is shared out (see fitStage), from what is on screen. The
   * foot tells its natural height even while a smaller one is set on it.
   * @returns {{ code: number, foot: number | null }} the CSS size of the code, and the height the foot may take
   */
  function layout() {
    const top = element.firstElementChild?.offsetHeight;
    if (!Number.isFinite(top)) {
      // No layout to measure (the test stand-ins): go by what a window usually leaves.
      return { code: Math.max(CODE_LEAST, Math.min(window.innerWidth - 32, window.innerHeight - CHROME_HEIGHT, 760)), foot: null };
    }
    const dpr = Math.max(1, Math.min(3, window.devicePixelRatio || 1));
    return fitStage({
      width: window.innerWidth,
      height: window.innerHeight,
      dpr,
      top,
      natural: element.lastElementChild.scrollHeight,
      modules: session.capacity.modules,
    });
  }

  function qrSize() {
    return layout().code;
  }

  /** Draws a frame at the size the window allows, and tells the foot how much is left for it. */
  function draw(canvas, aMatrix) {
    const room = layout();
    const foot = element.lastElementChild;
    if (room.foot !== null) {
      foot.style.maxHeight = `${room.foot}px`;
      foot.classList.toggle('stage__foot--short', room.foot < FOOT_SHORT);
    }
    drawMatrix(canvas, aMatrix, room.code);
  }

  /** What is the same for every set of frames: the name and the check code, which covers name, type, length and content. */
  function renderIdentity() {
    setText(nameText, session.kind === KIND.FILE ? session.name || t('kind.unnamed') : t('kind.text'));
    const { head, tail } = fingerprintParts(session.checkHex, CHECK_CODE_CHARS);
    setText(codeText, `${head} ···· ${tail}`);
    setText(fullHash, formatHash(session.checkHex));
  }

  /** What follows from how many frames the transfer takes. */
  function renderShape() {
    const single = session.count === 1;
    pauseButton.hidden = single;
    setText(hint, single ? t('stage.hint.single') : t('stage.hint.cycle'));
    renderCounter();
  }

  function renderPass() {
    if (!encrypted) return;
    setText(passValue, passRevealed ? passphraseText : MASK);
    clear(passToggle);
    passToggle.append(icon(passRevealed ? 'eye-off' : 'eye', 16), passRevealed ? t('act.hide') : t('act.show'));
  }

  function renderCounter() {
    const count = session.count;
    if (count === 1) {
      setText(counter, t('stage.counter.single'));
      return;
    }
    // What the screen shows: a source symbol the first time round, a repair symbol, or a source again.
    const shownAt = symbolAt(count, Math.max(0, position - 1));
    if (position <= count) setText(counter, t('stage.counter.multi', { index: position, count }));
    else if (shownAt.kind === 'repair') setText(counter, t('stage.counter.repair', { n: shownAt.number + 1, count }));
    else setText(counter, t('stage.counter.again', { index: shownAt.number + 1, count }));
  }

  function renderPaused() {
    pausedCover.hidden = !paused;
    for (const canvas of canvases) canvas.hidden = paused || canvas !== canvases[shown];
    clear(pauseButton);
    pauseButton.append(icon(paused ? 'play' : 'pause', 18), paused ? t('stage.resume') : t('stage.pause'));
  }

  /** Fewer than two device pixels per module cannot be filmed reliably. */
  function renderDensity() {
    densityWarn.hidden = !matrix || pixelsPerModule(matrix, qrSize()) >= 2;
  }

  /** The next code of the sequence, made and put with the others that are ready. */
  async function makeOne() {
    const target = session;
    // A transfer of one symbol has nothing else to show: repair symbols have nothing to mend.
    if (target.count === 1 && built >= 1) return;
    const at = symbolAt(target.count, built);
    const text = await target.frameText(symbolNumber(target.count, built));
    const made = buildMatrix(text, target.capacity.ecc);
    // The transfer was ended, or its frames were remade while this one was being built.
    if (!running || target !== session) return;
    ready.push({ at, matrix: made });
    built += 1;
  }

  /** Keeps the ready codes up to the mark, one at a time and between displays, for as long as there is a place for one. */
  async function fill() {
    maker = null;
    if (making || !running || ready.length >= LOOK_AHEAD) return;
    making = true;
    try {
      await makeOne();
    } catch {
      making = false;
      fail();
      return;
    }
    making = false;
    if (!running || ready.length >= LOOK_AHEAD) return;
    // A moment to the page first, so that what is due on the screen is never kept waiting for the next code.
    maker = setTimeout(fill, 0);
  }

  /** Puts the next ready code on the screen. */
  function present() {
    const next = ready.shift();
    if (!next) return false;
    matrix = next.matrix;
    position += 1;
    if (!paused) {
      const other = 1 - shown;
      draw(canvases[other], matrix);
      canvases[shown].hidden = true;
      canvases[other].hidden = false;
      shown = other;
    }
    renderDensity();
    renderCounter();
    return true;
  }

  /** The screen's own clock: once a refresh, the next code goes up when its interval has passed and it is ready. */
  function beat() {
    frame = null;
    if (!running || paused) return;
    const interval = app.settings.intervalMs;
    const now = performance.now();
    if (now >= dueAt && present()) {
      // The next code is due one interval after this one was, not after the drawing of it; a long
      // stall (a slow machine, a hidden window) resynchronises rather than bursts.
      dueAt = dueAt > 0 && now - dueAt <= interval ? dueAt + interval : now + interval;
      void fill();
    }
    arm();
  }

  function arm() {
    if (!running || paused || frame !== null) return;
    // The screen's refresh where there is one; by the interval itself where the page has none (the test stand-ins).
    frame = typeof requestAnimationFrame === 'function' ? requestAnimationFrame(beat) : setTimeout(beat, app.settings.intervalMs);
  }

  function disarm() {
    if (frame !== null) {
      if (typeof requestAnimationFrame === 'function') cancelAnimationFrame(frame);
      else clearTimeout(frame);
      frame = null;
    }
    if (maker !== null) {
      clearTimeout(maker);
      maker = null;
    }
  }

  /**
   * Makes the frames anew for the QR size and the error-correction level
   * chosen on this screen. The old codes keep going until the new ones are
   * ready.
   */
  async function replan() {
    if (!running || !bytes) return;
    const token = ++replanToken;
    const version = presetById(sizeSelect.value).version;
    const ecc = eccSelect.value;
    if (version === session.capacity.version && ecc === session.capacity.ecc) return;
    sizeSelect.disabled = true;
    eccSelect.disabled = true;
    regenerating.hidden = false;
    let next = null;
    try {
      // A new salt, and with it a new key: frame numbers start again, and may never do so under the old one.
      next = await SenderSession.create({
        kind: session.kind,
        name: session.name,
        bytes,
        passphrase: encrypted ? passphraseText : null,
        version,
        ecc,
        compress: app.settings.compression !== 'off',
        allowWeakPassphrase: true,
        allowUnencrypted: !encrypted,
      });
    } catch {
      app.toast(t('stage.fail.toast'), 'danger');
    }
    // Ended, or changed again, while the new frames were being made: these are not the ones to show.
    if (!running || token !== replanToken) {
      next?.dispose();
      return;
    }
    sizeSelect.disabled = false;
    eccSelect.disabled = false;
    regenerating.hidden = true;
    if (!next) {
      sizeSelect.value = sizeIdOf(session);
      eccSelect.value = session.capacity.ecc;
      return;
    }
    disarm();
    ready.length = 0;
    built = 0;
    position = 0;
    dueAt = 0;
    session.dispose();
    session = next;
    // What worked for this receiver is what the next transfer starts with.
    app.settings.qrSize = sizeSelect.value;
    app.settings.ecc = ecc;
    matrix = null;
    renderIdentity();
    renderShape();
    void fill();
    arm();
  }

  /** The codes can no longer be shown: stop, rather than freeze on a stale frame. */
  function fail() {
    if (!running) return;
    running = false;
    disarm();
    for (const canvas of canvases) canvas.hidden = true;
    app.toast(t('stage.fail.toast'), 'danger');
  }

  function setPaused(next) {
    if (!running || paused === next || session.count === 1) return;
    paused = next;
    disarm();
    renderPaused();
    if (!paused) {
      // The next code goes up at once; none was skipped meanwhile, as the sequence only moves when a code is shown.
      dueAt = 0;
      arm();
    }
  }

  function redraw() {
    if (matrix && !paused) draw(canvases[shown], matrix);
    renderDensity();
  }

  function onKey(event) {
    if (event.code !== 'Space' || event.target !== document.body) return;
    event.preventDefault();
    setPaused(!paused);
  }

  function onFullscreenChange() {
    fullscreen = Boolean(document.fullscreenElement);
    clear(fullscreenButton);
    fullscreenButton.append(icon(fullscreen ? 'close' : 'expand', 18), fullscreen ? t('stage.exitFullscreen') : t('stage.fullscreen'));
  }

  function stop() {
    if (!running) return;
    app.navigate('home');
    app.toast(t('stage.done.toast'), 'ok');
  }

  window.addEventListener('resize', redraw);
  document.addEventListener('keydown', onKey);
  document.addEventListener('fullscreenchange', onFullscreenChange);
  const offMask = app.addMask(() => {
    if (passRevealed) {
      passRevealed = false;
      renderPass();
    }
  });

  app.setBusy(true);
  app.setViewDirty(true);
  renderIdentity();
  renderShape();
  renderPass();
  renderPaused();
  void fill();
  arm();

  return {
    element,
    /** The interval may have been changed in the settings dialog behind this screen; it applies from the next frame on. */
    onSettingsClosed() {
      intervalSelect.value = String(app.settings.intervalMs);
    },
    unmount() {
      running = false;
      disarm();
      window.removeEventListener('resize', redraw);
      document.removeEventListener('keydown', onKey);
      document.removeEventListener('fullscreenchange', onFullscreenChange);
      offMask();
      if (fullscreen && document.fullscreenElement) document.exitFullscreen?.();
      // Drop the last codes shown: a canvas keeps its pixels until it is resized.
      for (const canvas of canvases) {
        canvas.width = 0;
        canvas.height = 0;
      }
      ready.length = 0;
      session.dispose();
      if (bytes) wipe(bytes);
      if (pinId) app.staging.unpin(pinId);
      app.setBusy(false);
    },
  };
}
