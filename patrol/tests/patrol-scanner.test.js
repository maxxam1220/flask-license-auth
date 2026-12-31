/* Run with node --test tests/patrol-scanner.test.js. All camera and network I/O is simulated. */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const staticDir = path.resolve(__dirname, '../static');
const frameSource = fs.readFileSync(path.join(staticDir, 'qr-frame.js'), 'utf8');
const source = fs.readFileSync(path.join(staticDir, 'patrol-scanner.js'), 'utf8');
const origin = 'https://patrol.example.test';
const nextTurn = () => new Promise(resolve => setImmediate(resolve));
const qr = rawValue => ({ format: 'qr_code', rawValue });

function delayed() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}

function simulate(options = {}) {
  function element(props = {}) {
    const attributes = new Map(), classes = new Set();
    return Object.assign(new EventTarget(), {
      hidden: false, tabIndex: 0, children: [], parentElement: null,
      setAttribute(name, value) { attributes.set(name, String(value)); if (name === 'open') this.open = true; },
      getAttribute(name) { return attributes.has(name) ? attributes.get(name) : null; },
      removeAttribute(name) { attributes.delete(name); if (name === 'open') this.open = false; },
      classList: { add(name) { classes.add(name); }, remove(name) { classes.delete(name); }, contains(name) { return classes.has(name); } },
      append(child) { this.children.push(child); child.parentElement = this; },
      insertBefore(child, before) { this.children.splice(this.children.indexOf(before), 0, child); child.parentElement = this; },
      remove() { const list = this.parentElement?.children; if (list) list.splice(list.indexOf(this), 1); this.parentElement = null; },
      contains(other) { return this === other || this.children.some(child => child.contains(other)); },
      closest(selector) { assert.equal(selector, '[hidden]'); return this.hidden ? this : this.parentElement?.closest(selector) || null; },
      focused: false, focus() { this.focused = true; document.activeElement = this; }
    }, props);
  }
  const button = () => element({ hidden: true });
  const starts = [button(), button(), button()];
  const [start] = starts;
  const close = element();
  const draft = element({ hidden: true });
  const keep = button();
  const discard = button();
  keep.hidden = false; discard.hidden = false;
  const retry = element({ hidden: true });
  const status = element({ textContent: '' });
  const englishStatus = options.executor ? element({ textContent: '' }) : null;
  const width = options.width || 1280;
  const video = element({ videoWidth: width, videoHeight: options.height || 720, readyState: 2,
    async play() {}, pause() {} });
  const hooks = { start, close, retry, status, video, keep, discard, 'draft-actions': draft,
    'status-zh': status, 'status-en': englishStatus };
  const captions = {
    '#patrol-scanner-title [data-i18n]': element(),
    '#patrol-scanner-help [data-i18n]': element(),
    '.scanner-fallback [data-i18n]': element(),
    '[data-qr-discard] [data-i18n]': element()
  };
  const lookup = selector => {
    const match = selector.match(/^\[data-qr-([\w-]+)\]$/);
    return match ? hooks[match[1]] || null : captions[selector] || null;
  };
  const dialog = element({ open: false, querySelector: lookup,
    querySelectorAll: () => [close, retry, keep, discard],
    showModal() { if (options.throwModal) throw new Error('Native modal unavailable'); this.open = true; },
    close() { this.open = false; if (!options.delayedClose) this.dispatchEvent(new Event('close')); } });
  if (options.noDialogAPI) { delete dialog.showModal; delete dialog.close; }
  if (options.decoderURL !== undefined) dialog.setAttribute('data-qr-decoder', options.decoderURL);
  dialog.append(close); dialog.append(retry); dialog.append(draft); draft.append(keep); draft.append(discard);
  const background = element({ inert: false });
  if (options.backgroundAria !== undefined) background.setAttribute('aria-hidden', options.backgroundAria);
  const body = element(), html = element();
  if (options.pestAccess) body.setAttribute('data-pest-access', '');
  if (options.pestOnly) body.setAttribute('data-pest-only', '');
  if (options.pestPage) body.setAttribute('data-pest-page', '');
  if (options.scalesAccess) body.setAttribute('data-scales-access', '');
  if (options.scalesPage) body.setAttribute('data-scales-page', '');
  if (options.scalesOnly) body.setAttribute('data-scales-only', '');
  start.setAttribute('data-qr-entry', options.entry || 'header');
  starts[1].setAttribute('data-qr-entry', 'dashboard');
  starts[2].setAttribute('data-qr-entry', 'next');
  html.append(body); body.append(background); body.append(dialog);
  hooks.dialog = dialog;
  const track = element({ stopped: false, stop() { this.stopped = true; } });
  const stream = { getTracks: () => [track] };
  const timers = new Map();
  const requests = [];
  const constraints = [];
  const destinations = [];
  const pestPosts = [];
  const scalePosts = [];
  const inputs = [{ name: 'label', type: 'hidden', value: '' }, { name: 'csrf_token', type: 'hidden', value: 'test-token' }];
  inputs.namedItem = name => inputs.find(input => input.name === name);
  function sendScan() {
    if (options.submitError) throw new Error('form submission unavailable');
    pestPosts.push(Object.fromEntries(inputs.map(input => [input.name, input.value])));
  }
  const scanForm = options.noScanForm ? null : {
    method: 'post', action: origin + '/pest/scan', elements: inputs, submit: sendScan,
    requestSubmit: options.legacySubmit ? undefined : sendScan,
  };
  const frames = [];
  const scaleForm = options.scalesAccess && !options.noScanForm ? {
    method: 'post', action: origin + '/scales/scan', elements: inputs,
    requestSubmit() { scalePosts.push(Object.fromEntries(inputs.map(input => [input.name, input.value]))); }
  } : null;
  let timerId = 0;
  const document = element({
    hidden: false, currentScript: options.currentScript === undefined ? { src: origin + '/static/patrol-scanner.js?v=1' } : options.currentScript,
    body, documentElement: html, activeElement: null,
    forms: [...(options.forms || []), ...(scanForm ? [scanForm] : [])],
    querySelector: selector => selector === 'form[data-submitting="true"]' ? (options.submitting ? {} : null) :
      selector === 'form[data-pest-scan]' ? scanForm :
      selector === 'form[data-scales-scan]' ? scaleForm :
      selector === '[data-offline-checkin]' ? options.offlineForm || null : lookup(selector),
    querySelectorAll: selector => { assert.equal(selector, '[data-qr-start]'); return starts; },
    head: { append(script) {
      requests.push(script.src);
      assert.equal(script.src, origin + '/static/vendor/jsqr-1.4.0.js');
      if (options.loadScript) options.loadScript(script, context);
      else { vm.runInContext(fs.readFileSync(path.join(staticDir, 'vendor/jsqr-1.4.0.js'), 'utf8'), context); script.onload(); }
    } },
    createElement(tag) {
      if (tag === 'script') return {};
      if (tag === 'div') return element({ tagName: 'DIV' });
      assert.equal(tag, 'canvas');
      let pixels, corners, frameWidth;
      return { getContext() { return {
        drawImage(video, x, y, w, h) {
          frameWidth = w;
          pixels = options.pixels?.slice() || new Uint8ClampedArray(w * h * 4);
        },
        beginPath() { corners = []; },
        moveTo(x, y) { corners.push([x, y]); },
        lineTo(x, y) { corners.push([x, y]); },
        closePath() {},
        fill() {
          // Test matrices are axis-aligned.
          assert.equal(corners.length, 4);
          assert.equal(this.fillStyle, '#fff');
          const xs = corners.map(([x]) => Math.round(x));
          const ys = corners.map(([, y]) => Math.round(y));
          const w = frameWidth;
          for (let y = Math.min(...ys); y < Math.max(...ys); y++) {
            pixels.fill(255, 4 * (y*w + Math.min(...xs)), 4 * (y*w + Math.max(...xs)));
          }
        },
        getImageData(x, y, w, h) {
          frames.push([w, h]);
          return { data: pixels.slice() };
        }
      }; } };
    }
  });
  const window = element({
    PatrolI18n: options.i18n,
    PatrolOffline: options.route ? { route: options.route, allowNavigation: options.allowNavigation } : undefined,
    document, URL, location: { origin, pathname: options.pathname || '/dashboard', assign(value) { destinations.push(value); } },
    navigator: { mediaDevices: options.unsupported ? undefined : {
      getUserMedia(configuration) {
        constraints.push(configuration);
        return options.acquire ? options.acquire(stream) : Promise.resolve(stream);
      }
    } },
    setTimeout(fn, delay) { timers.set(++timerId, { fn, delay }); return timerId; },
    clearTimeout(id) { timers.delete(id); }
  });
  if (options.detect) {
    window.BarcodeDetector = class {
      static async getSupportedFormats() { return options.formats || ['qr_code']; }
      constructor(configuration) { assert.deepEqual([...configuration.formats], ['qr_code']); }
      detect() { return options.detect(); }
    };
  }
  window.window = window;
  const context = vm.createContext(window);
  vm.runInContext(frameSource, context);
  vm.runInContext(source, context);
  function click(button) { button.dispatchEvent(new Event('click')); }
  async function step() {
    assert.equal(timers.size, 1, 'only one frame should be queued');
    const [[key, { fn: callback }]] = timers;
    timers.delete(key);
    callback();
    await nextTurn();
  }
  return { start, starts, draft, keep, discard, close, retry, status, englishStatus, dialog, video, track, stream, document, window, frames, background,
    requests, constraints, destinations, pestPosts, scalePosts, scanForm, timers, click, step };
}

test('only the top mobile and desktop SCAN accept a scale tag; never navigate or use offline routing', async () => {
  const label = '/scales/tag/' + 'ab_CD-01'.repeat(4);
  for (const entry of ['header', 'desktop', 'dashboard', 'next']) {
    const scan = simulate({ scalesAccess: true, entry, detect: () => [qr(label)],
      route: () => assert.fail('scale passed to offline routing') });
    scan.click(scan.start);
    await nextTurn();
    assert.deepEqual(scan.destinations, []);
    assert.deepEqual(scan.pestPosts, []);
    assert.deepEqual(scan.scalePosts, ['header','desktop'].includes(entry) ? [{label, csrf_token:'test-token'}] : []);
  }
  for (const options of [{}, {scalesAccess: true, noScanForm: true}]) {
    const scan = simulate({ ...options, detect: () => [qr(label)] });
    scan.click(scan.start);
    await nextTurn();
    assert.deepEqual(scan.scalePosts, []);
    assert.deepEqual(scan.destinations, []);
  }
});

test('admin top bar accepts equipment on patrol and pest pages while dashboard and NEXT stay patrol-only', async () => {
  const pest = '/pest/check/lamp/1F-02', scale = '/scales/tag/' + 's'.repeat(32);
  for (const pestPage of [true, false]) {
    for (const entry of ['desktop', 'header']) {
      for (const label of [pest, scale]) {
        const s = simulate({ entry, pestPage, pestAccess: true, scalesAccess: true, detect: () => [qr(label)] });
        s.click(s.start);
        await nextTurn();
        assert.deepEqual(s.destinations, []);
        assert.deepEqual(s.pestPosts.map(p => p.label), label === pest ? [pest] : []);
        assert.deepEqual(s.scalePosts.map(p => p.label), label === scale ? [scale] : []);
      }
    }
  }
  let label = pest;
  const s = simulate({ pestAccess: true, scalesAccess: true, detect: () => [qr(label)] });
  const title = s.dialog.querySelector('#patrol-scanner-title [data-i18n]');
  for (const start of s.starts.slice(1)) {
    s.click(start);
    await nextTurn();
    assert.equal(title.textContent, '掃描巡檢點');
    assert.match(s.status.textContent, /上方 SCAN/);
    label = scale;
    await s.step();
    assert.match(s.status.textContent, /上方 SCAN/);
    assert.deepEqual(s.pestPosts, []);
    assert.deepEqual(s.scalePosts, []);
    label = '/c/point';
    await s.step();
    assert.deepEqual(s.destinations.splice(0), [label]);
    label = pest;
  }
  s.click(s.start);
  await nextTurn();
  assert.equal(title.textContent, '掃描現場標籤');
  assert.deepEqual(s.pestPosts.map(p => p.label), [pest]);
});

test('dedicated packaging and quality roles accept only their own equipment through top SCAN', async () => {
  const pest = '/pest/check/box/B1F-06', scale = '/scales/tag/' + 's'.repeat(32);
  for (const [access, expected, other] of [
    [{ pestOnly: true, pestAccess: true }, pest, scale],
    [{ scalesOnly: true, scalesAccess: true }, scale, pest],
    [{ scalesPage: true, scalesAccess: true, pestAccess: true }, scale, pest]
  ]) {
    for (const entry of ['header', 'desktop']) {
      let label = '/c/check1';
      const s = simulate({ ...access, entry, detect: () => [qr(label)] });
      s.click(s.start);
      await nextTurn();
      label = other;
      await s.step();
      assert.deepEqual([...s.destinations, ...s.pestPosts, ...s.scalePosts], []);
      label = expected;
      await s.step();
      assert.deepEqual([...s.pestPosts, ...s.scalePosts].map(p => p.label), [expected]);
    }
  }
});

test('mixed, unrelated and identical codes must be separated before prompting or changing pages', async () => {
  const pest = '/pest/check/box/B1F-06', scale = '/scales/tag/' + 's'.repeat(32);
  for (const [options, label] of [
    [{ entry: 'next' }, '/c/check1'],
    [{ pestOnly: true, pestAccess: true }, pest],
    [{ scalesOnly: true, scalesAccess: true }, scale],
    [{ scalesAccess: true, pestAccess: true }, '/c/check1']
  ]) {
    let values = [qr(label), qr('unrelated')];
    const s = simulate({ ...options, forms: [post(field('note', '草稿'))], detect: () => values });
    s.click(s.start);
    await nextTurn();
    assert.match(s.status.textContent, /一次只掃一張/);
    for (const second of [qr(label), qr(pest), qr(scale), { format: 'code_128', rawValue: '12345' }]) {
      values = [qr(label), second];
      await s.step();
      assert.match(s.status.textContent, /一次只掃一張/);
      assert.equal(s.draft.hidden, true);
      assert.equal(s.track.stopped, false);
      assert.deepEqual([...s.destinations, ...s.pestPosts, ...s.scalePosts], []);
    }
    values = [qr(label)];
    await s.step();
    assert.equal(s.draft.hidden, false);
    const caption = s.dialog.querySelector('[data-qr-discard] [data-i18n]');
    assert.match(caption.textContent, label === pest ? /病媒檢查表/ : label === scale ? /磅秤借還/ : /巡檢點/);
    s.click(s.keep);
    assert.deepEqual([...s.destinations, ...s.pestPosts, ...s.scalePosts], []);
  }
});

test('scale scanner ignores patrol, pest, malformed, ambiguous and external codes', async () => {
  const label = '/scales/tag/' + 'z'.repeat(32);
  let values = ['/c/check1'];
  const scan = simulate({scalesAccess: true, scalesPage: true, pestAccess: true, detect: () => values.map(qr)});
  scan.click(scan.start);
  await nextTurn();
  for (values of [['/pest/check/lamp/1F-01'], [label + '?a=1'], [label.slice(0,-1)],
      ['https://other.test' + label], [label, '/c/check1'], [label, label.replace('z', 'a')]]) {
    await scan.step();
    assert.deepEqual(scan.scalePosts, []);
    assert.deepEqual(scan.pestPosts, []);
    assert.deepEqual(scan.destinations, []);
  }
  values = [label];
  await scan.step();
  assert.deepEqual(scan.scalePosts, [{label, csrf_token:'test-token'}]);
  assert.equal(scan.track.stopped, true);
});

test('only an authorized same-origin pest label is posted with the scan form CSRF; no raw URL or offline navigation', async () => {
  const path = '/pest/check/lamp/B1F-01';
  for (const [raw, allowed] of [[origin + path, true], ['/pest/check/bait/1F-33', true],
    ['https://other.example' + path, false], [path + '?redirect=//other.example', false],
    ['/pest/check/box/../1F-01', false], ['/pest/check/unknown/1F-01', false]]) {
    const scan = simulate({ pestAccess: true, detect: () => [qr(raw)], route: () => assert.fail('pest label used offline routing') });
    scan.click(scan.start);
    await nextTurn();
    assert.deepEqual(scan.destinations, []);
    assert.deepEqual(scan.pestPosts, allowed ? [{ label: new URL(raw, origin).pathname, csrf_token: 'test-token' }] : []);
    if (allowed) assert.equal(scan.track.stopped, true);
  }
  const denied = simulate({ detect: () => [qr(path)] });
  denied.click(denied.start);
  await nextTurn();
  assert.deepEqual(denied.destinations, []);
  assert.deepEqual(denied.pestPosts, []);
});

test('an auditor can scan a pest label after a patrol label is ignored', async () => {
  const path = '/pest/check/box/1F-01';
  let value = '/c/a-patrol-token';
  const scan = simulate({ pestAccess: true, pestOnly: true, detect: () => [qr(value)], route: () => '/offline' });
  scan.click(scan.start);
  await nextTurn();
  assert.deepEqual(scan.destinations, []);
  assert.match(scan.status.textContent, /病媒設備/);
  value = origin + path;
  await scan.step();
  assert.deepEqual(scan.destinations, []);
  assert.deepEqual(scan.pestPosts.map(post => post.label), [path]);
});

test('new pest prefixes are bounded and still require the exact site and label path', async () => {
  const prefix = '/pest/check/box/';
  let value = 'https://other.example' + prefix + 'B2F-01';
  const s = simulate({ pestAccess: true, pestOnly: true, detect: () => [qr(value)] });
  s.click(s.start);
  await nextTurn();
  for (const bad of ['-01', '123456789-01', 'Ab-01', '1F_2-01', '5F-1', '5F-001', 'B2F-01?', 'B2F-01#']) {
    value = prefix + bad;
    await s.step();
    assert.deepEqual(s.pestPosts, []);
  }
  value = origin + prefix + 'ABCDEF09-99';
  await s.step();
  assert.deepEqual(s.pestPosts.map(post => post.label), [prefix + 'ABCDEF09-99']);
});

for (const problem of ['missing form', 'wrong method', 'wrong action', 'missing label', 'submit error']) {
  test('pest scan keeps its refresh prompt open without GET fallback on ' + problem, async () => {
    const s = simulate({ pestAccess: true, detect: () => [qr('/pest/check/lamp/1F-01')],
      noScanForm: problem === 'missing form', submitError: problem === 'submit error' });
    if (problem === 'wrong method') s.scanForm.method = 'get';
    if (problem === 'wrong action') s.scanForm.action = origin + '/pest/check/lamp/1F-01';
    if (problem === 'missing label') s.scanForm.elements.shift();
    s.click(s.start);
    await nextTurn();
    assert.equal(s.dialog.open, true);
    assert.equal(s.track.stopped, true);
    assert.match(s.status.textContent, /重新整理/);
    assert.deepEqual(s.pestPosts, []);
    assert.deepEqual(s.destinations, []);
  });
}

test('rescanning preserved pest answers only posts a different label after explicit discard', async () => {
  const current = '/pest/check/lamp/1F-01', next = '/pest/check/bait/1F-01';
  const form = post({ type: 'radio', name: 'q1', checked: true, defaultChecked: true });
  form.classList = { contains: name => name === 'pest-form' };
  let scanned = current, allowed = 0;
  const s = simulate({ pestPage: true, pestAccess: true, pathname: current, forms: [form],
    detect: () => [qr(scanned)], legacySubmit: true, delayedClose: true,
    route: () => assert.fail('pest label used offline routing'), allowNavigation: () => allowed++ });
  s.click(s.start);
  await nextTurn();
  assert.equal(s.discard.hidden, true);
  s.click(s.discard);
  assert.deepEqual(s.pestPosts, []);
  s.click(s.keep);
  scanned = next;
  s.click(s.start);
  await nextTurn();
  assert.equal(s.discard.hidden, false);
  assert.equal(allowed, 0);
  s.click(s.discard);
  s.dialog.dispatchEvent(new Event('close'));
  s.click(s.discard);
  assert.equal(allowed, 1);
  assert.deepEqual(s.destinations, []);
  assert.deepEqual(s.pestPosts.map(post => post.label), [next]);
});

test('a hidden page drops a late pest camera result before submitting a scan', async () => {
  const read = delayed(), s = simulate({ pestAccess: true, detect: () => read.promise });
  s.click(s.start);
  await nextTurn();
  s.document.hidden = true;
  s.document.dispatchEvent(new Event('visibilitychange'));
  read.resolve([qr('/pest/check/box/1F-01')]);
  await nextTurn();
  assert.deepEqual(s.pestPosts, []);
  assert.deepEqual(s.destinations, []);
});

for (const selected of ['id', 'vi']) {
  test('scanner errors localize to ' + selected + ' and restore default Chinese without restarting the camera', async () => {
    const catalog = JSON.parse(fs.readFileSync(path.join(staticDir, '../locales/client.json'), 'utf8'));
    let locale = selected;
    const i18n = { t(source) { return catalog[source]?.[locale] || source; }, getLocale() { return locale; } };
    const s = simulate({ unsupported: true, executor: true, i18n });
    s.click(s.start); await nextTurn();
    const original = '此瀏覽器無法開啟相機。請用手機內建相機掃描巡檢點 QR Code。';
    assert.equal(s.status.textContent, catalog[original][selected]); assert.equal(s.englishStatus.hidden, true);
    locale = 'zh-Hant'; s.document.dispatchEvent(new Event('patrol:locale-changed'));
    assert.equal(s.status.textContent, original); assert.equal(s.englishStatus.hidden, false);
    assert.equal(s.constraints.length, 0); assert.equal(s.destinations.length, 0);
  });
}

for (const failure of ['missing API', 'throwing API']) {
  test('SCAN stays ready with a safe modal fallback for ' + failure, async () => {
    const s = simulate({ noDialogAPI: failure === 'missing API', throwModal: failure === 'throwing API',
      backgroundAria: 'false', detect: () => [] });
    assert.ok(s.starts.every(button => !button.hidden && button.getAttribute('data-qr-ready') === 'true'));
    assert.equal(s.constraints.length, 0);
    s.click(s.starts[2]); await nextTurn();
    assert.equal(s.dialog.getAttribute('data-qr-fallback-open'), 'true');
    assert.equal(s.dialog.getAttribute('aria-modal'), 'true');
    assert.equal(s.document.body.classList.contains('scanner-fallback-open'), true);
    assert.equal(s.document.body.children.filter(child => child.className === 'scanner-fallback-backdrop').length, 1);
    assert.equal(s.background.getAttribute('aria-hidden'), 'true'); assert.equal(s.background.inert, true);
    assert.equal(s.document.activeElement, s.close); assert.equal(s.video.srcObject, s.stream);
    s.click(s.close);
    assert.equal(s.track.stopped, true); assert.equal(s.video.srcObject, null);
    assert.equal(s.dialog.open, false); assert.equal(s.dialog.getAttribute('data-qr-fallback-open'), null);
    assert.equal(s.background.getAttribute('aria-hidden'), 'false'); assert.equal(s.background.inert, false);
    assert.equal(s.document.body.classList.contains('scanner-fallback-open'), false);
    assert.equal(s.document.body.children.length, 2); assert.equal(s.document.activeElement, s.starts[2]);
  });
}

test('fallback traps keyboard focus, stops on Escape and restores background accessibility', async () => {
  const s = simulate({ noDialogAPI: true, acquire: async () => { throw new Error('busy'); } });
  s.click(s.start); await nextTurn();
  function key(name, shiftKey = false) {
    const e = new Event('keydown', { cancelable: true }); Object.assign(e, { key: name, shiftKey });
    s.document.dispatchEvent(e); return e;
  }
  assert.equal(s.retry.hidden, false);
  assert.equal(key('Tab', true).defaultPrevented, true); assert.equal(s.document.activeElement, s.retry);
  assert.equal(key('Tab').defaultPrevented, true); assert.equal(s.document.activeElement, s.close);
  s.background.focus();
  const focus = new Event('focusin'); Object.defineProperty(focus, 'target', { value: s.background });
  s.document.dispatchEvent(focus); assert.equal(s.document.activeElement, s.close);
  assert.equal(key('Escape').defaultPrevented, true);
  assert.equal(s.dialog.open, false); assert.equal(s.document.activeElement, s.start);
  assert.equal(s.background.getAttribute('aria-hidden'), null); assert.equal(s.background.inert, false);
});

test('missing dialog and camera APIs keep SCAN visible and show a usable alternative', () => {
  const s = simulate({ noDialogAPI: true, unsupported: true });
  assert.equal(s.start.hidden, false);
  s.click(s.start);
  assert.equal(s.dialog.open, true); assert.match(s.status.textContent, /手機內建相機/);
  assert.equal(s.constraints.length, 0); s.click(s.close); assert.equal(s.dialog.open, false);
});

for (const currentScript of [null, { src: '' }, { src: 'not a valid script URL' }]) {
  test('decoder readiness does not depend on currentScript ' + JSON.stringify(currentScript), async () => {
    const s = simulate({ currentScript, noDialogAPI: true,
      loadScript(script, context) { context.jsQR = () => ({ data: '/c/fallback' }); script.onload(); } });
    assert.equal(s.start.hidden, false); s.click(s.start); await nextTurn();
    assert.deepEqual(s.requests, [origin + '/static/vendor/jsqr-1.4.0.js']);
    assert.deepEqual(s.destinations, ['/c/fallback']); assert.equal(s.track.stopped, true);
  });
}

test('fallback preserves drafts, only explicit discard navigates, and late camera grants are stopped', async () => {
  const s = simulate({ noDialogAPI: true, forms: [post(field('note', '現場草稿'))], detect: () => [qr('/c/next')] });
  s.click(s.start); await nextTurn();
  assert.equal(s.draft.hidden, false); assert.equal(s.document.activeElement, s.keep);
  s.click(s.keep); assert.deepEqual(s.destinations, []);
  s.click(s.start); await nextTurn(); s.click(s.discard); s.click(s.discard);
  assert.deepEqual(s.destinations, ['/c/next']); assert.equal(s.background.inert, false);
  const permission = delayed();
  const t = simulate({ noDialogAPI: true, acquire: () => permission.promise });
  t.click(t.start); t.document.hidden = true; t.document.dispatchEvent(new Event('visibilitychange'));
  permission.resolve(t.stream); await nextTurn();
  assert.equal(t.track.stopped, true); assert.equal(t.video.srcObject, null);
  assert.equal(t.dialog.open, false); assert.equal(t.background.inert, false);
});

for (const interruption of ['new scan', 'background', 'pagehide']) {
  test('fallback delayed route cannot navigate after ' + interruption, async () => {
    const routing = delayed(); let first = true;
    const s = simulate({ noDialogAPI: true, detect: () => first ? (first = false, [qr('/c/next')]) : [], route: () => routing.promise });
    s.click(s.start); await nextTurn();
    if (interruption === 'new scan') s.click(s.start);
    else if (interruption === 'background') { s.document.hidden = true; s.document.dispatchEvent(new Event('visibilitychange')); }
    else s.window.dispatchEvent(new Event('pagehide'));
    routing.resolve('/offline?point=next'); await nextTurn();
    assert.deepEqual(s.destinations, []);
  });
}

test('opens only after user action, reads rear camera without audio, and navigates once', async () => {
  let labels = [qr(origin + '/c/aB0_-'), qr('/c/aB0_-')];
  const s = simulate({ detect: () => labels });
  assert.equal(s.start.hidden, false);
  assert.equal(s.constraints.length, 0);
  s.click(s.start);
  await nextTurn();
  assert.equal(s.constraints[0].video.facingMode.ideal, 'environment');
  assert.equal(s.constraints[0].audio, false);
  assert.deepEqual(s.destinations, []);
  assert.match(s.status.textContent, /一次只掃一張/);
  labels = [labels[0]];
  await s.step();
  assert.deepEqual(s.destinations, ['/c/aB0_-']);
  assert.equal(s.track.stopped, true);
  assert.equal(s.video.srcObject, null);
  assert.equal(s.timers.size, 0);
  assert.deepEqual(s.requests, []);
});

test('all entries open the same camera and closing returns focus to the actual entry, even after retry', async () => {
  let attempt = 0;
  const s = simulate({ acquire: stream => {
    if (++attempt === 1) return Promise.reject(new Error('busy'));
    return Promise.resolve(stream);
  }, detect: () => [] });
  assert.ok(s.starts.every(button => button.hidden === false));
  const next = s.starts[2];
  s.click(next);
  await nextTurn();
  assert.equal(s.retry.hidden, false);
  s.click(s.retry);
  await nextTurn();
  s.click(s.close);
  assert.equal(next.focused, true);
  assert.equal(s.start.focused, false);
  s.click(s.starts[1]);
  await nextTurn();
  s.click(s.close);
  assert.equal(s.starts[1].focused, true);
});

const field = (name, value, defaultValue = '') => ({ tagName: 'INPUT', type: 'text', name, value, defaultValue });
const post = (...elements) => ({ method: 'post', elements });
const selectOne = (selectedIndex, explicitDefault = -1) => ({
  name: 'frequency', type: 'select-one', selectedIndex, size: 0, options: [0, 1].map(index => ({
    defaultSelected: index === explicitDefault, matches: () => false
  }))
});

test('offline confirmation keeps same-point notes and photos and asks before routing elsewhere', async () => {
  let scanned = '/c/current';
  const routed = [];
  const offlineForm = post(field('note', '離線草稿'), { type: 'file', name: 'photos', files: [{}] });
  offlineForm.dataset = { pointPath: '/c/current' };
  const s = simulate({ pathname: '/offline', offlineForm, forms: [offlineForm], detect: () => [qr(scanned)],
    route: async path => { routed.push(path); return '/offline?point=' + path.slice(3); } });
  s.click(s.start);
  await nextTurn();
  assert.equal(s.draft.hidden, false);
  assert.equal(s.discard.hidden, true);
  assert.match(s.status.textContent, /同一個點位/);
  s.click(s.discard);
  await nextTurn();
  assert.deepEqual(routed, []);
  s.click(s.keep);
  scanned = '/c/next';
  s.click(s.start);
  await nextTurn();
  assert.equal(s.discard.hidden, false);
  assert.deepEqual(routed, []);
  s.click(s.discard);
  s.click(s.discard);
  await nextTurn();
  assert.deepEqual(routed, ['/c/next']);
  assert.deepEqual(s.destinations, ['/offline?point=next']);
  assert.equal(offlineForm.elements[0].value, '離線草稿');
  assert.equal(offlineForm.elements[1].files.length, 1);
});

test('offline routing waits for its destination after stopping the camera', async () => {
  const routeResult = delayed();
  const routed = [];
  const s = simulate({ detect: () => [qr('/c/next')], route: path => { routed.push(path); return routeResult.promise; } });
  s.click(s.start);
  await nextTurn();
  assert.equal(s.dialog.open, false);
  assert.equal(s.track.stopped, true);
  assert.deepEqual(routed, ['/c/next']);
  assert.deepEqual(s.destinations, []);
  routeResult.resolve('/offline?point=next');
  await nextTurn();
  assert.deepEqual(s.destinations, ['/offline?point=next']);
});

test('the queued native dialog close event preserves a pending offline destination', async () => {
  const routing = delayed();
  const s = simulate({ delayedClose: true, detect: () => [qr('/c/next')], route: () => routing.promise });
  s.click(s.start);
  await nextTurn();
  assert.equal(s.dialog.open, false);
  assert.deepEqual(s.destinations, []);
  s.dialog.dispatchEvent(new Event('close'));
  routing.resolve('/offline?point=next');
  await nextTurn();
  assert.deepEqual(s.destinations, ['/offline?point=next']);
});

test('confirmed discard releases the leave guard only when its destination is ready', async () => {
  const routing = delayed();
  let allowed = 0;
  const s = simulate({ delayedClose: true, forms: [post(field('note', 'draft'))],
    detect: () => [qr('/c/next')], route: () => routing.promise, allowNavigation: () => { allowed++; } });
  s.click(s.start);
  await nextTurn();
  s.click(s.discard);
  s.dialog.dispatchEvent(new Event('close'));
  assert.equal(allowed, 0);
  routing.resolve('/offline?point=next');
  await nextTurn();
  assert.equal(allowed, 1);
  assert.deepEqual(s.destinations, ['/offline?point=next']);
});

test('an interrupted discard route retains the leave guard and its draft', async () => {
  const routing = delayed();
  let allowed = 0;
  const s = simulate({ forms: [post(field('note', 'draft'))], detect: () => [qr('/c/next')],
    route: () => routing.promise, allowNavigation: () => { allowed++; } });
  s.click(s.start);
  await nextTurn();
  s.click(s.discard);
  s.document.hidden = true;
  s.document.dispatchEvent(new Event('visibilitychange'));
  routing.resolve('/offline?point=next');
  await nextTurn();
  assert.equal(allowed, 0);
  assert.deepEqual(s.destinations, []);
});

for (const interruption of ['new scan', 'background', 'pagehide']) {
  test('a delayed offline route cannot navigate after ' + interruption, async () => {
    const routing = delayed();
    let first = true;
    const s = simulate({ detect: () => first ? (first = false, [qr('/c/next')]) : [], route: () => routing.promise });
    s.click(s.start);
    await nextTurn();
    assert.equal(s.dialog.open, false);
    if (interruption === 'new scan') s.click(s.start);
    else if (interruption === 'background') {
      s.document.hidden = true;
      s.document.dispatchEvent(new Event('visibilitychange'));
    } else s.window.dispatchEvent(new Event('pagehide'));
    routing.resolve('/offline?point=next');
    await nextTurn();
    assert.deepEqual(s.destinations, []);
  });
}

test('an unavailable offline helper preserves normal navigation and cannot redirect to another origin', async () => {
  const failed = simulate({ detect: () => [qr('/c/next')], route: async () => { throw new Error('storage'); } });
  failed.click(failed.start);
  await nextTurn();
  assert.deepEqual(failed.destinations, ['/c/next']);
  const untrusted = simulate({ detect: () => [qr('/c/next')], route: async () => 'https://elsewhere.test/offline?point=next' });
  untrusted.click(untrusted.start);
  await nextTurn();
  assert.deepEqual(untrusted.destinations, []);
});

for (const [kind, input] of [
  ['typed note', field('note', '異常')],
  ['restored note after server rejection', field('note', '保留內容', '保留內容')],
  ['restored abnormal flag', { type: 'checkbox', name: 'is_abnormal', checked: true, defaultChecked: true }],
  ['photo without text', { type: 'file', name: 'photos', files: [{}] }],
  ['new device label', field('label', '工作用手機')],
  ['changed admin point name', field('name', '新位置', '原位置')],
  ['changed implicit-default frequency', selectOne(1)],
  ['changed active flag', { type: 'checkbox', name: 'active', checked: false, defaultChecked: true }]
]) {
  test(kind + ' is retained on cancel; explicit discard can navigate exactly once', async () => {
    const s = simulate({ forms: [post(input)], detect: () => [qr('/c/next')] });
    s.click(s.starts[2]);
    await nextTurn();
    assert.equal(s.track.stopped, true);
    assert.equal(s.video.srcObject, null);
    assert.equal(s.draft.hidden, false);
    assert.equal(s.keep.focused, true);
    assert.deepEqual(s.destinations, []);
    s.click(s.keep);
    s.click(s.discard); // Late event after cancellation.
    assert.equal(s.draft.hidden, true);
    assert.equal(s.starts[2].focused, true);
    assert.deepEqual(s.destinations, []);
    s.click(s.starts[1]);
    await nextTurn();
    assert.equal(s.draft.hidden, false, 'the original form still has its draft');
    s.click(s.discard);
    s.click(s.discard);
    assert.deepEqual(s.destinations, ['/c/next']);
  });
}

test('clean or reverted form values, hidden state and GET report filters never interrupt a scan', async () => {
  const forms = [
    { method: 'get', elements: [field('date', '2026-11-04', '2026-11-03')] },
    post(field('name', '原位置', '原位置'), field('note', ''), selectOne(0), selectOne(1, 1),
      { type: 'hidden', name: 'csrf_token', value: 'token', defaultValue: '' },
      { type: 'checkbox', name: 'is_abnormal', checked: false }, { type: 'file', name: 'photos', files: [] })
  ];
  const s = simulate({ forms, detect: () => [qr('/c/already-completed')] });
  s.click(s.starts[2]);
  await nextTurn();
  assert.equal(s.draft.hidden, true);
  assert.deepEqual(s.destinations, ['/c/already-completed']);
});

test('backgrounding while a draft decision is pending prevents a late discard from navigating', async () => {
  const s = simulate({ forms: [post(field('note', '保留'))], detect: () => [qr('/c/other')] });
  s.click(s.start);
  await nextTurn();
  assert.equal(s.draft.hidden, false);
  s.document.hidden = true;
  s.document.dispatchEvent(new Event('visibilitychange'));
  s.document.hidden = false;
  s.click(s.discard);
  assert.equal(s.dialog.open, false);
  assert.deepEqual(s.destinations, []);
});

test('rescanning the current report preserves notes and photos, including after a rejected POST', async () => {
  for (const pathname of ['/c/current', '/c/current/confirm']) {
    let scanned = '/c/current';
    const forms = [post(field('note', '等待確認'), { type: 'file', name: 'photos', files: [{}] })];
    const s = simulate({ pathname, forms, detect: () => [qr(scanned)] });
    s.click(s.start);
    await nextTurn();
    assert.equal(s.track.stopped, true);
    assert.equal(s.draft.hidden, false);
    assert.equal(s.discard.hidden, true);
    assert.match(s.status.textContent, /同一個點位/);
    s.click(s.discard);
    assert.deepEqual(s.destinations, []);
    s.click(s.keep);
    scanned = '/c/different';
    s.click(s.start);
    await nextTurn();
    assert.equal(s.discard.hidden, false);
    s.click(s.discard);
    assert.deepEqual(s.destinations, [scanned]);
  }
});

test('does not start a camera during an in-flight form submission', async () => {
  const s = simulate({ submitting: true, detect: () => [qr('/c/other')] });
  s.click(s.start);
  await nextTurn();
  assert.match(s.status.textContent, /正在送出/);
  assert.equal(s.constraints.length, 0);
  assert.deepEqual(s.destinations, []);
});

test('rescanning while waiting for the next execution preserves the carried check-in draft', async () => {
  for (const [name, value] of [['note', '上一時段的現場備註'], ['is_abnormal', 'on']]) {
    let scanned = '/c/point';
    const form = post({ type: 'hidden', name: 'draft_point', value: '12' },
                      { type: 'hidden', name, value });
    form.id = 'handoff-recheck';
    const s = simulate({ forms: [form], pathname: '/c/point/confirm', detect: () => [qr(scanned)] });
    s.click(s.start);
    await nextTurn();
    assert.deepEqual(s.destinations, []);
    assert.equal(s.keep.focused, true);
    assert.equal(s.discard.hidden, true);
    s.click(s.keep);
    scanned = '/c/next';
    s.click(s.start);
    await nextTurn();
    assert.deepEqual(s.destinations, []);
    assert.equal(s.discard.hidden, false);
    s.click(s.discard);
    assert.deepEqual(s.destinations, ['/c/next']);
  }
});

test('rejects untrusted, malformed, non-QR and ambiguous readings and keeps scanning', async () => {
  const invalid = ['https://elsewhere.test/c/t', '//patrol.example.test/c/t', 'http://patrol.example.test/c/t',
    origin + ':8443/c/t', 'https://x@patrol.example.test/c/t', 'https://%70atrol.example.test/c/t', origin + '/a/../c/t', '/c/%61',
    '/c/../logout', '/c/t/confirm', '/c/t?next=abc', '/c/t#', ' /c/t', '/c/' + 'a'.repeat(101),
    origin + '\\c\\t', 'javascript:alert(0)', 'data:text/html,hello', '/C/t'];
  const batches = [...invalid.map(value => [qr(value)]), [{ format: 'code_128', rawValue: '/c/bad' }],
    [qr('/c/one'), qr('/c/two')], [qr('/c/' + 'x'.repeat(100))]];
  const s = simulate({ detect: () => batches.shift() });
  s.click(s.start);
  await nextTurn();
  assert.deepEqual(s.destinations, []);
  assert.match(s.status.textContent, /不是本站/);
  for (let i = 0; i < invalid.length; i++) {
    await s.step();
    assert.deepEqual(s.destinations, []);
    assert.match(s.status.textContent, /不是本站/);
  }
  await s.step();
  assert.deepEqual(s.destinations, []);
  assert.match(s.status.textContent, /一次只掃一張/);
  await s.step();
  assert.deepEqual(s.destinations, ['/c/' + 'x'.repeat(100)]);
});

test('late camera permission after closure cannot attach the old stream to a reopened dialog', async () => {
  const permission = delayed();
  let requests = 0;
  const s = simulate({ acquire: stream => ++requests === 1 ? permission.promise : Promise.resolve(stream), detect: () => [] });
  s.click(s.start);
  s.click(s.close);
  s.click(s.start);
  await nextTurn();
  let oldStopped = false;
  permission.resolve({ getTracks: () => [{ stop() { oldStopped = true; } }] });
  await nextTurn();
  assert.equal(oldStopped, true);
  assert.equal(s.video.srcObject, s.stream);
  assert.equal(s.track.stopped, false);
  assert.equal(s.timers.size, 1);
  const cancel = new Event('cancel', { cancelable: true });
  s.dialog.dispatchEvent(cancel);
  assert.equal(cancel.defaultPrevented, true);
  assert.equal(s.track.stopped, true);
  assert.equal(s.start.focused, true);
});

for (const cause of ['visibilitychange', 'pagehide', 'close']) {
  test(cause + ' during native detection discards the result and releases the camera', async () => {
    const reading = delayed();
    const s = simulate({ detect: () => reading.promise });
    s.click(s.start);
    await nextTurn();
    assert.deepEqual([...s.timers.values()].map(task => task.delay), [1200], 'only the native watchdog may run');
    if (cause === 'visibilitychange') {
      s.document.hidden = true;
      s.document.dispatchEvent(new Event(cause));
    } else if (cause === 'pagehide') s.window.dispatchEvent(new Event(cause));
    else s.click(s.close);
    reading.resolve([qr('/c/expired')]);
    await nextTurn();
    assert.equal(s.track.stopped, true);
    assert.equal(s.video.srcObject, null);
    assert.deepEqual(s.destinations, []);
    assert.equal(s.timers.size, 0);
  });
}

test('permission denial and disconnected cameras explain recovery, no camera API offers system camera', async () => {
  const s = simulate({ executor: true, acquire: async () => { throw Object.assign(new Error(), { name: 'NotAllowedError' }); } });
  s.click(s.start);
  assert.match(s.englishStatus.textContent, /Allow/);
  await nextTurn();
  assert.equal(s.retry.hidden, false);
  assert.match(s.status.textContent, /權限/);
  assert.match(s.englishStatus.textContent, /browser settings.*Retry/);
  assert.deepEqual(s.requests, []);
  const t = simulate({ executor: true, detect: () => [] });
  t.click(t.start);
  await nextTurn();
  assert.match(t.englishStatus.textContent, /one QR code/);
  t.track.dispatchEvent(new Event('ended'));
  assert.match(t.englishStatus.textContent, /Camera stopped.*Retry/);
  assert.equal(t.retry.hidden, false);
  assert.equal(t.timers.size, 0);
  assert.equal(t.video.srcObject, null);
  const u = simulate({ unsupported: true });
  u.click(u.start);
  assert.match(u.status.textContent, /手機內建相機/);
  assert.equal(u.constraints.length, 0);
});

test('runtime native failure falls back locally and bounds pixel processing', async () => {
  const s = simulate({ width: 4000, height: 3000, detect() { throw new Error('native failure'); },
    loadScript(script, context) { context.jsQR = () => ({ data: '/c/fallback' }); script.onload(); } });
  s.click(s.start);
  await nextTurn();
  assert.deepEqual(s.frames, [[960, 720]]);
  assert.equal(s.requests.length, 1);
  assert.deepEqual(s.destinations, ['/c/fallback']);
});

function auditorFrame() {
  // _qr_bytes('https://patrol.example.test/pest/check/box/1F-01'), one bit per
  // module with padded rows, including the original four-module quiet zone.
  const bits = Buffer.from(
    '//////+A//////+A//////+A//////+A8BVdnAeA99H6HfeA9FXgDReA9Fz+hReA9FVJbReA99rbbfeA8BVVVAeA' +
    '//4+d/+A9gLI00eA9S/sjx+A/sFBAweA/XzL8MeA/cIQTP+A9z3yg9+A8IRz/b+A8m2My5eA/Vge2D+A/f6mWVeA' +
    '+w1GgIeA8/WQ+weA+hSPVr+A9/zVZn+A9ZejhQeA9m5R51+A8AQucCeA//ZFx1+A8BDsBV+A99FnZw+A9FNpIHeA' +
    '9FX7EseA9FlzAkeA99on7geA8BC75H+A//////+A//////+A//////+A//////+A', 'base64');
  const width = 41 * 4;
  const pixels = new Uint8ClampedArray(width * width * 4).fill(255);
  for (let y = 0; y < width; y++) for (let x = 0; x < width; x++) {
    const byte = bits[(y >> 2) * 6 + (x >> 5)];
    if (byte & (128 >> ((x >> 2) % 8))) continue;
    const offset = (y * width + x) * 4;
    pixels.fill(0, offset, offset + 3);
  }
  return { width, height: width, pixels, pestAccess: true, pestOnly: true, pestPage: true };
}

test('real pest label scans locally if native detection advertises QR but always returns empty', async () => {
  const s = simulate({ ...auditorFrame(), detect: () => [] });
  s.click(s.start);
  await nextTurn();
  assert.equal(s.requests.length, 0);
  await s.step();
  assert.equal(s.frames.length, 0);
  await s.step();
  assert.equal(s.requests.length, 1);
  assert.deepEqual(s.pestPosts, [{ label: '/pest/check/box/1F-01', csrf_token: 'test-token' }]);
  assert.equal(s.track.stopped, true);
  assert.equal(s.timers.size, 0);
});

for (const hung of ['formats', 'detect']) {
  test('hung native ' + hung + ' falls back and ignores late results', async () => {
    const late = delayed();
    const s = simulate({ ...auditorFrame(), formats: hung === 'formats' ? late.promise : ['qr_code'],
      detect: () => late.promise });
    s.click(s.start);
    await nextTurn();
    assert.deepEqual([...s.timers.values()].map(task => task.delay), [1200]);
    await s.step();
    late.resolve(hung === 'formats' ? ['qr_code'] : [qr('/pest/check/box/1F-02')]);
    await nextTurn();
    assert.deepEqual(s.pestPosts.map(post => post.label), ['/pest/check/box/1F-01']);
    assert.equal(s.timers.size, 0);
  });
}

test('backup decoder cannot override a native multi-code, cross-origin or wrong-workspace frame', async () => {
  let codes = [];
  const first = '/pest/check/box/1F-01';
  const s = simulate({ ...auditorFrame(), detect: () => codes });
  s.click(s.start);
  await nextTurn();
  await s.step();
  for (codes of [[qr(first), qr(first)], [qr('https://other.example' + first)], [qr('/c/q')]]) {
    await s.step();
    assert.equal(s.frames.length, 0);
    assert.equal(s.pestPosts.length, 0);
  }
  codes = [qr(origin + '/pest/check/box/B2F-01')];
  await s.step();
  assert.deepEqual(s.pestPosts.map(post => post.label), ['/pest/check/box/B2F-01']);
});

test('backup decoder checks only one in three misses, gives focus advice and preserves a draft', async () => {
  let result;
  const s = simulate({ ...auditorFrame(), detect: () => [], forms: [post(field('note', '草稿'))],
    loadScript(script, context) { context.jsQR = () => result; script.onload(); } });
  s.click(s.start);
  await nextTurn();
  for (let i = 1; i < 15; i++) await s.step();
  assert.equal(s.frames.length, 5);
  assert.match(s.status.textContent, /重新對焦/);
  result = { data: '/pest/check/bait/5F-01' };
  for (let i = 0; i < 3; i++) await s.step();
  assert.equal(s.draft.hidden, false);
  assert.equal(s.pestPosts.length, 0);
  s.click(s.discard);
  assert.deepEqual(s.pestPosts.map(post => post.label), [result.data]);
});

test('a slow backup script does not block native detection or post after scanner closure', async () => {
  let finishLoad;
  let codes = [];
  const s = simulate({ ...auditorFrame(), detect: () => codes, loadScript(script, context) {
    finishLoad = () => { context.jsQR = () => ({ data: '/pest/check/box/1F-01' }); script.onload(); };
  } });
  s.click(s.start);
  await nextTurn();
  await s.step();
  await s.step();
  codes = [qr('/pest/check/box/1F-02')];
  await s.step();
  finishLoad();
  await nextTurn();
  assert.equal(s.frames.length, 0);
  assert.deepEqual(s.pestPosts.map(post => post.label), ['/pest/check/box/1F-02']);
});

test('backup loading failure does not stop native detection or retry on every frame', async () => {
  let loads = 0;
  const s = simulate({ pestOnly: true, pestAccess: true, detect: () => [], loadScript(script, context) {
    if (++loads === 1) return script.onerror();
    context.jsQR = () => ({ data: '/pest/check/bait/1F-09' });
    script.onload();
  } });
  s.click(s.start);
  await nextTurn();
  for (let i = 1; i < 31; i++) await s.step();
  assert.equal(loads, 1);
  assert.equal(s.track.stopped, false);
  await s.step();
  await s.step();
  assert.equal(loads, 2);
  assert.deepEqual(s.pestPosts.map(post => post.label), ['/pest/check/bait/1F-09']);
});

test('failed local decoder can be retried and loading after close cannot navigate', async () => {
  let loads = 0;
  let finishLoad;
  const s = simulate({ loadScript(script, context) {
    if (++loads === 1) script.onerror();
    else finishLoad = () => { context.jsQR = () => ({ data: '/c/late' }); script.onload(); };
  } });
  s.click(s.start);
  await nextTurn();
  assert.equal(s.retry.hidden, false);
  assert.equal(s.video.srcObject, null);
  s.click(s.retry);
  await nextTurn();
  s.click(s.close);
  finishLoad();
  await nextTurn();
  assert.deepEqual(s.destinations, []);
  assert.equal(loads, 2);
});

function patrolMatrix(moduleSize = 4) {
  // Actual QR matrix for /c/QR_42-X, error correction M, with a four-module quiet zone.
  const rows = [
    '111111100000001111111','100000101000101000001','101110100010001011101','101110100111101011101',
    '101110101111101011101','100000100001001000001','111111101010101111111','000000000010000000000',
    '101010100000100010010','011000000011010011011','010110111001000011011','111100001001110101001',
    '111000101111000110010','000000001010001010111','111111100010111011001','100000100000000010011',
    '101110101010111101100','101110100011011001010','101110101101001111101','100000100101110110010',
    '111111101001001011111'
  ];
  const size = (rows.length + 8) * moduleSize;
  const pixels = new Uint8ClampedArray(size * size * 4).fill(255);
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    if (rows[Math.floor(y / moduleSize) - 4]?.[Math.floor(x / moduleSize) - 4] !== '1') continue;
    const index = (y * size + x) * 4;
    pixels.fill(0, index, index + 3);
  }
  return {size, pixels};
}

test('non-QR native detector falls back to bundled jsQR and decodes a real patrol QR', async () => {
  const {size, pixels} = patrolMatrix();
  const s = simulate({ width: size, height: size, pixels, formats: ['code_128'],
    detect() { assert.fail('unsupported QR native detector was used'); } });
  s.click(s.start);
  await nextTurn();
  assert.equal(s.requests.length, 1);
  assert.deepEqual(s.destinations, ['/c/QR_42-X']);
});

test('bundled jsQR detects two distinct prints of the same matrix in one frame', async () => {
  // Different apparent sizes let jsQR locate the first code unambiguously.
  const left = patrolMatrix(4), right = patrolMatrix(3);
  const width = left.size + right.size, height = left.size;
  const pixels = new Uint8ClampedArray(width * height * 4).fill(255);
  for (const [matrix, x] of [[left, 0], [right, left.size]]) {
    const stride = matrix.size * 4;
    for (let y = 0; y < matrix.size; y++) {
      pixels.set(matrix.pixels.subarray(y * stride, (y + 1) * stride), (y * width + x) * 4);
    }
  }
  const s = simulate({width, height, pixels});
  s.click(s.start);
  await nextTurn();
  assert.match(s.status.textContent, /一次只掃一張/);
  assert.deepEqual(s.destinations, []);
  assert.equal(s.track.stopped, false);
  for (let y = 0; y < height; y++) pixels.fill(255, (y * width + left.size) * 4, (y + 1) * width * 4);
  await s.step();
  assert.deepEqual(s.destinations, ['/c/QR_42-X']);
});
