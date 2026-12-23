// Run with node --test tests/test_production_scanner.test.cjs. No network or physical camera.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = ['qr-frame.js', 'production-scan.js'].map(name =>
  fs.readFileSync(path.join(__dirname, '../static', name), 'utf8')).join('\n');
const vm = require('node:vm');
const nextTurn = () => new Promise(resolve => setImmediate(resolve));
const element = props => Object.assign(new EventTarget(), props);
const click = node => node.dispatchEvent(new Event('click', { cancelable: true }));
const job = '/production/j/Cut_42';

function camera() {
  const track = element({ stopped: false, stop() { this.stopped = true; } });
  return { track, getTracks: () => [track], getVideoTracks: () => [track] };
}

function simulate({ rejected = false, acquire, initial = '0' } = {}) {
  const stream = camera(), start = element(), close = element(), link = element(), retry = element();
  const video = element({ videoWidth: 1280, videoHeight: 720, readyState: 2, async play() {}, pause() {} });
  const status = element({ childNodes: [], replaceChildren() { this.textContent = 'scan'; } });
  const field = { name: 'defect_quantity', type: 'number', value: initial };
  const targets = { video, '[data-scan-close]': close, '[data-scan-retry]': retry, '[data-scan-status]': status };
  const dialog = element({
    dataset: { entry: '/production/', job: '/production/j/QR_TOKEN', draft: rejected ? '1' : undefined },
    querySelector: key => targets[key], querySelectorAll: key => key === 'a[href]' ? [link] : [],
    showModal() { this.open = true; }, close() { this.open = false; }
  });
  const document = element({
    forms: [{ method: 'post', elements: [field] }], hidden: false, getElementById: () => dialog,
    querySelectorAll: () => [start],
    createElement: () => ({ getContext: () => ({
      drawImage() {}, getImageData: () => ({ data: [] }),
      beginPath() {}, moveTo() {}, lineTo() {}, closePath() {}, fill() {}
    }) })
  });
  const navigated = [], prompts = [], frames = [];
  const window = element({
    jsQR: () => frames.shift(), confirm(message) { prompts.push(message); return false; }
  });
  const timers = new Set();
  vm.runInNewContext(source, {
    document, window, navigator: { mediaDevices: { getUserMedia: acquire || (async () => stream) } },
    location: { origin: 'https://example.test', assign: path => navigated.push(path) },
    setTimeout(fn) { timers.add(fn); return fn; }, clearTimeout(fn) { timers.delete(fn); }
  });
  function frame(data, second) {
    const location = {
      topLeftCorner: {x:1, y:1}, topRightCorner: {x:20, y:1},
      bottomRightCorner: {x:20, y:20}, bottomLeftCorner: {x:1, y:20}
    };
    frames.push({ data, location }, second === undefined ? null : { data: second });
    const [read] = timers;
    timers.delete(read);
    read();
  }
  return { stream, start, close, retry, status, document, link, video, dialog, timers, field, navigated, prompts, frame };
}

test('a second label blocks manufacturing navigation and draft prompts until only one remains', async () => {
  const s = simulate();
  click(s.start);
  await nextTurn();
  s.field.value = '23';
  for (const other of ['/production/', '/production/j/Other', job, 'unrelated']) {
    s.frame(job, other);
    assert.match(s.status.textContent, /一次只掃一張.*nhiều nhãn/);
    assert.equal(s.dialog.open, true);
    assert.equal(s.stream.track.stopped, false);
    assert.deepEqual(s.prompts, []);
    assert.deepEqual(s.navigated, []);
  }
  s.field.value = '0';
  s.frame(job);
  assert.deepEqual(s.navigated, [job]);
  assert.equal(s.stream.track.stopped, true);
});

test('a rejected POST protects its restored quantities even without another keystroke', async () => {
  const s = simulate({ rejected: true, initial: '43' });
  click(s.start);
  await nextTurn();
  s.frame(job);
  assert.match(s.prompts[0], /尚未送出.*chưa gửi/);
  assert.deepEqual(s.navigated, []);
  assert.equal(s.stream.track.stopped, true);
});

test('manual selection after camera failure gives the same draft warning, except after reverting', async () => {
  const s = simulate({ acquire: async () => { throw new Error(); } });
  s.field.value = '12';
  click(s.start);
  await nextTurn();
  assert.equal(s.retry.hidden, false);
  assert.equal(click(s.link), false);
  assert.equal(s.dialog.open, false);
  assert.equal(s.prompts.length, 1);
  s.field.value = '0';
  click(s.start);
  await nextTurn();
  assert.equal(click(s.link), true);
  assert.equal(s.prompts.length, 1);
});

test('a frame queued between native dialog closure and its close event cannot navigate', async () => {
  const s = simulate();
  click(s.start);
  await nextTurn();
  s.dialog.open = false;
  s.frame(job);
  s.dialog.dispatchEvent(new Event('close'));
  assert.deepEqual(s.navigated, []);
  assert.equal(s.stream.track.stopped, true);
  assert.equal(s.timers.size, 0);
});

test('late camera permission never overrides a reopened scanner; only local production codes navigate', async () => {
  const first = camera(), second = camera();
  let release;
  const s = simulate({ acquire: () => release ? Promise.resolve(second) : new Promise(ok => { release = ok; }) });
  click(s.start);
  click(s.close);
  click(s.start);
  release(first);
  await nextTurn();
  assert.equal(first.track.stopped, true);
  assert.equal(s.video.srcObject, second);
  assert.equal(s.timers.size, 1);
  for (const invalid of ['https://other.test' + job, '/production/j/../logout', '/c/scan', job + '?foo']) {
    s.frame(invalid);
    assert.deepEqual(s.navigated, []);
  }
  s.frame('https://example.test' + job);
  assert.deepEqual(s.navigated, [job]);
  assert.equal(second.track.stopped, true);
  assert.equal(s.timers.size, 0);
});
