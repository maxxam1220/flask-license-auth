/* Pure local catalog/runtime validation; no network or production data. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '..');
// Mirror i18n.public_messages(): all public UI packs are merged in filename
// order, while private point names remain in the authorized point manifest.
const localeDirectory = path.join(root, 'locales');
const publicPacks = fs.readdirSync(localeDirectory).filter(name => name.endsWith('.json') && name !== 'points.json').sort();
const catalog = {};
for (const name of publicPacks) {
  for (const [source, translations] of Object.entries(JSON.parse(fs.readFileSync(path.join(localeDirectory, name), 'utf8')))) {
    Object.assign(catalog[source] ||= {}, translations);
  }
}
const placeholders = value => [...value.matchAll(/\{([A-Za-z_][A-Za-z_0-9]*)\}/g)].map(match => match[1]).sort();

function runtime(locale) {
  const document = new EventTarget();
  document.readyState = 'complete'; document.documentElement = {};
  document.getElementById = () => null; document.querySelectorAll = () => [];
  class DetailEvent extends Event { constructor(type, options) { super(type); this.detail = options.detail; } }
  const window = { PATROL_I18N: { locale, messages: catalog } };
  vm.runInNewContext(fs.readFileSync(path.join(root, 'static/i18n.js'), 'utf8'), { window, document, CustomEvent: DetailEvent });
  return window.PatrolI18n;
}

test('all client translations are complete and preserve every named parameter', () => {
  assert(Object.keys(catalog).length >= 160);
  for (const [source, translations] of Object.entries(catalog)) {
    for (const locale of ['id', 'vi']) {
      const text = translations[locale];
      assert.equal(typeof text, 'string', source); assert(text.trim(), source);
      // The registered company name is intentionally identical in every UI
      // language. All action/status/help text must still be fully translated.
      if (source === '福和生鮮農產股份有限公司') assert.equal(text, source);
      else assert(!/[\u4e00-\u9fff]/.test(text), source + ': untranslated Chinese');
      assert.deepEqual(placeholders(text), placeholders(source), source + ': lost parameters');
    }
  }
});

test('every static Chinese client source has a translation catalog entry', () => {
  for (const filename of ['offline.js', 'patrol-scanner.js', 'patrol-voice.js', 'app.js', 'ready-refresh.js', 'offline-sw.js']) {
    const source = fs.readFileSync(path.join(root, 'static', filename), 'utf8');
    for (const match of source.matchAll(/'((?:\\.|[^'\\\r\n])*)'|"((?:\\.|[^"\\\r\n])*)"/g)) {
      const text = match[1] ?? match[2];
      if (!/[\u4e00-\u9fff]/.test(text)) continue;
      const value = vm.runInNewContext(match[0]);
      assert(catalog[value], filename + ': ' + value);
    }
  }
});

test('offline account role metadata has translations without changing user display names', () => {
  for (const locale of ['id', 'vi']) {
    const i18n = runtime(locale);
    for (const title of ['職安巡檢員', '總務巡檢員', '總務管理員', '工務巡檢員', '系統管理員', '尚未指派']) {
      assert.equal(i18n.t(title), catalog[title][locale]);
      assert(!/[\u4e00-\u9fff]/.test(i18n.t(title)), title);
    }
    assert.equal(i18n.t('Nguyễn / Budi / 使用者原名'), 'Nguyễn / Budi / 使用者原名');
  }
});

for (const locale of ['id', 'vi']) {
  test('password messages take precedence over a generic range in ' + locale, () => {
    const i18n = runtime(locale);
    const password = '新密碼請使用 {minimum} 至 {maximum} 個字元。';
    assert.equal(i18n.t('新密碼請使用 6 至 256 個字元。'), i18n.t(password, {minimum:6, maximum:256}));
    assert.equal(i18n.t('01 至 10'), i18n.t('{start} 至 {end}', {start:'01', end:'10'}));
  });
  test('dynamic sync/photo messages translate in ' + locale + ' while user values remain exact', () => {
    const i18n = runtime(locale);
    const source = '移除照片 {number}：{name}', name = '現場照片-Budi-Nguyễn.jpg';
    assert.equal(i18n.t(source, { number: 2, name }), catalog[source][locale].replace('{number}', '2').replace('{name}', name));
    const summary = '已確認 {count} 筆；其餘未確認資料仍保留在此手機。';
    assert.equal(i18n.t('已確認 2 筆；其餘未確認資料仍保留在此手機。'), catalog[summary][locale].replace('{count}', '2'));
    const queued = '{code} · {slot} 已暫存此手機，尚未收到伺服器確認。連線後請按「同步待傳紀錄」。';
    const code = 'AB1m-W01', slot = i18n.t('第 2 次');
    assert.equal(i18n.t(queued, { code, slot }), catalog[queued][locale].replace('{code}', code).replace('{slot}', slot));
    assert.equal(i18n.t(queued.replace('{code}', code).replace('{slot}', '第 2 次'), { slot }), catalog[queued][locale].replace('{code}', code).replace('{slot}', slot));
    assert.equal(i18n.t('Unknown custom point / 原始姓名'), 'Unknown custom point / 原始姓名');
    i18n.setLocale('zh-Hant'); assert.equal(i18n.t('移除'), '移除');
    assert.equal(i18n.t(source, { number: 2, name }), '移除照片 2：' + name);
  });

  test('zero, queue limit and multiline values remain exact in ' + locale + ' progress text', () => {
    const i18n = runtime(locale);
    const source = '正在處理 {processed}/{total} 筆 · 已確認 {saved} 筆 · {seconds} 秒';
    const values = { processed: 0, total: 200, saved: 0, seconds: 30 };
    const expected = catalog[source][locale].replace(/\{(\w+)\}/g, (_, key) => String(values[key]));
    assert.equal(i18n.t(source, values), expected);
    assert.equal(i18n.t('正在處理 0/200 筆 · 已確認 0 筆 · 30 秒'), expected);
    const label = '移除照片 {number}：{name}', name = 'Budi-Nguyễn-原始照片\n{count}.png';
    assert.equal(i18n.t(label, { number: 0, name }), catalog[label][locale].replace('{number}', '0').replace('{name}', name));
    assert.equal(i18n.t('同步逾時 0/200 / unknown server detail'), '同步逾時 0/200 / unknown server detail');
  });
}
