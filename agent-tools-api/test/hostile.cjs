// Pages and selectors built to exhaust the parsers. Run: node test/hostile.cjs
//
// The parser advisories fixed in December 2026 were all of this kind, and the endpoints take both the
// page and the selectors from strangers. Each case runs in its own process with a hard limit, so one
// that hangs or crashes is a failure here and not a stuck job. The limits are several times what each
// case needs; before the upgrade, those marked * did not finish in 40 seconds.
const { spawnSync } = require('child_process');

const deep = (n) => `<title>t</title><h1>x</h1>${'<div>'.repeat(n)}deep`;
const slowRead = `${deep(500)}${'</div>'.repeat(500)}`.repeat(100); // many nests that are each left alone
const nest = (pseudo, n) => `${`${pseudo}(`.repeat(n)}a${')'.repeat(n)}`;
const links = '<a>x</a>'.repeat(1000);
const ok = (r) => r.code === 200 && r.json.ok === true;
const answers = (r) => [200, 422, 500].includes(r.code) && typeof r.json.ok === 'boolean';
// The selector was dealt with: it matched nothing or counted as invalid. An error is not good enough, or
// one that hangs until it is cut off, and a thread that never starts, would pass.
const nothing = (r) => ok(r) && (r.json.data.b === null || (Array.isArray(r.json.data.b) && r.json.data.b.length === 0));

const CASES = {
  '* extract: 500,000 nested elements': ['extract', () => deep(500000), { a: 'h1', b: 'div' }, (r) => ok(r) && r.json.data.a === 'x' && r.json.data.b === 'deep'],
  '* meta: 500,000 nested elements': ['meta', () => deep(500000), null, (r) => ok(r) && r.json.title === 't'],
  '* structured: 500,000 nested elements': ['structured', () => deep(500000), null, ok],
  '* meta: 200,000 attributes on one element': ['meta', () => `<title>t</title><p ${Array.from({ length: 200000 }, (_, i) => `a${i}`).join(' ')}>`, null, ok],
  '* extract: :has() over deep nesting is cut off': ['extract', () => deep(100000), { b: 'div:has(b)[]' }, (r) => r.code === 500 && /too long/.test(r.json.detail)],
  'extract: sibling chain over a wide list': ['extract', () => `<ul>${'<li>'.repeat(20000)}`, { b: 'li ~ li ~ li ~ p ~ li[]' }, ok],
  'extract: positional selectors over a wide list': ['extract', () => `<ul>${'<li><a>x</a>'.repeat(20000)}`, { b: 'li:gt(1) a[]', c: 'li:gt(1) + li[]' }, (r) => ok(r) && r.json.data.b.length === 19998],
  'selector: 100,000 nested :not()': ['extract', () => links, { b: nest(':not', 100000) }, nothing],
  'selector: 3,000 nested :has()': ['extract', () => links, { b: nest(':has', 3000) }, nothing],
  'selector: 5,000 nested :is()': ['extract', () => links, { b: nest(':is', 5000) }, nothing],
  'selector: 5,000 nested :not(:first)': ['extract', () => links, { b: `a${':not(:first'.repeat(5000)}${')'.repeat(5000)}` }, nothing],
  'selector: 100,000 child combinators': ['extract', () => deep(2000), { b: `${'div>'.repeat(100000)}p[]` }, nothing],
  'selector: 100,000 alternatives': ['extract', () => links, { b: `${'a,'.repeat(100000)}a` }, nothing],
  'selector: 200,000 backslashes': ['extract', () => links, { b: '\\'.repeat(200000) }, nothing],
  'read: 20,000 nested elements is cut off': ['read', () => deep(20000), null, (r) => r.code === 500 && r.json.ok === false],
  'read: 2,000 nested elements': ['read', () => deep(2000), null, (r) => ok(r) && /deep$/.test(r.json.markdown)],
  'read: 5,000 nested elements': ['read', () => deep(5000), null, (r) => ok(r) && /deep$/.test(r.json.markdown)],
  'read: 500,000 nested elements are refused': ['read', () => deep(500000), null, (r) => r.code === 500 && /nested too deeply/.test(r.json.detail)],
  'read: 1,000,000 spaces': ['read', () => `<p>${' '.repeat(1000000)}x</p>`, null, ok],
  'feed: 200,000 unclosed elements': ['feed', () => `<rss><channel><title>${'<a>'.repeat(200000)}`, null, (r) => r.code === 422],
  'feed: __proto__ elements': ['feed', () => '<rss version="2.0"><channel><title>t</title><item><__proto__><title>p</title></__proto__></item></channel></rss>', null, (r) => answers(r) && ({}).title === undefined],
};

if (process.argv[2] !== undefined) {
  const { serve, call } = require('./_stub-net.cjs');
  const [endpoint, page, selectors, good] = Object.values(CASES)[+process.argv[2]];
  const url = 'https://fixtures.example.com/hostile';
  serve(url, page());
  call(require(`../api/${endpoint}.js`), { url, selectors: selectors ? JSON.stringify(selectors) : undefined }).then((r) => {
    if (!good(r)) console.log(`${r.code} ${r.body.slice(0, 200)}`);
    process.exit(good(r) ? 0 : 1);
  });
} else {
  let pass = 0; let fail = 0;
  Object.keys(CASES).forEach((name, i) => {
    const t = Date.now();
    const r = spawnSync(process.execPath, [__filename, String(i)], { encoding: 'utf8', timeout: 60000 });
    r.status === 0 ? pass++ : fail++;
    console.log(`${r.status === 0 ? 'PASS' : 'FAIL'}  ${name}  :: ${((Date.now() - t) / 1000).toFixed(1)}s${r.status === 0 ? '' : ` ${r.error ? r.error.code : r.stdout.trim() || r.stderr.slice(0, 300)}`}`);
  });

  for (const file of ['extractor.cjs', 'nesting.cjs']) {
    const r = spawnSync(process.execPath, [`${__dirname}/${file}`], { stdio: 'inherit', timeout: 240000 });
    r.status === 0 ? pass++ : fail++;
    console.log(`${r.status === 0 ? 'PASS' : 'FAIL'}  test/${file}`);
  }

  // A page that runs out of time must not take the next page down with it.
  const { toMarkdown } = require('../lib/reader.cjs');
  const page = 'https://fixtures.example.com/';
  Promise.allSettled([toMarkdown(slowRead, page, { timeoutMs: 3000 }), toMarkdown('<p>next', page)]).then(([slow, next]) => {
    const good = slow.status === 'rejected' && /longer than 3 seconds/.test(slow.reason.message) && next.value && next.value.markdown === 'next';
    good ? pass++ : fail++;
    console.log(`${good ? 'PASS' : 'FAIL'}  read: a page cut off does not affect the next one`);
    console.log(`\n${pass} passed, ${fail} failed`);
    process.exit(fail ? 1 : 0);
  });
}
