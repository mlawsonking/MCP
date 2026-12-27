// Golden outputs for the parsing endpoints: extract, read, structured, meta and feed.
//
// golden.json was recorded with the dependencies this project shipped before December 2026
// (cheerio on domutils 3 and css-what 6, jsdom 24, readability 0.5), so what it proves is that
// changing the parsers under these endpoints did not change what callers get. The recording has not
// been touched since; the few answers that did change are listed in CHANGED below, each with its
// reason, and are checked as strictly as the rest. Everything runs on committed fixtures through the
// real SSRF guard; see _stub-net.cjs.
//
//   node test/golden.cjs             verify
//   node test/golden.cjs --update    re-record, after reading the diff and deciding it is right
//                                    (then empty CHANGED)

const fs = require('fs');
const path = require('path');
const net = require('./_stub-net.cjs');

const extract = require('../api/extract.js');
const read = require('../api/read.js');
const structured = require('../api/structured.js');
const meta = require('../api/meta.js');
const feed = require('../api/feed.js');

const EXPECTED = path.join(__dirname, 'fixtures', 'golden.json');
const BASE = 'https://fixtures.example.com/docs/';

const files = fs.readdirSync(net.FIXTURES).sort();
const html = files.filter((f) => f.endsWith('.html'));
const xml = files.filter((f) => f.endsWith('.xml'));
for (const f of [...html, ...xml]) net.serveFixture(BASE + f, f);

// Selector batches, 50 at most per request. The keys are the selectors, so a diff reads by itself.
const sel = (...list) => Object.fromEntries(list.map((s) => [s, s]));
const SELECTORS = {
  'selectors.html': [
    sel(
      'h2', 'h2[]', 'h2 small', '.s', '.s.one > p[]', '.s p[]', 'section p.lead', 'h2 + p', 'h2 ~ p[]', '#root', '#root > *[]',
      'p:first-child[]', 'p:last-of-type[]', 'li:nth-child(2n+1)[]', 'li:nth-child(-n+3)[]', 'li:nth-last-child(1)[]', 'li:nth-of-type(3)[]',
      'li:only-child', 'p:empty[]', 'p:not(.lead)[]', 'p:not(.lead, :empty)[]', 'section:has(a)@class', 'section:has(> h2 small)@class', ':is(h2, .on)[]', ':where(h2, .on)[]',
      'li.on', 'a[href]@href', 'a[]@href', 'a[href^="/"]', 'a[href$=".PDF" i]@href', 'a[rel~="nofollow"]', 'a[href*=org i]', '[lang|=en]', '[data-json]@data-json', 'a:not([href])',
      ':root@class', 'body > div@id', 'ul ul li[]', '*[]@class',
    ),
    sel(
      // jQuery extensions that cheerio accepts and CSS does not
      'li:first', 'li:last', 'li:eq(1)', 'li:eq(-1)', 'li:gt(2)[]', 'li:lt(2)[]', 'li:even[]', 'li:odd[]', 'p:contains(q1)', 'p:contains("text")', 'p:icontains("P2")',
      ':header[]', ':input[]@name', ':checkbox@type', ':button', ':selected', ':checked[]', ':disabled@type', ':enabled[]', ':required@name', ':parent > small', 'ul:first li:last', 'li:not(:first)[]', 'li:first, li:last[]',
      // escaping, case and namespaces
      '.w\\:ird', '#\\31 digit', '.na\\.me', '.Upper', '.upper', 'DIV.Upper', 'linearGradient@id', 'lineargradient@id', 'svg path@d', 'template p', 'noscript p', 'script', '[viewBox]@viewBox', '[viewbox]@viewBox', '*|p', 'svg|path',
    ),
    sel(
      // refused by the selector parser, or matching nothing
      '', ' ', '[', '[]', '[[]]', 'p[', 'p[]extra', ':nope', ':nope[]', 'p:not(', ')', 'p >', '> p', '+ p', 'p > > p', '..a', '#', '.', '::before', 'p::text', 'p:nth-child(x)', 'p:nth-child()', ':has()', ':not()', 'a[href=]', 'a[=x]',
      'a[href="unterminated', "a[href='x\"]", '\\', 'p\\', ',', 'p,', ',p', 'p,,p', '{}', 'p{color:red}', '<p>', '@href', 'a@', 'a@@href', 'a@href@href', 'a@HREF', 'a@nope', 'a@nope[]', 'p:eq(x)', '/* c */p', 'p/**/', '|', '&', '$x',
    ),
  ],
  'positional.html': [sel(
    // attributes that are named rather than read, and values that are made up
    'input[]@checked', '#i1@checked', '#i2@disabled', '#i3@required', '#i3@multiple', '#i3@autofocus', 'option@selected', 'video@controls', 'video@loop', 'video@autoplay', '#i1@name',
    '#i1@value', '#i2@value', '#i3@value', 'option[]@value', 'video@value',
    // negative positions
    'li:lt(-1)[]', 'li:lt(0)[]', 'li:gt(-2)[]', 'li:eq(-2)[]', 'li:eq(-9)[]', 'li:not(:lt(-1))[]',
    // what follows a positional selector is looked for below its match, not above it
    '.in:first b[]', '.in:first .out b[]', '.in:first div b[]', '.in:last p b[]', '.in:first ~ div b[]', '.in:first + div b[]', '.out:first .in b[]', 'body:first .out .in:last b[]', 'div:first div:last b[]', 'b:first body[]',
    // a list that mixes the two comes back in document order
    '.end, li:first[]', 'li:last, i[]', 'b:last, b:first, i, li:eq(2)[]', 'li:gt(1), li[]', '.end, b:eq(1)', 'li:first, .out i',
  )],
  'tables.html': [sel('tr.row[]', 'tr.row[]@data-sku', '.price[]', '.price.sale', '#t1 > tbody > tr:nth-child(2) > td:first-child', 'td[colspan] table td', 'thead th[]', 'tfoot td[]', 'tr:has(.sale)@data-sku', 'td')],
  'malformed.html': [sel('title', 'body@class', '#outer', 'p[]', '#dup[]', 'td[]', 'tr[]', 'li[]', 'a[]@href', 'a[]', 'option[]', 'select', 'h2', 'h3', 'button[]', 'font[]', 'img@src', 'img@alt', 'input@value', 'br[]', 'div[]@title', 'b[]', 'i[]', 'section')],
  'entities.html': [sel('title', 'h1', '.nb', '.bare', '.double', 'a@href', 'textarea', 'meta[]@content')],
  'non-ascii.html': [sel('title', 'h1', 'p[]', '.π', '#日本', '[data-x="🦀"]', 'li:contains("にほん")', 'a@href', '[dir=rtl]')],
  'relative.html': [sel('a.l[]@href', 'a.l@href', 'img.i[]@src', 'img.i[]@data-src', 'video@poster', 'form@action', 'base@href', 'link[]@href')],
  'embedded.html': [sel('title[]', 'svg title', 'svg p', 'desc', 'math p', 'math mi', 'template', 'template p', 'noscript', 'noscript img@src', 'iframe@src', 'details', 'html@lang')],
  'odd.html': [sel('frame@src', 'body', 'html')],
  'text-only.html': [sel('body', 'p', 'html')],
  'empty.html': [sel('body', 'html', '*[]')],
  'example-domain.html': [{ h1: 'h1', firstLink: 'a@href', paras: 'p[]' }],
};

// Answers that differ from the recording on purpose. Each entry edits the recorded answer into the one
// expected now, so anything else that moves in the same answer still fails.
const CHANGED = {
  // css-select 7: :enabled means form controls that are not disabled, as CSS defines it. It used to
  // match every element on the page, <html> included.
  'extract selectors.html #2': (w) => { w.data[':enabled[]'] = ['onetwo', 'one', 'two', 'Go', 'ta']; },
  // cheerio read a selector that looks like a tag as an instruction to create that element, and
  // answered with its empty text. It is not a selector, so it now gets the answer every other
  // unparseable one gets. And css@attr[] was documented but only css[]@attr worked, so the first gave
  // one empty string; it is now a list, here an empty one.
  'extract selectors.html #3': (w) => { w.data['<p>'] = null; w.data['a@nope[]'] = []; },
};

function stable(r) {
  const j = r.json ? { ...r.json } : { body: r.body };
  if ('ms' in j) j.ms = typeof j.ms;
  return { code: r.code, ...j };
}

(async () => {
  const got = {};
  const record = async (key, handler, query) => { got[key] = stable(await net.call(handler, query)); };

  for (const [f, batches] of Object.entries(SELECTORS)) {
    for (const [i, selectors] of batches.entries()) await record(`extract ${f} #${i + 1}`, extract, { url: BASE + f, selectors: JSON.stringify(selectors) });
  }
  for (const f of html) {
    await record(`read ${f}`, read, { url: BASE + f });
    await record(`meta ${f}`, meta, { url: BASE + f });
    await record(`structured ${f}`, structured, { url: BASE + f });
  }
  await record('read article.html markdown', read, { url: `${BASE}article.html`, format: 'markdown' });
  await record('read rss.xml', read, { url: `${BASE}rss.xml` });
  for (const f of xml) await record(`feed ${f}`, feed, { url: BASE + f });
  await record('feed rss.xml limit 2', feed, { url: `${BASE}rss.xml`, limit: '2' });
  await record('feed article.html', feed, { url: `${BASE}article.html` });
  await record('feed empty.html', feed, { url: `${BASE}empty.html` });

  if (process.argv.includes('--update')) {
    fs.writeFileSync(EXPECTED, `${JSON.stringify(got, null, 1)}\n`);
    console.log(`recorded ${Object.keys(got).length} outputs`);
    process.exit(0);
  }

  const want = JSON.parse(fs.readFileSync(EXPECTED, 'utf8'));
  for (const [key, change] of Object.entries(CHANGED)) change(want[key]);
  let pass = 0; let fail = 0;
  const plain = (v) => JSON.parse(JSON.stringify(v === undefined ? null : v));
  for (const key of new Set([...Object.keys(want), ...Object.keys(got)])) {
    const w = plain(want[key]); const g = plain(got[key]);
    if (JSON.stringify(w) === JSON.stringify(g)) { pass++; continue; }
    fail++;
    console.log(`FAIL  ${key}`);
    for (const k of new Set([...Object.keys(w || {}), ...Object.keys(g || {})])) {
      const a = (w || {})[k]; const b = (g || {})[k];
      if (JSON.stringify(a) === JSON.stringify(b)) continue;
      if (k === 'data' && a && b) {
        for (const s of Object.keys(a)) if (JSON.stringify(a[s]) !== JSON.stringify(b[s])) console.log(`      ${s}\n        want ${JSON.stringify(a[s])}\n        got  ${JSON.stringify(b[s])}`);
      } else console.log(`      ${k}\n        want ${JSON.stringify(a)}\n        got  ${JSON.stringify(b)}`);
    }
  }
  const selectors = Object.values(SELECTORS).flat().reduce((n, b) => n + Object.keys(b).length, 0);
  console.log(`\ngolden: ${pass} passed, ${fail} failed (${selectors} selectors, ${html.length} HTML and ${xml.length} XML fixtures, ${Object.keys(CHANGED).length} documented changes)`);
  process.exit(fail ? 1 : 0);
})();
