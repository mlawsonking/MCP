// The endpoints end to end on committed fixtures, with no network. Run: node test/local.cjs
// The stub sits under the SSRF guard, not in place of it; see _stub-net.cjs. Live sites: test/live.cjs
const { serve, serveFixture, requests, call, PUBLIC_IP } = require('./_stub-net.cjs');
const email = require('../api/validate-email.js');
const extract = require('../api/extract.js');
const feed = require('../api/feed.js');

serveFixture('https://example.com/', 'example-domain.html');
serve('https://fixtures.example.com/list', '<a class=item href=/1>a</a><a class=item href=/2>b</a><a href=/3>c</a>');
serveFixture('https://news.ycombinator.com/rss', 'hn-rss.xml');

let pass = 0, fail = 0;
function check(name, cond, info) { cond ? pass++ : fail++; console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${info ? '  :: ' + info : ''}`); }

(async () => {
  // validate-email
  let r = await call(email, { email: 'test@gmail.com' });
  check('email gmail deliverable+free', r.json.ok && r.json.deliverable && r.json.free_provider && r.json.has_mx, `mx=${r.json.has_mx} score=${r.json.score}`);
  r = await call(email, { email: 'foo@mailinator.com' });
  check('email disposable flagged', r.json.disposable === true, `deliverable=${r.json.deliverable}`);
  r = await call(email, { email: 'admin@gmail.com' });
  check('email role flagged', r.json.role_account === true, '');
  r = await call(email, { email: 'not-an-email' });
  check('email invalid syntax', r.json.valid_syntax === false && r.json.deliverable === false, '');

  // extract
  r = await call(extract, { url: 'https://example.com', selectors: JSON.stringify({ h1: 'h1', firstLink: 'a@href', paras: 'p[]' }) });
  check('extract example.com', r.json.ok && r.json.data.h1 === 'Example Domain' && /^https?:/.test(r.json.data.firstLink || ''), `h1="${r.json.data.h1}" link=${r.json.data.firstLink}`);

  check('extract resolves links and lists', r.json.data.firstLink === 'https://example.com/more/information' && r.json.data.paras.length === 2, JSON.stringify(r.json.data.paras));

  // An attribute of every match, in both spellings.
  r = await call(extract, { url: 'https://fixtures.example.com/list', selectors: JSON.stringify({ documented: 'a.item@href[]', older: 'a.item[]@href', one: 'a.item@href', spaced: 'a.item@href [] ', none: 'a.nope@href[]' }) });
  const both = JSON.stringify(['https://fixtures.example.com/1', 'https://fixtures.example.com/2']);
  check('extract a.item@href[]', JSON.stringify(r.json.data.documented) === both, JSON.stringify(r.json.data.documented));
  check('extract a.item[]@href', JSON.stringify(r.json.data.older) === both, JSON.stringify(r.json.data.older));
  check('extract a.item@href is still one value', r.json.data.one === 'https://fixtures.example.com/1' && JSON.stringify(r.json.data.spaced) === both && JSON.stringify(r.json.data.none) === '[]', JSON.stringify(r.json.data));
  requests.splice(1, 1); // counted below

  // feed
  r = await call(feed, { url: 'https://news.ycombinator.com/rss', limit: '5' });
  check('feed HN parses items', r.json.ok && Array.isArray(r.json.items) && r.json.items.length > 0 && r.json.items[0].title, `count=${r.json.count} first="${(r.json.items[0] || {}).title}"`);
  check('feed honours the limit', r.json.items.length === 5, `items=${r.json.items.length}`);

  // The guard these run behind. The stub would happily answer all of these; the guard has to refuse.
  check('requests went to the address the guard approved', requests.length === 2 && requests[0].connectedTo === PUBLIC_IP, JSON.stringify(requests));
  const h1 = JSON.stringify({ h1: 'h1' });
  serve('http://internal.example.com/', '<h1>inside</h1>');
  serve('http://127.0.0.1/', '<h1>inside</h1>');
  serve('https://example.com/hop', '', { status: 302, headers: { location: 'http://internal.example.com/' } });
  for (const url of ['http://127.0.0.1/', 'http://internal.example.com/', 'https://example.com/hop', 'http://[::1]/', 'http://169.254.169.254/']) {
    for (const [name, handler, query] of [['extract', extract, { selectors: h1 }], ['feed', feed, {}]]) {
      requests.length = 0;
      r = await call(handler, { url, ...query });
      check(`${name} refuses ${url}`, r.json.ok === false && !r.body.includes('inside') && !requests.some((q) => /internal|127\.0|169\.254|::1/.test(q.url)), `${r.code} ${r.json.error}`);
    }
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail === 0 ? 0 : 1);
})();
