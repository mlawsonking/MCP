// The threads behind /api/extract: a hostile request is cut off soon, and nothing else waits for it.
// Run: node test/extractor.cjs
const workerThreads = require('worker_threads');
const started = [];
workerThreads.Worker = class extends workerThreads.Worker {
  constructor(...args) { super(...args); started.push(this); }
};
const { serve, call } = require('./_stub-net.cjs');
const extract = require('../api/extract.js');

const URL_ = 'https://fixtures.example.com/';
serve(`${URL_}deep`, `<title>t</title>${'<div>'.repeat(75000)}deep`); // under the size for the large-page thread
serve(`${URL_}large`, '<a>x'.repeat(700000)); // near the most there is memory for
serve(`${URL_}page`, '<title>t</title><h1>Hello</h1><a href="/x">x</a>');
serve(`${URL_}wide`, `<ul>${Array.from({ length: 20000 }, (_, i) => `<li>${i}`).join('')}</ul>`);
serve(`${URL_}text`, `${'<div>'.repeat(3000)}${'long text '.repeat(1000)}`);

const PARAGRAPH = '<p>A paragraph of an article, with commas, and about as many words as one usually has in it.</p>';
serve(`${URL_}small`, `<title>t</title>${PARAGRAPH.repeat(5)}`);
serve(`${URL_}article`, `<title>t</title><article>${PARAGRAPH.repeat(5200)}</article>`);
serve(`${URL_}fonts`, `<p>${Array.from({ length: 120 }, (_, i) => `<font a${i}>`).join('')}</p>${'<p>x'.repeat(6000)}`);

let pass = 0; let fail = 0;
const check = (name, ok, info = '') => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `  :: ${info}`}`); };
const ask = async (page, selectors) => { const t = Date.now(); const r = await call(extract, { url: URL_ + page, selectors: JSON.stringify(selectors) }); return { ...r, ms: Date.now() - t }; };
const LIMIT = 9000; // 5.5 seconds, plus parsing the page, on a busy machine

(async () => {
  let r = await ask('page', { h: 'h1', l: 'a@href' });
  check('an ordinary request', r.code === 200 && r.json.data.h === 'Hello' && r.json.data.l === `${URL_}x`, r.body);
  await ask('page', { h: 'h1' });
  check('the next one uses the same thread', started.length === 1, `${started.length} started`);

  // The process has to stay free while the thread is busy.
  let stall = 0; let last = Date.now();
  const beat = setInterval(() => { stall = Math.max(stall, Date.now() - last); last = Date.now(); }, 10);
  // Each element is quick to test, so the thread notices the time itself.
  const many = ask('deep', { b: 'div:has(b)[]' });
  // One test of one element takes hours, so only ending the thread stops it.
  const one = ask('deep', { b: 'html:has(div:has(div:has(b)))' });
  await new Promise((ok) => setTimeout(ok, 300));
  let busy = 2;
  many.then(() => busy--); one.then(() => busy--);
  r = await ask('page', { h: 'h1' });
  check('a request is answered while two hostile ones run', r.code === 200 && r.json.data.h === 'Hello' && busy === 2, `${r.body} with ${busy} running, after ${r.ms} ms`);
  for (const [name, job] of [['many slow tests', many], ['one endless test', one]]) {
    r = await job;
    check(`${name}: cut off (${r.ms} ms)`, r.code === 500 && r.json.detail === 'the selectors took too long on this page' && r.ms < LIMIT, `${r.body} after ${r.ms} ms`);
  }
  clearInterval(beat);
  check(`the process was never held up (${stall} ms)`, stall < 1000, `${stall} ms`);

  // More than may wait: 80 of these pages come to 30 million characters. Nobody waits for all of them.
  const flood = Array.from({ length: 90 }, () => ask('deep', { b: 'html:has(div:has(div:has(b)))' }));
  r = await ask('deep', { t: 'title' });
  const full = r;
  check(`a request behind more than may wait is turned away at once (${r.ms} ms)`, r.code === 503 && r.ms < 1500 && r.json.ok === false && /busy/.test(r.json.detail) && r.headers['Retry-After'] === '5', r.body);
  const all = await Promise.all(flood);
  const turned = all.filter((f) => f.code === 503 && f.ms > 5000);
  check(`those that waited (${turned.length}) are turned away after 10 seconds`, turned.length > 60 && turned.every((f) => f.ms > 9000 && f.ms < 10000 + 3500), all.map((f) => `${f.code} ${f.ms}`).join());
  check('and the rest are cut off', all.every((f) => f.code === 503 || (f.code === 500 && /too long/.test(f.json.detail))) && full.code === 503, all.map((f) => f.body.slice(0, 90)).join());
  r = await ask('page', { h: 'h1' });
  check('after that, requests are answered again', r.code === 200 && r.json.data.h === 'Hello', r.body);

  // The two kinds of thread.
  const large = ask('large', { b: 'a[]' });
  await new Promise((ok) => setTimeout(ok, 200));
  r = await ask('page', { h: 'h1' });
  check('an ordinary page does not wait for a large one', r.code === 200, r.body);
  r = await large;
  check('the worst 3 MB of markup is answered', r.code === 200 && r.json.data.b.length === 700000, r.body.slice(0, 200));

  // A thread that runs out of memory must not take the process with it. That was a matter of luck,
  // so it is tried several times.
  const { pool } = require('../lib/threads.cjs');
  const small = pool({ file: require.resolve('./_hungry.cjs'), role: 'hungry', memoryMb: 400, words: { name: 'test', slow: () => 'slow', memory: 'out of memory', failed: 'failed' } });
  const ends = [];
  for (let i = 0; i < 5; i++) ends.push(await small.run('<a>x'.repeat(700000), { timeoutMs: 60000, startupMs: 60000 }).then(() => 'finished', (e) => e.message));
  check('running out of memory is only an error, five times', ends.every((e) => e === 'out of memory'), ends.join());

  // 20,000 siblings. Used to build a list of 200 million, run out of memory and answer [].
  r = await ask('wide', { b: 'li:gt(1) + li[]' });
  check('siblings after a positional selector on a wide list', r.code === 200 && r.json.data.b.length === 19997 && r.json.data.b[0] === '3', r.body.slice(0, 200));

  r = await ask('text', { all: 'div[]' });
  check('an answer too big to send is refused', r.code === 500 && r.json.detail === 'the selectors matched too much text', r.body.slice(0, 200));

  await Promise.all(started.map((w) => w.terminate()));
  r = await ask('page', { h: 'h1' });
  check('threads that died while idle are replaced', r.code === 200 && r.json.data.h === 'Hello', r.body);

  // Ordinary requests, all at once. They take milliseconds each, so nobody should be turned away.
  const burst = async (count, page) => (await Promise.all(Array.from({ length: count }, () => ask(page, { p: 'p[]' })))).map((b) => (b.code === 200 && b.json.data.p.length ? 'ok' : b.body.slice(0, 90)));
  await Promise.all(started.map((w) => w.terminate()));
  for (const [name, count, page] of [['20 small pages, no thread running', 20, 'small'], ['20 small pages', 20, 'small'], ['12 articles of 0.5 MB', 12, 'article']]) {
    const got = await burst(count, page);
    check(`${name} at once: all answered`, got.length === count && got.every((g) => g === 'ok'), got.join());
  }

  // 80 KB that become 700,000 elements, because the 120 tags are opened again in every paragraph.
  r = await ask('fonts', { p: 'p[]' });
  check('a page too big for an ordinary thread is run on the large one', r.code === 200 && r.json.data.p.length === 6000, r.body.slice(0, 200));

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
