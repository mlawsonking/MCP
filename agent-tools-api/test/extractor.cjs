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
serve(`${URL_}deep`, `<title>t</title>${'<div>'.repeat(100000)}deep`);
serve(`${URL_}page`, '<title>t</title><h1>Hello</h1><a href="/x">x</a>');
serve(`${URL_}wide`, `<ul>${Array.from({ length: 20000 }, (_, i) => `<li>${i}`).join('')}</ul>`);
serve(`${URL_}text`, `${'<div>'.repeat(3000)}${'long text '.repeat(1000)}`);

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

  // More than there are threads: each is still answered, and so is the one behind them.
  const flood = Array.from({ length: 4 }, () => ask('deep', { b: 'html:has(div:has(div:has(b)))' }));
  r = await ask('page', { h: 'h1' });
  check('a request behind more hostile ones than there are threads is answered', r.code === 200, r.body);
  check('and so are they', (await Promise.all(flood)).every((f) => f.code === 500 && /too long/.test(f.json.detail)));

  // 20,000 siblings. Used to build a list of 200 million, run out of memory and answer [].
  r = await ask('wide', { b: 'li:gt(1) + li[]' });
  check('siblings after a positional selector on a wide list', r.code === 200 && r.json.data.b.length === 19997 && r.json.data.b[0] === '3', r.body.slice(0, 200));

  r = await ask('text', { all: 'div[]' });
  check('an answer too big to send is refused', r.code === 500 && r.json.detail === 'the selectors matched too much text', r.body.slice(0, 200));

  await Promise.all(started.map((w) => w.terminate()));
  r = await ask('page', { h: 'h1' });
  check('threads that died while idle are replaced', r.code === 200 && r.json.data.h === 'Hello', r.body);

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
