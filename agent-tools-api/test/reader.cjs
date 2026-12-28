// The worker behind /api/read: what it does with a page, and what happens when it breaks.
// Run: node test/reader.cjs
//
// worker_threads.Worker is replaced before the reader loads, so the tests can see each thread it
// starts and can start a broken one in its place. The reader itself has no hooks for tests.
const { spawnSync } = require('child_process');
const http = require('http');
const path = require('path');
const workerThreads = require('worker_threads');

const started = [];
let broken = null; // source to run instead of the real worker
const Real = workerThreads.Worker;
workerThreads.Worker = class extends Real {
  constructor(file, options) {
    if (broken) super(broken, { ...options, eval: true }); else super(file, { ...options, execArgv: [...options.execArgv, '--require', path.join(__dirname, '_watch-jsdom.cjs')] });
    started.push(this);
  }
};
const { toMarkdown } = require('../lib/reader.cjs');
const { serve, call } = require('./_stub-net.cjs');
const read = require('../api/read.js');

const PAGE = 'https://fixtures.example.com/';
// Slow to convert, for the tests that need a page to be running: many nests, each just shallow enough
// to be left alone. (It was 20,000 nested <div>s until those were refused without being converted.)
const SLOW = `${'<div>'.repeat(500)}x${'</div>'.repeat(500)}`.repeat(100);
let pass = 0; let fail = 0;
const check = (name, ok, info = '') => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `  :: ${info}`}`); };
const last = () => started[started.length - 1];
const settled = (p) => p.then((v) => ({ markdown: v.markdown, value: v }), (e) => ({ error: e.message }));
const within = (p, ms) => Promise.race([p, new Promise((r) => setTimeout(r, ms, { error: 'HUNG' }))]);
const gone = (w) => within(w.threadId === -1 ? Promise.resolve('gone') : new Promise((r) => w.once('exit', () => r('gone'))), 10000);
const opened = []; // the option names jsdom was given for each page
const channel = new workerThreads.BroadcastChannel('jsdom-options');
channel.onmessage = (m) => opened.push(m.data);
channel.unref();
const logged = [];
console.error = (...args) => logged.push(args.map((a) => (a && a.stack) || String(a)).join(' '));
let uncaught = null;
process.on('uncaughtException', (e) => { uncaught = e; });

(async () => {
  let r = await settled(toMarkdown('<p>first', PAGE));
  check('converts a page', r.markdown === 'first', JSON.stringify(r));
  await settled(toMarkdown('<p>second', PAGE));
  check('and uses the same thread for the next one', started.length === 1, `${started.length} started`);

  // ---- the thread dies while no page is being converted
  await last().terminate();
  r = await within(settled(toMarkdown('<p>after exit', PAGE)), 40000);
  check('a thread that exits while idle is replaced', r.markdown === 'after exit' && started.length === 2, JSON.stringify(r));
  const w = last();
  w.emit('error', new Error('idle failure in /srv/secret/path.js')); // unhandled, this would end the process
  r = await within(settled(toMarkdown('<p>after error', PAGE)), 40000);
  check('a thread that fails while idle is replaced', r.markdown === 'after error' && started.length === 3 && !uncaught, JSON.stringify(r) + uncaught);
  check('and is not left running', (await gone(w)) === 'gone');
  const { threadId } = last();
  await new Promise((res) => setTimeout(res, 300));
  check('the late exit of an old thread does not discard the new one', last().threadId === threadId && (await settled(toMarkdown('<p>x', PAGE))).markdown === 'x' && started.length === 3, `${started.length} started`);

  // ---- it dies during a page
  let job = settled(toMarkdown(SLOW, PAGE));
  const queued = settled(toMarkdown('<p>queued', PAGE));
  setTimeout(() => last().terminate(), 1000);
  r = await within(job, 10000);
  check('a thread that exits during a page answers that page', r.error === 'the converter stopped unexpectedly', JSON.stringify(r));
  r = await within(queued, 40000);
  check('and the page queued behind it is still converted', r.markdown === 'queued', JSON.stringify(r));

  // ---- limits
  job = settled(toMarkdown(SLOW, PAGE, { timeoutMs: 1000 }));
  r = await within(job, 20000);
  const slow = last();
  check('a slow page is cut off', r.error === 'the page took longer than 1 seconds to convert', JSON.stringify(r));
  check('and its thread is stopped', (await gone(slow)) === 'gone', 'still running after 10 seconds');
  broken = "const { parentPort } = require('worker_threads'); parentPort.on('message', () => parentPort.postMessage({ value: { markdown: 'cold' } })); setTimeout(() => parentPort.postMessage({ ready: true }), 2500);";
  r = await within(settled(toMarkdown('<p>cold', PAGE, { timeoutMs: 2000 })), 40000);
  check('starting a thread does not use up the page\'s time', r.markdown === 'cold', JSON.stringify(r));
  broken = null;
  await last().terminate();
  r = await within(settled(toMarkdown('<i></i>'.repeat(600000), PAGE, { timeoutMs: 100000 })), 110000);
  check('a page that needs too much memory is cut off', r.error === 'the page needed too much memory to convert', JSON.stringify(r).slice(0, 200));
  const t = Date.now();
  r = await settled(toMarkdown(`${'<div>'.repeat(1000)}x`, PAGE));
  check('1,000 nested elements still convert', r.markdown === 'x', `${JSON.stringify(r)} after ${Date.now() - t} ms`);

  // ---- more pages than it can take. The reader has one thread.
  serve(`${PAGE}slow`, SLOW);
  serve(`${PAGE}ok`, '<p>ordinary');
  serve(`${PAGE}big`, 'x'.repeat(4500000)); // six of these may wait, a seventh would make it 30 million characters
  const crowd = [call(read, { url: `${PAGE}slow` }), call(read, { url: `${PAGE}slow` })]; // 15 seconds each
  await new Promise((ok) => setTimeout(ok, 300));
  const began = Date.now();
  const timed = (p) => p.then((res) => ({ ...res, ms: Date.now() - began }));
  for (let i = 0; i < 6; i++) crowd.push(timed(call(read, { url: `${PAGE}big` })));
  crowd.push(timed(call(read, { url: `${PAGE}ok` })));
  await new Promise((ok) => setTimeout(ok, 300));
  const extra = await timed(call(read, { url: `${PAGE}big` }));
  check('one page too many is turned away at once', extra.code === 503 && extra.ms < 2000 && /busy/.test(extra.json.detail) && extra.headers['Retry-After'] === '5', `${extra.body} after ${extra.ms} ms`);
  const waited = await Promise.all(crowd.slice(2));
  check('pages behind two slow ones are turned away after 20 seconds', waited.length === 7 && waited.every((w) => w.code === 503 && w.ms > 19000 && w.ms < 24000), waited.map((w) => `${w.code} ${w.ms}`).join());
  await last().terminate();
  await Promise.all(crowd);

  // Ordinary pages, all at once. The queue clears in seconds, so nobody should be turned away.
  const paragraph = '<p>A paragraph of an article, with commas, and about as many words as one usually has in it.</p>';
  serve(`${PAGE}small`, `<title>t</title>${paragraph.repeat(5)}`);
  serve(`${PAGE}article`, `<title>t</title><article>${paragraph.repeat(5200)}</article>`);
  for (const [name, count, page] of [['20 small pages, no thread running', 20, 'small'], ['20 small pages', 20, 'small'], ['8 articles of 0.5 MB', 8, 'article']]) {
    const got = await Promise.all(Array.from({ length: count }, () => call(read, { url: PAGE + page })));
    check(`${name} at once: all converted`, got.every((g) => g.code === 200 && /A paragraph/.test(g.json.markdown)), got.map((g) => `${g.code} ${g.json.detail || ''}`).join());
  }

  // ---- a thread that cannot start. The cause names files on the server, so only the log gets it.
  await last().terminate();
  serve(`${PAGE}p`, '<p>hello');
  for (const [name, source] of [
    ['throws', "throw new Error('Cannot find module /srv/secret/node_modules/jsdom')"],
    ['exits', 'process.exit(3)'],
  ]) {
    broken = source; logged.length = 0;
    const res = await within(call(read, { url: `${PAGE}p` }), 40000);
    check(`startup that ${name}: a plain error`, res.code === 500 && res.json.detail === 'the converter could not start', JSON.stringify(res.json));
    check(`startup that ${name}: the cause is logged`, logged.some((l) => (name === 'throws' ? /\/srv\/secret/ : /exit code 3/).test(l)), logged.join());
  }
  broken = 'setInterval(() => {}, 1000)';
  r = await within(settled(toMarkdown('<p>x', PAGE, { startupMs: 500 })), 10000);
  check('startup that never finishes is cut off', r.error === 'the converter could not start', JSON.stringify(r));
  check('and its thread is stopped', (await gone(last())) === 'gone');
  // Answers "ready" and then fails on the page, with a path in the message.
  broken = "const { parentPort } = require('worker_threads'); parentPort.on('message', () => parentPort.postMessage({ error: 'ENOENT /srv/secret/x.css' })); parentPort.postMessage({ ready: true });";
  const res = await within(call(read, { url: `${PAGE}p` }), 10000);
  check('a failure on the page does not show its cause either', res.code === 500 && res.json.detail === 'the page could not be converted', JSON.stringify(res.json));
  broken = null;
  await last().terminate();
  r = await within(settled(toMarkdown('<p>recovered', PAGE)), 40000);
  check('a later page gets a working thread', r.markdown === 'recovered', JSON.stringify(r));

  // ---- the page is inert. A real server on this machine, since the worker has its own network stack
  // that no stub in this thread would see. Everything the page names is on it, so any fetch shows up.
  const hits = [];
  const server = http.createServer((q, a) => {
    hits.push(q.url);
    if (q.url === '/style.css') { a.setHeader('content-type', 'text/css'); a.end('@import "/imported.css"; body { background: url(/bg.png) }'); return; }
    if (q.url.endsWith('.js')) { a.setHeader('content-type', 'text/javascript'); a.end('document.title = "SCRIPT RAN"; document.body.innerHTML = "<p>SCRIPT RAN";'); return; }
    a.setHeader('content-type', 'text/html'); a.end('<p>FRAME');
  });
  // The stub replaced http.request, not servers.
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  const at = `http://127.0.0.1:${server.address().port}`;
  r = await settled(toMarkdown(`<!doctype html><html><head><title>Inert</title>
    <meta http-equiv="refresh" content="0;url=${at}/refresh">
    <link rel="stylesheet" href="${at}/style.css"><link rel="preload" as="script" href="${at}/preload.js"><style>@import url(${at}/inline.css);</style>
    <script>document.title = 'SCRIPT RAN'; new Image().src = '${at}/beacon';</script>
    <script src="${at}/external.js"></script><script type="module" src="${at}/module.js"></script></head>
    <body onload="document.title = 'SCRIPT RAN'">
    <p id="p">The page as it was written.</p>
    <script>document.getElementById('p').textContent = 'SCRIPT RAN';</script>
    <img src="${at}/image.png" onerror="document.title = 'SCRIPT RAN'"><img srcset="${at}/set.png 2x">
    <iframe src="${at}/frame"></iframe><iframe srcdoc="<script src='${at}/srcdoc.js'></script>"></iframe>
    <object data="${at}/object"></object><embed src="${at}/embed"><video src="${at}/video" poster="${at}/poster"></video><audio src="${at}/audio" autoplay></audio>
    </body></html>`, `${at}/page`));
  await new Promise((ok) => setTimeout(ok, 1500)); // long enough for anything it started to arrive
  check('nothing the page names is fetched', hits.length === 0, hits.join(' '));
  check('no script on the page runs', r.value && r.value.title === 'Inert' && /as it was written/.test(r.markdown) && !/SCRIPT RAN|FRAME/.test(JSON.stringify(r)), JSON.stringify(r));
  server.close();
  check('jsdom is given an address and nothing else', opened.length > 5 && opened.every((o) => o.join() === 'url'), JSON.stringify(opened));

  check('what Readability keeps and drops: test/readability.cjs', spawnSync(process.execPath, [path.join(__dirname, 'readability.cjs')], { stdio: 'inherit', timeout: 120000 }).status === 0);
  check('no exception escaped', !uncaught, String(uncaught && uncaught.stack));
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
