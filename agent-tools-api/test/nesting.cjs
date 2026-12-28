// Very deep pages through /api/read: the whole text or a refusal, never a part of it, and quickly.
// Run: node test/nesting.cjs. See lib/unnest.cjs.
const { spawnSync } = require('child_process');

// unnest.cjs is loaded here directly, so it needs what the worker gives itself.
const FLAG = '--experimental-require-module';
if (!process.execArgv.includes(FLAG)) process.exit(spawnSync(process.execPath, [FLAG, '--disable-warning=ExperimentalWarning', __filename], { stdio: 'inherit' }).status ?? 1);

const { unnest } = require('../lib/unnest.cjs');
const { toMarkdown } = require('../lib/reader.cjs');

const PAGE = 'https://fixtures.example.com/';
let pass = 0; let fail = 0;
const check = (name, ok, info = '') => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `  :: ${String(info).slice(0, 300)}`}`); };
const read = (html, timeoutMs) => toMarkdown(html, PAGE, { timeoutMs }).then((v) => v.markdown, (e) => `ERROR ${e.message}`);

// Numbered words, so that a lost, repeated or moved one shows.
let n = 0;
const word = () => `w${++n}`;
const sentence = () => `${Array.from({ length: 12 }, word).join(' ')}, ${word()}.`;
const levels = (count, make) => { n = 0; const html = `<title>Deep</title><body>${Array.from({ length: count }, (_, i) => make(i)).join('')}`; return [html, n]; };
const SHAPES = {
  'text in every <div>': levels(2000, () => `<div>${sentence()}`),
  'unclosed <font> tags in paragraphs': levels(2000, (i) => (i % 4 ? `<font size=2>${word()} ` : `<p><font color=red>${sentence()} `)),
  'posts inside each other': levels(2000, (i) => `<div class="post" id="p${i}"><p>${sentence()}</p>`),
  'lines that are only a link': levels(2000, (i) => `<div>${i % 5 ? sentence() : `<a href="/${i}">${word()}</a>`} `),
  'mixed content': levels(2000, (i) => `<${['div', 'span', 'center'][i % 3]}>${[sentence, () => `<h2>${word()} ${word()}</h2>`, () => `<ul><li>${sentence()}<li>${sentence()}</ul>`, () => `<pre><code>${word()}\n  ${word()}</code></pre>`][i % 4]()}`),
  'text after each closing tag': (() => { n = 0; return [`<title>Deep</title><body>${Array.from({ length: 1000 }, () => `<div>${sentence()}`).join('')}${Array.from({ length: 1000 }, () => `</div>${sentence()}`).join('')}`, n]; })(),
};

(async () => {
  await read('<p>start'); // so that starting the thread is not part of the times
  for (const [name, [html, count]] of Object.entries(SHAPES)) {
    const t = Date.now();
    const out = await read(html, 10000);
    const got = (out.match(/\bw\d+\b/g) || []).map((w) => +w.slice(1));
    const wrong = got.findIndex((w, i) => w !== i + 1);
    check(`${name}: all ${count} words, in order (${Date.now() - t} ms)`, got.length === count && wrong === -1, `${got.length} words, first wrong at ${wrong}: ${out.slice(0, 150)}`);
  }

  // What cannot be made shallower without changing the answer.
  for (const [name, html] of [
    ['quotes', `${'<blockquote>'.repeat(2000)}x`],
    ['lists', `${'<ul><li>a '.repeat(1000)}x`],
    ['blocks Readability may drop', `${'<div class="comment">'.repeat(2000)}x`],
  ]) {
    const t = Date.now();
    const out = await read(html, 10000);
    check(`2,000 nested ${name} are refused (${Date.now() - t} ms)`, out === 'ERROR the page is nested too deeply to convert', out);
  }

  const inner = '<div>'.repeat(700);
  let out = await read(`<p>${'Seen text, and more of it. '.repeat(30)}</p>${inner}<div style="display:none">${inner}secret</div>`, 10000);
  check('text inside a hidden block stays hidden', /Seen text/.test(out) && !/secret/.test(out), out);
  out = unnest(`<div hidden>${'<div>'.repeat(600)}x`, []);
  check('and the hidden block is still around it', /^<html><head><\/head><body><div hidden="">.*x.*<\/div><\/body><\/html>$/.test(out) && out.split('<div>').length < 220, out);

  const ordinary = `<!DOCTYPE html><p>a<div class=x>${'<div>'.repeat(480)}b`;
  check('a page that is not that deep is not touched', unnest(ordinary, []) === ordinary);

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
