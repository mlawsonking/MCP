// Very deep pages through /api/read: never less text than converting the page as it is would give.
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

  // Pages where Readability keeps only part of a shallower copy, so they have to be converted as they
  // are. Each gave a part of its text, or a refusal, when the copy was used without checking.
  const some = (k) => Array.from({ length: k }, () => `<p>${sentence()}</p>`).join('');
  const around = (depth, open, tag) => { n = 0; const html = `<title>Deep</title><body>${open}${some(20)}${`<${tag}>`.repeat(depth)}${some(20)}`; return [html, n]; };
  for (const [name, [html, count]] of Object.entries({
    'an article with half its text 530 levels down': around(530, '<div class="article-content">', 'div'),
    'the same without a class, 700 levels': around(700, '<div>', 'div'),
    'text inside 1,200 nested sections': around(1200, '', 'section'),
    'text inside 1,200 nested quotes': around(1200, '', 'blockquote'),
    'text inside 1,200 blocks classed as comments': (() => { n = 0; return [`<title>Deep</title><body>${'<div class="comment">'.repeat(1200)}${some(4)}`, n]; })(),
  })) {
    const t = Date.now();
    const words = new Set((await read(html, 30000)).match(/\bw\d+\b/g));
    check(`${name}: all ${count} words (${Date.now() - t} ms)`, words.size === count, `${words.size} words`);
  }
  const span = await read(`<title>Deep</title><div>ALPHA before ${'<span>'.repeat(700)}BRAVO middle${'</span>'.repeat(700)} CHARLIE after, ${sentence()}</div><article>${some(10)}</article>`, 30000);
  check('a sentence with 700 nested <span>s in it stays one line', /^ALPHA before BRAVO middle CHARLIE after, w/m.test(span), span);
  const inText = unnest(`<div>one ${'<span>'.repeat(700)}two${'</span>'.repeat(700)} three</div>`, []).copy.replace(/<\/?span>/g, '');
  check('and the copy does not break it either', inText.includes('<div>one two three</div>'), inText);

  // Code after a picture or text, each inside spans of its own, in the copy and in a page left as it is.
  for (const depth of [100, 700]) {
    const code = await read(`<title>Deep</title><body>${some(5)}${'<span>word <img src="/i.png" alt="w"> <span><pre><code>a\n  b\n</code></pre> '.repeat(depth / 2)}`, 30000);
    const fences = code.match(/.*```.*/g) || [];
    check(`${depth} nested <span>s with code in them: each fence is on its own line`, fences.length === depth && fences.every((f) => f === '```'), fences.find((f) => f !== '```') || `${fences.length} fences`);
  }

  // The copy is an extra try, so it has to be a short one: this one took 9 seconds and was no use.
  const nests = `${'<div>'.repeat(500)}x${'</div>'.repeat(500)}`.repeat(35);
  check('a copy that would take long itself is not tried', unnest(`${nests}${'<div>'.repeat(5000)}y`, []).copy === null);
  check('unless the page cannot be converted without it', unnest(`${nests}${'<div>'.repeat(7000)}y`, []).copy !== null);
  check('20,000 paragraphs next to a deep nest are not too much', unnest(`${'<p>x</p>'.repeat(20000)}${'<div>'.repeat(700)}y`, []).copy !== null);

  // Deeper than anything that finishes, and nothing that may be split.
  const t = Date.now();
  let out = await read(`${'<blockquote>'.repeat(7000)}x`, 30000);
  check(`7,000 nested quotes are refused (${Date.now() - t} ms)`, out === 'ERROR the page is nested too deeply to convert', out);

  const inner = '<div>'.repeat(700);
  out = await read(`<p>${'Seen text, and more of it. '.repeat(30)}</p>${inner}<div style="display:none">${inner}secret</div>`, 10000);
  check('text inside a hidden block stays hidden', /Seen text/.test(out) && !/secret/.test(out), out);
  out = unnest(`<div hidden>${'<div>'.repeat(600)}x`, []).copy;
  check('and the hidden block is still around it', /^<html><head><\/head><body><div hidden="">.*x.*<\/div><\/body><\/html>$/.test(out) && out.split('<div>').length < 220, out);

  const ordinary = `<!DOCTYPE html><p>a<div class=x>${'<div>'.repeat(480)}b`;
  check('a page that is not that deep is not copied', unnest(ordinary, []) === null);

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
