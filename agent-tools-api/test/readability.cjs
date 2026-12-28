// What /api/read keeps and drops, where Readability 0.6 differs from the version before it, and the
// internal steps of it that lib/reader.cjs adjusts. Run: node test/readability.cjs
//
// Those steps are not a public interface, so package.json pins the version. If a new one renames a
// step, stops calling it, or no longer needs the adjustment, this says so.
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

// Loaded here directly, so it needs what the worker gives itself: require() of ES modules.
const FLAG = '--experimental-require-module';
if (!process.execArgv.includes(FLAG)) process.exit(spawnSync(process.execPath, [FLAG, '--disable-warning=ExperimentalWarning', __filename], { stdio: 'inherit' }).status ?? 1);

const { JSDOM } = require('jsdom');
const { Readability } = require('@mozilla/readability');
const TurndownService = require('turndown');
const { toMarkdown } = require('../lib/reader.cjs');

const PAGE = 'https://fixtures.example.com/tides';
const html = fs.readFileSync(path.join(__dirname, 'fixtures', 'read', 'readability.html'), 'utf8');
const want = fs.readFileSync(path.join(__dirname, 'fixtures', 'read', 'readability.md'), 'utf8').trim();
let pass = 0; let fail = 0;
const check = (name, ok, info = '') => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `  :: ${info}`}`); };

(async () => {
  const { markdown, byline } = await toMarkdown(html, PAGE);
  check('keeps a heading beside an empty permalink', markdown.includes('## Reading the gauge'), markdown);
  check('keeps a heading beside buttons', markdown.includes('### When the wind is up'), markdown);
  check('drops a heading that is only a link elsewhere', !markdown.includes('Another story'), markdown);
  check('drops a heading in a block classed as a sidebar', !markdown.includes('Follow the harbour'), markdown);
  check('drops the visible byline and still reports it', !markdown.includes('Ann Lee') && byline === 'Ann Lee', byline);
  check('keeps a footnote', markdown.includes('two centimetres high'), markdown);
  check('the whole answer is the recorded one', markdown === want, markdown);

  // Readability as it comes, watching the steps that are adjusted.
  const calls = {};
  const densities = [];
  const steps = ['_grabArticle', '_cleanConditionally', '_removeNodes', '_getTextDensity', '_getInnerText'];
  class Watched extends Readability {}
  for (const step of steps) {
    check(`Readability still has ${step}`, typeof Readability.prototype[step] === 'function');
    Watched.prototype[step] = function (...args) {
      calls[step] = (calls[step] || 0) + 1;
      if (step === '_getTextDensity') densities.push(args[1]);
      return Readability.prototype[step].apply(this, args);
    };
  }
  const reader = new Watched(new JSDOM(html, { url: PAGE }).window.document);
  const plain = new TurndownService({ headingStyle: 'atx' }).turndown(reader.parse().content);
  check('and calls every one of them', steps.every((s) => calls[s] > 0), JSON.stringify(calls));
  check('text density is asked for with SPAN, or for headings alone', densities.some((t) => t.includes('SPAN') && !t.includes('h2')) && densities.some((t) => t.includes('h2') && !t.includes('SPAN')) && densities.every((t) => t.includes('SPAN') !== t.includes('h2')), JSON.stringify(densities.slice(0, 4)));
  check('it still reads the byline from _metadata', reader._metadata && reader._metadata.byline === 'Ann Lee', JSON.stringify(reader._metadata));
  check('the heading adjustment is still needed', !plain.includes('Reading the gauge') && !plain.includes('When the wind is up'), plain);
  check('the byline adjustment is still needed', plain.includes('By Ann Lee'), plain);

  const pinned = require('../package.json').dependencies['@mozilla/readability'];
  const installed = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'node_modules', '@mozilla', 'readability', 'package.json'), 'utf8')).version;
  check('the version is pinned exactly', pinned === installed, `${pinned} wanted, ${installed} installed`);

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
