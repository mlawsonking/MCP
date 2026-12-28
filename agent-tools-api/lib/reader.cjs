// Page to article Markdown (jsdom, Readability, Turndown), on a worker thread.
//
// A worker for two reasons.
//
//   Deployment. Every jsdom with the fixed parse5 loads it with require(), and parse5 is an ES module
//   now. Vercel starts functions with require() of ES modules switched off, so requiring jsdom in the
//   handler works everywhere except in production. A worker takes its own Node flags, so it can turn
//   that on for itself whatever the parent was started with. test/deploy-shape.cjs runs this with the
//   parent's switch off.
//
//   Containment. The page is from a stranger, and parsing it is synchronous. See threads.cjs.
//
// Both halves are in this one file so that Vercel's file tracing, which follows require() calls and
// not Worker paths, finds jsdom and the others from the handler.

const { isMainThread, parentPort, workerData } = require('worker_threads');
const { pool } = require('./threads.cjs');

const TIMEOUT_MS = 15000; // for one page, counted from when the worker is ready for it
const STARTUP_MS = 30000; // for loading jsdom and the rest: 1.5 seconds on an idle laptop, 15 on a very busy one
const WAIT_MS = 20000; // for the thread. There is one, and eight articles of 0.5 MB took it 6 to 21 seconds, depending on the machine
const MEMORY_MB = 768;

if (!isMainThread && workerData && workerData.role === 'agent-tools-reader') {
  const { JSDOM } = require('jsdom');
  const { Readability } = require('@mozilla/readability');
  const TurndownService = require('turndown');
  const { unnest } = require('./unnest.cjs');

  // Readability 0.6 with three of its internal steps adjusted. package.json pins the exact version, and
  // test/readability.cjs fails if any of them stops applying.
  //
  // What still differs from 0.5 is meant by its authors, and is nearly all text that 0.5 left out:
  // footnotes, tables of data, short lines without links, and ordered lists that keep their numbers.
  // Of 77 live pages compared in December 2026, 22 differ and none is shorter. The one loss of form
  // seen: a heading with a small block inside it ("Example 1 of 4:") now keeps that block, and then
  // Turndown puts the heading's own text on a line without its #.
  class Reader extends Readability {
    // 0.6 stopped removing the visible byline when the page's metadata names an author, so "By Bob"
    // became the first line of the text and often the excerpt. Not showing it the metadata until the
    // article has been picked out keeps what /read has always returned.
    _grabArticle(...args) {
      const { byline } = this._metadata;
      this._metadata.byline = undefined;
      try { return super._grabArticle(...args); } finally { this._metadata.byline = byline; }
    }

    // For every candidate, 0.6 adds up the text length of each element inside it, reading all of that
    // text again each time. On a thousand nested <div>s that took 25 seconds. The same sums are built
    // here from the ones already worked out for the children, and forgotten when something is removed.
    _cleanConditionally(...args) {
      this._sums = new Map();
      try { return super._cleanConditionally(...args); } finally { this._sums = null; }
    }
    _removeNodes(nodes, filter) {
      if (!this._sums || !filter) return super._removeNodes(nodes, filter);
      return super._removeNodes(nodes, (...args) => {
        const remove = filter.apply(this, args);
        if (remove) this._sums.clear();
        return remove;
      });
    }
    _getTextDensity(el, tags) {
      // 0.6 also removes a <div> when none of its text is in one of these tags, and headings are not
      // among them. So a section heading was lost if the rest of its <div> had no text left: an empty
      // permalink, or buttons, as on react.dev. The only other caller asks about headings alone, and
      // SPAN tells the two apart. A heading that is mostly a link, or in a block classed as a sidebar,
      // is still removed by other checks.
      if (tags.includes('SPAN')) tags = [...tags, 'H1', 'H2', 'H3', 'H4', 'H5', 'H6'];
      if (!this._sums) return super._getTextDensity(el, tags);
      const key = tags.join();
      let sums = this._sums.get(key);
      if (!sums) this._sums.set(key, sums = new Map());
      const wanted = new Set(tags.map((t) => t.toLowerCase()));
      const length = (node) => this._getInnerText(node, true).length;
      const total = length(el);
      if (total === 0) return 0;
      // Children before parents, on a list of our own: pages nest deeper than the call stack goes.
      const todo = [el];
      while (todo.length) {
        const node = todo[todo.length - 1];
        const children = [...node.children];
        const missing = sums.has(node) ? [] : children.filter((c) => !sums.has(c));
        if (missing.length) { for (const c of missing) todo.push(c); continue; }
        todo.pop();
        if (!sums.has(node)) sums.set(node, children.reduce((n, c) => n + sums.get(c) + (wanted.has(c.localName) ? length(c) : 0), 0));
      }
      return sums.get(el) / total;
    }
  }

  const { unlikelyCandidates, negative, byline: author } = Readability.prototype.REGEXPS;

  // `complete` is given for a page that was changed first. Then the answer is null unless the article
  // passes it.
  const convert = (html, url, complete) => {
    let title = ''; let byline = ''; let excerpt = ''; let markdown = '';
    // No runScripts and no resources: jsdom then runs nothing on the page and fetches nothing it names.
    const dom = new JSDOM(html, { url });
    try {
      const { document } = dom.window;
      const td = new TurndownService({ headingStyle: 'atx', codeBlockStyle: 'fenced', bulletListMarker: '-' });
      // Turndown trims what is inside an inline element that has a space at either end, and with it the
      // line breaks around a <pre> in there. Its fence then ran on from the text or picture before it.
      td.addRule('fence', {
        filter: ['span', 'font', 'big', 'small', 'u'],
        replacement: (content) => (/^\s*`{3,}\S*\n/.test(content) ? '\n\n' : '') + content + (/\n`{3,}\s*$/.test(content) ? '\n\n' : ''),
      });
      let article = null;
      try { article = new Reader(document).parse(); } catch { /* fall back to the whole body */ }
      if (complete && !(article && article.content && complete(article))) return null;
      if (article && article.content) {
        title = article.title || document.title || '';
        byline = article.byline || ''; excerpt = article.excerpt || '';
        markdown = td.turndown(article.content);
      } else {
        title = document.title || '';
        const b = document.body;
        markdown = td.turndown(b ? b.innerHTML : html);
      }
    } finally {
      dom.window.close(); // the thread is reused, so do not leave the page's window behind
    }
    return { title, byline, excerpt, markdown: markdown.replace(/\n{3,}/g, '\n\n').trim() };
  };

  const answer = ({ html, url }) => {
    const deep = unnest(html, [unlikelyCandidates, negative, author]);
    if (deep) {
      const value = deep.copy && convert(deep.copy, url, deep.complete);
      if (value) return { value };
      if (deep.hopeless) return { refuse: 'the page is nested too deeply to convert' };
      parentPort.postMessage({ again: true }); // the copy took a few seconds at most, see MOST_WORK
    }
    return { value: convert(html, url) };
  };

  parentPort.on('message', (page) => {
    try { parentPort.postMessage(answer(page)); }
    catch (e) { parentPort.postMessage({ error: String((e && e.stack) || e) }); }
  });
  parentPort.postMessage({ ready: true });
} else {
  const reader = pool({ // one page at a time
    file: __filename,
    role: 'agent-tools-reader',
    execArgv: ['--experimental-require-module', '--disable-warning=ExperimentalWarning'],
    memoryMb: MEMORY_MB,
    waitMs: WAIT_MS,
    words: {
      name: 'converter',
      slow: (seconds) => `the page took longer than ${seconds} seconds to convert`,
      memory: 'the page needed too much memory to convert',
      failed: 'the page could not be converted',
    },
  });
  const toMarkdown = (html, url, { timeoutMs = TIMEOUT_MS, startupMs = STARTUP_MS } = {}) => reader.run({ html, url }, { timeoutMs, startupMs, chars: html.length });

  module.exports = { toMarkdown };
}
