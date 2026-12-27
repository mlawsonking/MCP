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
//   Containment. The page is from a stranger, and parsing it is synchronous: a page built to be slow
//   used to hold the whole process for as long as it liked. Here it runs out of time or memory on its
//   own thread, that thread is replaced, and the caller gets an error.
//
// Both halves are in this one file so that Vercel's file tracing, which follows require() calls and
// not Worker paths, finds jsdom and the others from the handler.

const { Worker, isMainThread, parentPort, workerData } = require('worker_threads');

const TIMEOUT_MS = 15000;
const MEMORY_MB = 768;

if (!isMainThread && workerData && workerData.role === 'agent-tools-reader') {
  const { JSDOM } = require('jsdom');
  const { Readability } = require('@mozilla/readability');
  const TurndownService = require('turndown');

  const convert = (html, url) => {
    let title = ''; let byline = ''; let excerpt = ''; let markdown = '';
    const dom = new JSDOM(html, { url });
    try {
      const { document } = dom.window;
      const td = new TurndownService({ headingStyle: 'atx', codeBlockStyle: 'fenced', bulletListMarker: '-' });
      let article = null;
      try { article = new Readability(document).parse(); } catch { /* fall back to the whole body */ }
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

  parentPort.on('message', ({ html, url }) => {
    try { parentPort.postMessage({ value: convert(html, url) }); }
    catch (e) { parentPort.postMessage({ error: String((e && e.message) || e) }); }
  });
} else {
  let worker = null;
  let tail = Promise.resolve();

  function start() {
    const w = new Worker(__filename, {
      workerData: { role: 'agent-tools-reader' },
      execArgv: ['--experimental-require-module', '--disable-warning=ExperimentalWarning'],
      resourceLimits: { maxOldGenerationSizeMb: MEMORY_MB },
    });
    w.unref(); // an idle reader must not keep a process alive
    return w;
  }

  function run(html, url, timeoutMs) {
    return new Promise((resolve, reject) => {
      const w = worker || (worker = start());
      const finish = (settle, value, discard) => {
        clearTimeout(timer);
        for (const [n, f] of handlers) w.off(n, f);
        w.unref();
        if (discard) {
          if (worker === w) worker = null;
          w.on('error', () => {}); // whatever a dying thread still reports has been answered already
          w.terminate();
        }
        settle(value);
      };
      const timer = setTimeout(() => finish(reject, new Error(`the page took longer than ${timeoutMs / 1000} seconds to convert`), true), timeoutMs);
      const handlers = [
        ['message', (m) => (m.error === undefined ? finish(resolve, m.value) : finish(reject, new Error(m.error)))],
        ['error', (e) => finish(reject, e.code === 'ERR_WORKER_OUT_OF_MEMORY' ? new Error('the page needed too much memory to convert') : e, true)],
        ['exit', (code) => finish(reject, new Error(`the converter stopped (${code})`), true)],
      ];
      for (const [n, f] of handlers) w.on(n, f);
      w.ref();
      w.postMessage({ html, url });
    });
  }

  // One page at a time, each with its own clock, so a slow page cannot use up the next one's time.
  function toMarkdown(html, url, { timeoutMs = TIMEOUT_MS } = {}) {
    const job = tail.then(() => run(html, url, timeoutMs));
    tail = job.catch(() => {});
    return job;
  }

  module.exports = { toMarkdown };
}
