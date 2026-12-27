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

const TIMEOUT_MS = 15000; // for one page, counted from when the worker is ready for it
const STARTUP_MS = 30000; // for loading jsdom and the rest: 1.5 seconds on an idle laptop, 15 on a very busy one
const MEMORY_MB = 768;

if (!isMainThread && workerData && workerData.role === 'agent-tools-reader') {
  const { JSDOM } = require('jsdom');
  const { Readability } = require('@mozilla/readability');
  const TurndownService = require('turndown');

  // Readability 0.6 with two of its internal steps adjusted. The lockfile pins the version, and
  // test/golden.cjs and test/reader.cjs notice if either stops applying.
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

  const convert = (html, url) => {
    let title = ''; let byline = ''; let excerpt = ''; let markdown = '';
    // No runScripts and no resources: jsdom then runs nothing on the page and fetches nothing it names.
    const dom = new JSDOM(html, { url });
    try {
      const { document } = dom.window;
      const td = new TurndownService({ headingStyle: 'atx', codeBlockStyle: 'fenced', bulletListMarker: '-' });
      let article = null;
      try { article = new Reader(document).parse(); } catch { /* fall back to the whole body */ }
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
    catch (e) { parentPort.postMessage({ error: String((e && e.stack) || e) }); }
  });
  parentPort.postMessage({ ready: true });
} else {
  let current = null; // the running worker: { thread, ready, job }
  let tail = Promise.resolve();

  // Everything toMarkdown rejects with is written here, because /read shows it to the caller. What
  // actually went wrong can name files on this server, so that goes to the log.
  const failure = (message, cause) => {
    if (cause) console.error(`reader: ${message}:`, cause);
    return new Error(message);
  };

  function start() {
    const thread = new Worker(__filename, {
      workerData: { role: 'agent-tools-reader' },
      execArgv: ['--experimental-require-module', '--disable-warning=ExperimentalWarning'],
      resourceLimits: { maxOldGenerationSizeMb: MEMORY_MB },
    });
    const me = { thread, ready: false, job: null };
    // These stay on for the life of the thread. It can die between pages too, and then the next page
    // has to get a new one, and an 'error' with no listener would take this process down.
    thread.on('error', (e) => {
      if (e && e.code === 'ERR_WORKER_OUT_OF_MEMORY') retire(me, failure('the page needed too much memory to convert'));
      else retire(me, failure(me.ready ? 'the converter stopped unexpectedly' : 'the converter could not start', e));
    });
    thread.on('exit', (code) => {
      if (current === me || me.job) retire(me, failure(me.ready ? 'the converter stopped unexpectedly' : 'the converter could not start', `exit code ${code}`));
    });
    thread.on('message', (m) => {
      if (m.ready) { me.ready = true; if (me.job) me.job.send(); return; }
      if (!me.job) return;
      if (m.error === undefined) me.job.settle(null, m.value);
      else me.job.settle(failure('the page could not be converted', m.error));
    });
    thread.unref(); // an idle reader must not keep a process alive
    return me;
  }

  // Stop using a worker, and answer the page it was on, if any.
  function retire(me, error) {
    if (current === me) current = null;
    me.thread.terminate();
    if (me.job) me.job.settle(error);
  }

  function run(html, url, timeoutMs, startupMs) {
    return new Promise((resolve, reject) => {
      let me;
      try { me = current || (current = start()); }
      catch (e) { reject(failure('the converter could not start', e)); return; }
      let timer;
      me.job = {
        send() {
          clearTimeout(timer);
          timer = setTimeout(() => retire(me, failure(`the page took longer than ${timeoutMs / 1000} seconds to convert`)), timeoutMs);
          me.thread.postMessage({ html, url });
        },
        settle(error, value) {
          clearTimeout(timer);
          me.job = null;
          me.thread.unref();
          if (error) reject(error); else resolve(value);
        },
      };
      me.thread.ref();
      if (me.ready) me.job.send();
      else timer = setTimeout(() => retire(me, failure('the converter could not start', `not ready after ${startupMs} ms`)), startupMs);
    });
  }

  // One page at a time, each with its own clock, so a slow page cannot use up the next one's time.
  function toMarkdown(html, url, { timeoutMs = TIMEOUT_MS, startupMs = STARTUP_MS } = {}) {
    const job = tail.then(() => run(html, url, timeoutMs, startupMs));
    tail = job.catch(() => {});
    return job;
  }

  module.exports = { toMarkdown };
}
