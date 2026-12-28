// CSS selectors run on a page, on a worker thread. See threads.cjs for why. The page and the selectors
// both come from strangers, and one selector can take minutes on the right page.
//
// Both halves are in this one file so that Vercel's file tracing, which follows import() and require()
// calls and not Worker paths, finds html.mjs and its packages from the handler.

const { isMainThread, parentPort, workerData } = require('worker_threads');
const { pool } = require('./threads.cjs');

// All the selectors of one request together. Ordinary pages take milliseconds. The slowest that
// test/hostile.cjs expects an answer for takes 2 to 3 seconds of processor time.
const SELECT_MS = 5000;
const PARSE_MS = 10000; // for parsing the page before that; the worst 3 MB of markup takes seconds
const GRACE_MS = 500; // the thread stops itself at SELECT_MS and is reused; if it cannot, it is ended
const STARTUP_MS = 15000;
const MEMORY_MB = 768;
const MAX_TEXT = 5000000; // characters in the answer; Vercel refuses to send more than 4.5 MB anyway
const THREADS = 3; // at once, so that one slow request does not hold up the next

const SLOW = 'the selectors took too long on this page';

if (!isMainThread && workerData && workerData.role === 'agent-tools-extractor') {
  import('./html.mjs').then(({ load, select, text, attr: attrOf, checkTime, TooSlow }) => {
    class TooMuch extends Error {}

    const run = ({ html, url, selectors }) => {
      const doc = load(html);
      parentPort.postMessage({ budget: SELECT_MS + GRACE_MS, slow: SLOW });
      const deadline = Date.now() + SELECT_MS;
      const data = {};
      let size = 0;
      for (const [key, raw] of selectors) {
        let sel = raw;
        let attr = null, all = false;
        const atIdx = sel.lastIndexOf('@');
        if (atIdx > 0) { attr = sel.slice(atIdx + 1).trim(); sel = sel.slice(0, atIdx); }
        if (attr && attr.endsWith('[]')) { all = true; attr = attr.slice(0, -2).trim(); }
        sel = sel.trim();
        if (sel.endsWith('[]')) { all = true; sel = sel.slice(0, -2).trim(); }
        const getVal = (el) => {
          checkTime(deadline);
          let v = attr ? (attrOf(el, attr) || '') : text(el);
          v = (v || '').replace(/\s+/g, ' ').trim();
          if (attr && /^(href|src|data-src|poster)$/i.test(attr) && v) { try { v = new URL(v, url).href; } catch {} }
          if ((size += v.length) > MAX_TEXT) throw new TooMuch('the selectors matched too much text');
          return v;
        };
        let els;
        try { els = select(sel, doc, { deadline }); } catch (e) { if (e instanceof TooSlow) throw e; data[key] = all ? [] : null; continue; }
        if (all) data[key] = els.map(getVal).filter(Boolean);
        else data[key] = els.length ? getVal(els[0]) : null;
      }
      return data;
    };

    parentPort.on('message', (job) => {
      try { parentPort.postMessage({ value: run(job) }); }
      catch (e) {
        parentPort.postMessage(e instanceof TooSlow || e instanceof TooMuch ? { refuse: e.message } : { error: String((e && e.stack) || e) });
      }
    });
    parentPort.postMessage({ ready: true });
  });
} else {
  const extractor = pool({
    file: __filename,
    role: 'agent-tools-extractor',
    memoryMb: MEMORY_MB,
    size: THREADS,
    words: {
      name: 'extractor',
      slow: (seconds) => `the page took longer than ${seconds} seconds to parse`,
      memory: 'the page and selectors needed too much memory',
      failed: 'the selectors could not be run on this page',
    },
  });

  module.exports = {
    // `selectors` is a list of [key, selector]. Resolves to { key: text, list of texts, or null }.
    extract: (html, url, selectors) => extractor.run({ html, url, selectors }, { timeoutMs: PARSE_MS, startupMs: STARTUP_MS }),
    warm: extractor.warm,
  };
}
