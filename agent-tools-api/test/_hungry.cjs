// A thread for test/extractor.cjs that parses a page and keeps the result, whatever it takes.
const { parentPort } = require('worker_threads');

import('../lib/html.mjs').then(({ load, select, text }) => {
  parentPort.on('message', (html) => {
    const doc = load(html);
    parentPort.postMessage({ value: select('a', doc).map(text).concat(select('a:gt(1) ~ a', doc).map(text)).length });
  });
  parentPort.postMessage({ ready: true });
});
