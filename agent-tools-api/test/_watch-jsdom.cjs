// Loaded into the reader's worker by test/reader.cjs: reports the options each page is opened with.
// A page's own fetches cannot show this alone, because the window is closed before one gets out.
const Module = require('module');
const { BroadcastChannel } = require('worker_threads');

const channel = new BroadcastChannel('jsdom-options');
channel.unref();
const load = Module._load;
Module._load = function (name, ...rest) {
  const loaded = load.call(this, name, ...rest);
  if (name !== 'jsdom') return loaded;
  return { ...loaded, JSDOM: class extends loaded.JSDOM {
    constructor(html, options) { super(html, options); channel.postMessage(Object.keys(options)); }
  } };
};
