// Worker threads for work on pages from strangers. Parsing is synchronous, so a page or selector built
// to be slow holds whatever thread it runs on. On its own thread it runs out of time or memory there,
// that thread is replaced, and the caller gets an error while everything else carries on.
//
// The thread's side: post { ready: true } once loaded, then answer each message with { value },
// { refuse } (a message fit for the caller) or { error } (anything else). Posting { budget, slow } in
// between restarts the clock with that many milliseconds and that message for running out of them.

const { Worker } = require('worker_threads');

// `words` holds the messages: name (what the thread is called), slow(seconds) and memory. Everything
// run() rejects with is written here or in a `refuse`, because the endpoints show it to the caller.
// What actually went wrong can name files on this server, so that goes to the log.
function pool({ file, role, execArgv = [], memoryMb, size = 1, words }) {
  const threads = new Set(); // each { thread, ready, job }
  const waiting = [];

  const failure = (message, cause) => {
    if (cause) console.error(`${role}: ${message}:`, cause);
    return new Error(message);
  };
  const noStart = `the ${words.name} could not start`;
  const stopped = `the ${words.name} stopped unexpectedly`;

  function start() {
    const thread = new Worker(file, { workerData: { role }, execArgv, resourceLimits: { maxOldGenerationSizeMb: memoryMb } });
    const me = { thread, ready: false, job: null };
    threads.add(me);
    // These stay on for the life of the thread. It can die between pages too, and then the next page
    // has to get a new one, and an 'error' with no listener would take this process down.
    thread.on('error', (e) => {
      if (e && e.code === 'ERR_WORKER_OUT_OF_MEMORY') retire(me, failure(words.memory));
      else retire(me, failure(me.ready ? stopped : noStart, e));
    });
    thread.on('exit', (code) => {
      if (threads.has(me)) retire(me, failure(me.ready ? stopped : noStart, `exit code ${code}`));
    });
    thread.on('message', (m) => {
      if (m.ready) { me.ready = true; if (me.job) me.job.send(); return; }
      if (!me.job) return;
      if (m.budget) me.job.clock(m.budget, m.slow);
      else if (m.refuse) me.job.settle(new Error(m.refuse));
      else if (m.error === undefined) me.job.settle(null, m.value);
      else me.job.settle(failure(words.failed, m.error));
    });
    thread.unref(); // an idle thread must not keep a process alive
    return me;
  }

  // Stop using a thread, and answer the page it was on, if any.
  function retire(me, error) {
    threads.delete(me);
    me.thread.terminate();
    if (me.job) me.job.settle(error);
  }

  function assign(me, { message, timeoutMs, startupMs, resolve, reject }) {
    let timer;
    const after = (ms, error) => { clearTimeout(timer); timer = setTimeout(() => retire(me, error()), ms); };
    me.job = {
      clock: (ms, slow) => after(ms, () => failure(slow)),
      send() {
        // Each page has its own clock, which starts when a thread is ready for it, so neither a slow
        // page before it nor a slow start uses up its time.
        this.clock(timeoutMs, words.slow(timeoutMs / 1000));
        me.thread.postMessage(message);
      },
      settle(error, value) {
        clearTimeout(timer);
        me.job = null;
        me.thread.unref();
        if (error) reject(error); else resolve(value);
        next();
      },
    };
    me.thread.ref();
    if (me.ready) me.job.send();
    else after(startupMs, () => failure(noStart, `not ready after ${startupMs} ms`));
  }

  function next() {
    while (waiting.length) {
      const free = [...threads].filter((t) => !t.job);
      let me = free.find((t) => t.ready) || free[0];
      if (!me) {
        if (threads.size >= size) return;
        try { me = start(); } catch (e) { waiting.shift().reject(failure(noStart, e)); continue; }
      }
      assign(me, waiting.shift());
    }
  }

  return {
    run: (message, { timeoutMs, startupMs }) => new Promise((resolve, reject) => {
      waiting.push({ message, timeoutMs, startupMs, resolve, reject });
      next();
    }),
    // Have a thread ready if there is room, so that it loads while the caller is waiting for the network.
    warm() { if (threads.size < size && ![...threads].some((t) => !t.job)) try { start(); } catch { /* run() will report it */ } },
  };
}

module.exports = { pool };
