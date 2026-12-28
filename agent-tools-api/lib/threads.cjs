// Worker threads for work on pages from strangers. Parsing is synchronous, so a page or selector built
// to be slow holds whatever thread it runs on. On its own thread it runs out of time or memory there,
// that thread is replaced, and the caller gets an error while everything else carries on.
//
// The thread's side: post { ready: true } once loaded, then answer each message with { value },
// { refuse } (a message fit for the caller) or { error } (anything else). Posting { budget, slow } in
// between restarts the clock with that many milliseconds and that message for running out of them, and
// { again: true } restarts it as it was.

const { Worker } = require('worker_threads');

// A caller waits `waitMs` for a thread before it is told to come back. Time in which every thread is
// still starting does not count: that is not the pages being slow. Nobody waits at all once the pages
// already waiting come to this many characters, which is about the memory they take. Their number says
// little, because twenty ordinary pages are done in under a second, so that limit is only a backstop.
const WAITING_CHARS = 30000000;
const WAITING = 100;
const RETRY_SECONDS = 5; // what a caller who was turned away is told to wait
class Busy extends Error {}
// Node stops a thread that reaches its memory limit, but allows it only 16 MB more to stop in. New
// objects are kept apart from old ones and moved over together, and with the usual amount of them one
// such move went past that and ended the whole process, about every second time. So less is kept.
const NEW_OBJECTS_MB = 16;

// `words` holds the messages: name (what the thread is called), slow(seconds) and memory. Everything
// run() rejects with is written here or in a `refuse`, because the endpoints show it to the caller.
// What actually went wrong can name files on this server, so that goes to the log.
function pool({ file, role, execArgv = [], memoryMb, stackMb = 4, size = 1, waitMs, words }) {
  const threads = new Set(); // each { thread, ready, job }
  const waiting = [];

  const failure = (message, cause) => {
    if (cause) console.error(`${role}: ${message}:`, cause);
    return new Error(message);
  };
  const noStart = `the ${words.name} could not start`;
  const stopped = `the ${words.name} stopped unexpectedly`;

  function start() {
    const thread = new Worker(file, { workerData: { role }, execArgv, resourceLimits: { maxOldGenerationSizeMb: memoryMb, maxYoungGenerationSizeMb: NEW_OBJECTS_MB, stackSizeMb: stackMb } });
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
      if (m.ready) { me.ready = true; for (const job of waiting) job.wait(); if (me.job) me.job.send(); return; }
      if (!me.job) return;
      if (m.again) me.job.restart();
      else if (m.budget) me.job.clock(m.budget, m.slow);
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

  function assign(me, { message, timeoutMs, startupMs, resolve, reject, timer: queued }) {
    clearTimeout(queued);
    let timer;
    const after = (ms, error) => { clearTimeout(timer); timer = setTimeout(() => retire(me, error()), ms); };
    me.job = {
      clock: (ms, slow) => after(ms, () => failure(slow)),
      restart() { this.clock(timeoutMs, words.slow(timeoutMs / 1000)); },
      send() {
        // Each page has its own clock, which starts when a thread is ready for it, so neither a slow
        // page before it nor a slow start uses up its time.
        this.restart();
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
        try { me = start(); } catch (e) { const job = waiting.shift(); clearTimeout(job.timer); job.reject(failure(noStart, e)); continue; }
      }
      assign(me, waiting.shift());
    }
  }

  return {
    // `chars` is the length of the page in the message.
    run: (message, { timeoutMs, startupMs, chars = 0 }) => new Promise((resolve, reject) => {
      const job = { message, timeoutMs, startupMs, chars, resolve, reject };
      const leave = () => { waiting.splice(waiting.indexOf(job), 1); reject(new Busy(`the ${words.name} is busy with other pages; try again shortly`)); };
      job.wait = () => { if (!job.timer) job.timer = setTimeout(leave, waitMs); };
      waiting.push(job);
      next();
      if (!waiting.includes(job)) return;
      if (waiting.length > WAITING || waiting.reduce((sum, w) => sum + w.chars, 0) > WAITING_CHARS) leave();
      else if ([...threads].some((t) => t.ready)) job.wait();
    }),
    // Have a thread ready if there is room, so that it loads while the caller is waiting for the network.
    warm() { if (threads.size < size && ![...threads].some((t) => !t.job)) try { start(); } catch { /* run() will report it */ } },
  };
}

module.exports = { pool, Busy, RETRY_SECONDS };
