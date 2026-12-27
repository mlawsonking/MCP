// The plumbing every hook in this plugin shares: read the event off stdin, write a decision to
// stdout, and never be the reason a command fails.
//
// Failure posture, decided once and applied everywhere (the README says the same thing in prose):
// if this plugin throws, times out, or cannot read its own input, the tool call proceeds. A security
// guard that bricks a shell because of its own bug is a worse outcome than the check not running.
// But it is never silent about it — a guard that fails quietly is the fail-open bug this project
// exists to avoid, so an internal error produces a visible line saying the check did not run.
//
// stdout is parsed as JSON by Claude Code, so nothing else may ever be written there.

import { writeSync } from 'fs';
import { createRequire } from 'module';

const MAX_INPUT = 8 * 1024 * 1024;

// Resolves to the event, or says that the check did not run and exits. Every way of not getting an event
// (cut off, not JSON, not an object, too large, too slow) is the same fact to the user: nothing was looked at.
// `onOversize` lets a hook that can hold an action hold one it could not read.
export function readInput(hookName = 'hook', { timeoutMs = 5000, onOversize } = {}) {
  return new Promise((resolve) => {
    let data = '';
    let settled = false;
    const unread = (why) => { if (!settled) { settled = true; errored(hookName, why); } };
    const finish = (value) => { if (!settled) { settled = true; clearTimeout(timer); resolve(value); } };
    const timer = setTimeout(() => unread(`the event did not arrive within ${timeoutMs / 1000} seconds`), timeoutMs);

    try {
      process.stdin.setEncoding('utf8');
      process.stdin.on('data', (chunk) => {
        data += chunk;
        // Half an event cannot be parsed, and treating it as an empty one would be silence about
        // something that was never looked at.
        if (data.length > MAX_INPUT) {
          const why = `the event is larger than ${MAX_INPUT / 1048576} MB`;
          if (onOversize) onOversize(why);
          unread(why);
        }
      });
      process.stdin.on('end', () => {
        const event = parse(data);
        if (event && typeof event === 'object' && !Array.isArray(event)) finish(event);
        else unread('the event it was given is not readable JSON');
      });
      process.stdin.on('error', (e) => unread(`the event could not be read: ${e.message}`));
    } catch (e) {
      unread(`the event could not be read: ${e.message}`);
    }
  });
}

function parse(text) {
  try { return JSON.parse(text); } catch { return null; }
}

// Nothing to say. This is the common case and it has to cost nothing.
export function silent() {
  process.exit(0);
}

// fs.writeSync rather than process.stdout.write: writes to a pipe are asynchronous, and calling
// process.exit() straight after one can cut the JSON in half. A truncated decision is read as no
// decision, which would turn a block into a silent allow.
//
// Nothing invisible goes out. The engines already make what they quote from a command inert; this covers
// every string of every hook, whoever wrote it. Line breaks stay, because the messages are built from lines.
export function emit(payload) {
  let clean = (s) => s;
  try {
    const { printable } = createRequire(import.meta.url)('../../core/lib/show.js');
    clean = (s) => s.split('\n').map((line) => printable(line, 4000)).join('\n');
  } catch { /* a message with odd characters is better than no message */ }
  const walk = (v) => (typeof v === 'string' ? clean(v)
    : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)])) : v);
  try { writeSync(1, JSON.stringify(walk(payload))); } catch { /* a closed pipe is not our problem */ }
  process.exit(0);
}

// The guard itself broke. Say so where the user will see it, allow the action, and get out of the
// way. `detail` is the error text; it goes in the visible message because a hook error the user
// cannot diagnose is a hook they will disable rather than fix.
export function errored(hookName, detail) {
  emit({
    systemMessage: `agent-guards: the ${hookName} check did not run (${String(detail).slice(0, 200)}). The command was allowed through unchecked.`,
    suppressOutput: true,
  });
}

// Wrap a hook body so no throw can escape it.
export async function run(hookName, body) {
  try {
    await body();
    process.exit(0);
  } catch (e) {
    errored(hookName, (e && e.message) || e);
  }
}

// Every hook records what it did, and a ledger that cannot be written never stops a check.
export function note(require, entry) {
  try { require('../core/lib/ledger.js').record(entry); } catch { /* ignore */ }
}

// The single switch that turns the whole plugin off without uninstalling it. Documented in the
// README; named in the message whenever a hook blocks something, so nobody is ever stuck.
export function disabled() {
  const v = process.env.AGENT_GUARDS_DISABLE;
  return !!(v && String(v).trim() && String(v).trim() !== '0' && String(v).trim().toLowerCase() !== 'false');
}
