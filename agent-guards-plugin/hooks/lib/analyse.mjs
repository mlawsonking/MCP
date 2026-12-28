// What the install hook finds out about a command, apart from what it says about it.
//
// Loaded by the hook directly, and as a process of its own for long commands (see pre-bash.mjs).

import { createRequire } from 'module';
import { readFileSync, writeSync } from 'fs';
import { fileURLToPath } from 'url';

const require = createRequire(import.meta.url);

// Counted from the start of the hook. Reading the command stops at the first, so that a name found in what
// was read can still be looked up and denied before the second.
const PARSE_MS = 4000;
const NAMES_MS = 6000;
export const MAX_LINES = 20;
const MAX_KEPT = 1000;
const MANY_NAMES = 300;
const clip = (text, id) => `${text.length > 600 ? `${text.slice(0, 600)}…` : text} [${id}]`;

// Returns { result, state }. `result` is null when there is nothing in the command to look at. `state` is what
// a later command in the session needs to know, when `context.keepState` asks for it. `context` also says which
// language the command is in and where it runs (see trackDownloads in engines/shellflow.js).
//
// Names are decided first. A command with a blocked name in it is refused whatever else it does, so nothing that
// goes wrong in reading the rest, not even one that ends the process, can let it through.
export function analyse(command, started, context = {}) {
  const { parse } = require('../../core/engines/shellcmd.js');
  let names = null;
  const parsed = parse(command, {
    ...context,
    deadline: started + PARSE_MS,
    onInstalls(installs) { names = nameFindings(installs, started); return names.blocking.length > 0; },
  });
  return { result: findings(parsed, names), state: parsed.state || null };
}

function nameFindings(installs, started) {
  const blocking = [];
  const warnings = [];
  const unread = [];
  const seen = new Map();
  if (!installs.length) return { blocking, warnings, unread, names: [], checked: 0 };
  const { show } = require('../../core/lib/show.js');
  const { inspect } = require('../../core/engines/pkgname.js');
  const deadline = started + NAMES_MS;
  for (const install of installs) {
    for (const skip of install.skipped) if (unread.length < MAX_KEPT) unread.push(`${skip.arg} (${skip.reason})`);
    for (const pkg of install.packages) seen.set(`${install.ecosystem}:${pkg.name}`, [pkg.name, install.ecosystem]);
  }

  // A look at the clock costs about as much as a name does, so it is taken every so often.
  const names = [...seen.values()];
  const check = (opts) => {
    let done = 0;
    for (const [name, ecosystem] of names) {
      if (done % 64 === 63 && Date.now() > deadline) break;
      done++;
      const result = inspect(name, ecosystem, opts);
      if (!result || !result.ok) continue;
      for (const finding of result.findings || []) {
        const line = clip(`${show(name)}: ${finding.message}`, finding.id);
        if (finding.severity === 'critical') blocking.push({ line, id: finding.id, name });
        else warnings.push({ line, id: finding.id, name });
      }
    }
    return done;
  };
  // With a great many names, the rules that are a lookup go over all of them first. They hold most of what
  // can block, and they are quick enough that padding does not keep a name from being reached.
  let checked = 0;
  if (names.length > MANY_NAMES) {
    checked = check({ quick: true, useCache: false });
    warnings.length = 0;
  }
  if (!blocking.length) checked = check({});
  return { blocking, warnings, unread, names, checked };
}

function findings(parsed, { blocking, warnings, unread, names, checked }) {
  if (!parsed.installs.length && !parsed.risky.length && !parsed.unchecked.length) return null;
  // What a size limit left out. Unlike `unread` this is said out loud: it only happens to a command of
  // extraordinary size, and there "nothing found" would be a claim about text nobody looked at.
  const limits = parsed.unchecked.map((u) => u.reason);
  // Every line the user sees carries its rule id, package findings and command findings alike. It is
  // how someone looks a finding up, and how they tell us which rule is wrong.
  // What the command does goes first: the list is cut at twenty lines, and names are what padding is made of.
  warnings.unshift(...parsed.risky.map((r) => ({ line: clip(r.message, r.id), id: r.id, name: 'command' })));
  if (checked < names.length) limits.push(`${names.length - checked} of the ${names.length} package names in it were not fully checked`);
  return {
    blocking: blocking.slice(0, MAX_KEPT), warnings: warnings.slice(0, MAX_KEPT), limits, unread,
    checked: { count: checked, subject: names.slice(0, MAX_LINES).map(([name]) => name).join(' ').slice(0, 100) },
    installs: parsed.installs.length,
  };
}

if (process.argv[2] === '--child' && process.argv[1] === fileURLToPath(import.meta.url)) {
  let answer;
  try {
    const { command, started, context } = JSON.parse(readFileSync(0, 'utf8'));
    answer = analyse(command, started, context);
  } catch (e) {
    answer = { error: `the check failed (${String((e && e.message) || e).slice(0, 200)})` };
  }
  const bytes = Buffer.from(JSON.stringify(answer));
  for (let at = 0; at < bytes.length;) {
    try { at += writeSync(1, bytes, at); } catch (e) { if (e.code !== 'EAGAIN') break; }
  }
}
