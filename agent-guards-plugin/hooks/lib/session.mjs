// What one session has downloaded, so that running it in a later command can be noticed.
//
// One small file per session in the agent-guards folder, readable by its owner only. It holds the paths that
// a download was written to, the shortened name shown in a warning, and a few words of an archive's address.
// It never holds a command, a whole address or what is in a file. It is deleted when the session ends, and
// one that a session left behind is deleted after a day. AGENT_GUARDS_SESSION=0 turns it off.
//
// Everything here fails towards "nothing is known": a file that cannot be read or written costs a warning,
// never a command.

import { createHash, randomBytes } from 'crypto';
import { mkdirSync, readFileSync, writeFileSync, renameSync, unlinkSync, readdirSync, statSync, rmdirSync } from 'fs';
import { createRequire } from 'module';
import { join } from 'path';

const require = createRequire(import.meta.url);
const KEEP_MS = 24 * 60 * 60 * 1000;
const LOCK_MS = 300;
const MAX_BYTES = 1024 * 1024;

const folder = () => join(require('../../core/lib/paths.js').home(), 'sessions');
const fileFor = (id) => join(folder(), `${createHash('sha256').update(id).digest('hex').slice(0, 32)}.json`);
const off = () => /^(0|false|off|no)$/i.test(String(process.env.AGENT_GUARDS_SESSION || '').trim());
const usable = (id) => typeof id === 'string' && id.length > 0 && !off();

function load(file) {
  try {
    const { size, mtimeMs } = statSync(file);
    if (size > MAX_BYTES || Date.now() - mtimeMs > KEEP_MS) return null;
    const data = JSON.parse(readFileSync(file, 'utf8'));
    return data && Array.isArray(data.files) && Array.isArray(data.trees) ? data : null;
  } catch { return null; }
}

// Two commands can be checked at once. The lock is a folder, because making one either works or does not.
function locked(file, body) {
  const lock = `${file}.lock`;
  const until = Date.now() + LOCK_MS;
  let mine = false;
  for (;;) {
    try { mkdirSync(lock); mine = true; break; } catch (e) {
      if (e.code !== 'EEXIST' && e.code !== 'EPERM') break;
      if (Date.now() > until) break;                       // whoever had it is gone, or slow; write anyway
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
    }
  }
  try { body(); } finally { if (mine || Date.now() > until) try { rmdirSync(lock); } catch { /* gone */ } }
}

// Add what another command wrote down since `before` was read.
function merge(mine, now, before) {
  if (!now || (before && now.rev === before.rev)) return mine;
  const out = { files: [...mine.files], trees: [...mine.trees] };
  for (const [list, key] of [['files', 'path'], ['trees', 'dir']]) {
    const known = new Set([...mine[list], ...(before ? before[list] : [])].map((x) => x[key]));
    for (const x of now[list]) if (x && !known.has(x[key])) out[list].push(x);
  }
  return out;
}

export function openSession(id) {
  if (!usable(id)) return { on: false, state: null, save() {} };
  let file;
  try { file = fileFor(id); } catch { return { on: false, state: null, save() {} }; }
  const state = load(file);
  return {
    on: true,
    state: state && (state.files.length || state.trees.length) ? state : null,
    save(next) {
      if (!next || (!state && !next.files.length && !next.trees.length)) return;
      if (state && JSON.stringify([state.files, state.trees]) === JSON.stringify([next.files, next.trees])) return;
      try {
        mkdirSync(folder(), { recursive: true });
        if (!state) prune();
        locked(file, () => {
          const { files, trees } = merge(next, load(file), state);
          const temporary = `${file}.${randomBytes(4).toString('hex')}`;
          writeFileSync(temporary, JSON.stringify({ rev: randomBytes(6).toString('hex'), files, trees }), { mode: 0o600 });
          try { renameSync(temporary, file); } catch (e) { unlinkSync(temporary); throw e; }
        });
      } catch { /* the next command is read without it */ }
    },
  };
}

export function endSession(id) {
  if (typeof id !== 'string' || !id) return;
  try { unlinkSync(fileFor(id)); } catch { /* there was none */ }
}

// Files that sessions left behind. Only names this wrote are touched.
function prune() {
  for (const name of readdirSync(folder()).slice(0, 1000)) {
    if (!/^[0-9a-f]{32}\.json(\.[0-9a-f]{8})?$/.test(name)) continue;
    const file = join(folder(), name);
    try { if (Date.now() - statSync(file).mtimeMs > KEEP_MS) unlinkSync(file); } catch { /* another session got there first */ }
  }
}
