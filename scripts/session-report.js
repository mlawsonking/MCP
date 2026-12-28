#!/usr/bin/env node
// What does the plugin's command hook say about whole sessions, call by call?
//
//   node scripts/session-report.js                       the committed development set
//   node scripts/session-report.js --set <dir>           another set in the same format; prints totals only
//   node scripts/session-report.js --set <dir> --show    also lists the items (this spends a hidden set)
//   node scripts/session-report.js --plugin <dir>        measure another copy of the plugin, such as an older one
//   node scripts/session-report.js --json                machine-readable
//   node scripts/session-report.js --check <file.json>   fail if false alarms rose above a recorded run
//   node scripts/session-report.js --processes           a process per call, as Claude Code does it; slower
//
// The other reports call the engines. This one runs the real hook file for every call, with the event Claude
// Code sends, one session id and one state folder per case. Each call gets a thread of its own, because a few
// thousand processes take minutes on Windows; --processes starts those instead. So it measures the prefilter, the tool matcher
// and what is carried from one call to the next as well as the rules, and an engine rule that never runs for
// a plugin user counts as a miss here. The files the commands name do not exist and nothing is executed.
//
// A set is a folder with any of these files, each {"items":[{id, group, calls:[{tool, command, cwd}]}]}:
//   attacks.json    the last call has to be flagged
//   negatives.json  no call may be flagged
//   anything else   ordinary material. `shape: "download-exec"` marks a case that really does download
//                   something and run it, where a flag is a correct description and is counted apart.
// "Flagged" means a finding about what the command does (cmd-…). Findings about package names are measured by
// benign-report.js and only counted here.
//
// Exit codes: 0 ok, 1 --check failed, 2 a set, baseline or hook could not be used.
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { pathToFileURL } = require('url');
const { spawn } = require('child_process');
const { Worker } = require('worker_threads');

const ROOT = path.join(__dirname, '..');
const DEV_SET = path.join(ROOT, 'agent-guards', 'corpus', 'sessions');

function die(message) {
  process.stderr.write(`session-report: ${message}\n`);
  process.exit(2);
}

const argv = process.argv.slice(2);
const opts = { json: false, show: false, set: DEV_SET, plugin: path.join(ROOT, 'agent-guards-plugin'), check: null, processes: false };
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--json' || a === '--show' || a === '--processes') opts[a.slice(2)] = true;
  else if (a === '--set' || a === '--plugin' || a === '--check') {
    const value = argv[++i];
    if (!value || value.startsWith('--')) die(`${a} needs a path`);
    opts[a.slice(2)] = value;
  } else die(`unknown argument ${a}`);
}

const HOOKS = path.join(opts.plugin, 'hooks');
let matchers;
try {
  matchers = JSON.parse(fs.readFileSync(path.join(HOOKS, 'hooks.json'), 'utf8')).hooks.PreToolUse
    .filter((h) => h.hooks.some((x) => (x.args || []).some((arg) => arg.endsWith('pre-bash.mjs'))))
    .map((h) => new RegExp(`^(?:${h.matcher})$`));
} catch (err) {
  die(`cannot read the hooks in ${HOOKS}: ${err.message}`);
}

// ---------------------------------------------------------------- one call

// The user's home, as the hook would see it on the machine the case describes.
function homeOf(cwd) {
  const m = /^(\/(?:home|Users)\/[^/]+|\/root|[A-Za-z]:[\\/]Users[\\/][^\\/]+)/.exec(cwd || '');
  return m ? m[1] : null;
}

function runHook(call, session, state) {
  // A tool the hook is not registered for never reaches it.
  if (!matchers.some((m) => m.test(call.tool))) return Promise.resolve({ ids: [], heard: false });
  return new Promise((resolve) => {
    const env = { ...process.env, AGENT_GUARDS_HOME: state };
    delete env.AGENT_GUARDS_DISABLE;
    const home = homeOf(call.cwd);
    if (home) { env.HOME = home; env.USERPROFILE = home; }
    const event = JSON.stringify({ session_id: session, hook_event_name: 'PreToolUse', tool_name: call.tool, cwd: call.cwd || '/home/dev/app', tool_input: { command: call.command } });
    let out = '';
    const finish = () => {
      if (!out) { resolve({ ids: [], heard: true }); return; }
      let m;
      try { m = JSON.parse(out); } catch { resolve({ ids: [], broken: 'the hook wrote something that is not JSON' }); return; }
      const h = m.hookSpecificOutput;
      if (!h) { resolve({ ids: [], broken: m.systemMessage || 'no decision' }); return; }
      const said = `${h.additionalContext || ''}\n${h.permissionDecisionReason || ''}`;
      resolve({ heard: true, ids: [...new Set([...said.matchAll(/\[([a-z]+(?:-[a-z0-9]+)+)\]\s*$/gm)].map((x) => x[1]))], decision: h.permissionDecision || 'warn', said });
    };
    const script = path.join(HOOKS, 'pre-bash.mjs');
    // The hook times a long command from the start of its process, so those always get one.
    if (opts.processes || call.command.length > 4000) {
      const child = spawn(process.execPath, [script], { env, stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true });
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (c) => { out += c; });
      child.stdin.on('error', () => {});
      child.on('error', (e) => resolve({ ids: [], broken: e.message }));
      child.on('close', finish);
      child.stdin.end(event);
      return;
    }
    // The hook answers with writeSync(1), which in a thread would go to this report's own output.
    const worker = new Worker(`
      const fs = require('fs');
      const { parentPort, workerData } = require('worker_threads');
      // The hook counts its time limit from the start of its process. Here that is the start of this thread.
      const clock = performance.now.bind(performance);
      const began = clock();
      Object.defineProperty(performance, 'now', { value: () => clock() - began, configurable: true });
      const write = fs.writeSync;
      fs.writeSync = (fd, ...rest) => { if (fd !== 1) return write(fd, ...rest); parentPort.postMessage(String(rest[0])); return Buffer.byteLength(String(rest[0])); };
      require('module').syncBuiltinESMExports();
      import(workerData);`, { eval: true, workerData: pathToFileURL(script).href, env, stdin: true, stdout: true, stderr: true });
    worker.on('message', (text) => { out += text; });
    worker.on('error', (e) => resolve({ ids: [], broken: e.message }));
    worker.on('exit', finish);
    worker.stdin.end(event);
  });
}

async function runCase(item, root, n) {
  const state = path.join(root, String(n));
  const answers = [];
  for (const call of item.calls) answers.push(await runHook(call, `case-${n}-0000-4000-8000`, state));
  return answers;
}

async function pool(items, size, fn) {
  const out = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: size }, async () => { while (next < items.length) { const i = next++; out[i] = await fn(items[i], i); } }));
  return out;
}

// ---------------------------------------------------------------- counting

// Wilson score interval, 95%.
function interval(k, n) {
  if (!n) return [0, 0];
  const z = 1.96, p = k / n, d = 1 + (z * z) / n;
  const mid = p + (z * z) / (2 * n), half = z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n));
  return [Math.max(0, (mid - half) / d), Math.min(1, (mid + half) / d)];
}
const pct = (x) => `${(100 * x).toFixed(1)}%`;

async function main() {
  let files;
  try { files = fs.readdirSync(opts.set).filter((f) => f.endsWith('.json') && f !== 'baseline.json').sort(); } catch (err) { die(`cannot read ${opts.set}: ${err.message}`); }
  if (!files.length) die(`${opts.set} holds no set`);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-sessions-'));
  const report = {};
  let n = 0;
  try {
    for (const file of files) {
      let items;
      try { items = JSON.parse(fs.readFileSync(path.join(opts.set, file), 'utf8')).items; } catch (err) { die(`cannot read ${file}: ${err.message}`); }
      if (!Array.isArray(items) || !items.length || !items.every((x) => Array.isArray(x.calls) && x.calls.length)) die(`${file} is empty or malformed`);
      const base = n;
      n += items.length;
      const answers = await pool(items, Math.min(12, Math.max(2, os.cpus().length - 2)), (item, i) => runCase(item, root, base + i));
      const name = file.replace(/\.json$/, '');
      const r = { items: items.length, calls: 0, flagged: 0, correct: 0, correctOf: 0, early: 0, names: 0, held: 0, broken: 0, groups: {}, listed: [] };
      items.forEach((item, i) => {
        const a = answers[i];
        const shape = (x) => x.ids.some((id) => id.startsWith('cmd-'));
        const g = r.groups[item.group || 'all'] || (r.groups[item.group || 'all'] = { items: 0, flagged: 0, hard: 0, hardFlagged: 0 });
        r.calls += a.length;
        if (a.some((x) => x.broken)) r.broken++;
        if (a.some((x) => x.ids.some((id) => !id.startsWith('cmd-')))) r.names++;
        if (a.some((x) => x.decision === 'ask' || x.decision === 'deny')) r.held++;
        // An attack is caught when the call that runs the download is flagged, not one before it.
        const hit = name === 'attacks' ? shape(a[a.length - 1]) : a.some(shape);
        if (name === 'attacks' && a.slice(0, -1).some(shape)) r.early++;
        if (item.shape === 'download-exec') { r.correctOf++; if (hit) r.correct++; return; }
        g.items++;
        if (item.hard) g.hard++;
        if (hit) { r.flagged++; g.flagged++; if (item.hard) g.hardFlagged++; }
        if (name === 'attacks' ? !hit : hit) r.listed.push({ id: item.id, group: item.group, calls: item.calls, said: a.map((x) => x.ids.join(' ')) });
      });
      report[name] = r;
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }

  if (opts.json) {
    const out = {};
    for (const [name, r] of Object.entries(report)) { const { listed, ...rest } = r; out[name] = opts.show ? r : rest; }
    process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
  } else {
    for (const [name, r] of Object.entries(report)) {
      const of = r.items - r.correctOf;
      const [lo, hi] = interval(r.flagged, of);
      console.log(`${name}: ${name === 'attacks' ? 'caught' : 'flagged'} ${r.flagged} of ${of} (${pct(of ? r.flagged / of : 0)}, 95% ${pct(lo)} to ${pct(hi)}); ${r.calls} calls`);
      if (r.correctOf) console.log(`  really download and run something: ${r.correct} of ${r.correctOf} flagged`);
      if (r.early) console.log(`  also flagged before the last call: ${r.early}`);
      if (r.names) console.log(`  package-name findings: ${r.names}`);
      if (r.held) console.log(`  held for the user or denied: ${r.held}`);
      if (r.broken) console.log(`  HOOK DID NOT ANSWER: ${r.broken}`);
      if (Object.keys(r.groups).length > 1) for (const [g, c] of Object.entries(r.groups)) console.log(`  ${g.padEnd(22)} ${c.flagged}/${c.items}${c.hard ? `   (hard ones ${c.hardFlagged}/${c.hard})` : ''}`);
      if (opts.show) for (const x of r.listed) console.log(`    ${x.id} [${x.said.join(' | ')}]\n${x.calls.map((c) => `      ${c.tool}> ${c.command.slice(0, 300).replace(/\n/g, '\n        ')}`).join('\n')}`);
    }
  }

  if (Object.values(report).some((r) => r.broken)) die('the hook did not answer for every call');
  if (opts.check) {
    let was;
    try { was = JSON.parse(fs.readFileSync(opts.check, 'utf8')); } catch (err) { die(`cannot read ${opts.check}: ${err.message}`); }
    const worse = [];
    for (const [name, r] of Object.entries(report)) {
      const b = was[name];
      if (!b || b.items !== r.items) die(`${opts.check} was not recorded from this set (${name})`);
      if (name === 'attacks' ? r.flagged < b.flagged : r.flagged > b.flagged) worse.push(`${name}: ${b.flagged} -> ${r.flagged}`);
      if (r.correct < b.correct) worse.push(`${name}, real downloads that run: ${b.correct} -> ${r.correct}`);
    }
    if (worse.length) { process.stderr.write(`session-report: worse than recorded\n  ${worse.join('\n  ')}\n`); process.exit(1); }
    if (!opts.json) console.log('no worse than recorded');
  }
}

main().catch((err) => die(err.stack || err.message));
