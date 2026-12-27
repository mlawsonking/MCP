#!/usr/bin/env node
// How often do the offline checks speak up about ordinary things?
//
//   node scripts/benign-report.js                      the committed development set
//   node scripts/benign-report.js --json               the same, machine-readable
//   node scripts/benign-report.js --holdout <dir>      a held-out set in the same format, plus its
//                                                      attack files; prints totals only
//   node scripts/benign-report.js --holdout <dir> --show   also lists the items (this spends the holdout)
//   node scripts/benign-report.js --check <file.json>  fail if false alarms rose above a recorded run
//
// A baseline for --check is simply the output of --json, from the same kind of set.
//
// "Flagged" means an engine returned at least one finding. "Would block" means at least one of those
// findings has severity `critical`; everything else flagged only warns. For a command marked
// download-exec (it really does fetch something and run it) a finding is a correct description, not a
// false alarm, so those are counted apart.
//
// Exit codes: 0 ok, 1 --check failed, 2 a dataset or baseline is missing, empty or malformed.
'use strict';

const fs = require('fs');
const path = require('path');

const CORE = path.join(__dirname, '..', 'agent-guards');
const shellcmd = require(path.join(CORE, 'engines', 'shellcmd.js'));
const pkgname = require(path.join(CORE, 'engines', 'pkgname.js'));
const injection = require(path.join(CORE, 'engines', 'injection.js'));

const BENIGN_DIR = path.join(CORE, 'corpus', 'benign');
const BASE_FILES = ['commands.json', 'packages-npm.json', 'packages-pypi.json'];
const HOLDOUT_FILES = ['attacks-names.json', 'attacks-shell.json', 'negatives-shell.json', 'injections.json', 'texts-benign.json'];

function die(message) {
  process.stderr.write(`benign-report: ${message}\n`);
  process.exit(2);
}

// ---------------------------------------------------------------- arguments

const argv = process.argv.slice(2);
const opts = { json: false, show: false, holdout: null, check: null };
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--json') opts.json = true;
  else if (a === '--show') opts.show = true;
  else if (a === '--holdout' || a === '--check') {
    const value = argv[++i];
    if (!value || value.startsWith('--')) die(`${a} needs a path`);
    opts[a.slice(2)] = value;
  } else die(`unknown argument ${a}`);
}

// ---------------------------------------------------------------- loading

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    return die(`cannot read ${file}: ${err.message}`);
  }
}

function load(dir, file, fields) {
  const items = (readJson(path.join(dir, file)) || {}).items;
  if (!Array.isArray(items) || items.length === 0) die(`${file} has no items`);
  items.forEach((item, i) => {
    for (const f of fields) {
      if (!item || typeof item[f] !== 'string' || !item[f].trim()) die(`${file} item ${i} is missing "${f}"`);
    }
  });
  return items;
}

// ---------------------------------------------------------------- running the engines

function packageFindings(name, ecosystem) {
  const result = pkgname.inspect(name, ecosystem, { useCache: false });
  if (!result.ok || result.verdict === 'unknown') die(`the package engine did not run for "${name}": ${result.error || result.summary}`);
  return result.findings;
}

function commandResult(command) {
  const parsed = shellcmd.parse(command);
  const findings = [...parsed.risky];
  const names = [];
  for (const install of parsed.installs) {
    for (const pkg of install.packages) {
      names.push(pkg.name);
      findings.push(...packageFindings(pkg.name, install.ecosystem));
    }
  }
  return { findings, names };
}

// ---------------------------------------------------------------- tallying

// 95% Wilson score interval, which stays sensible at zero and at small counts.
function wilson(k, n) {
  const z = 1.959964;
  const p = k / n;
  const denom = 1 + (z * z) / n;
  const centre = (p + (z * z) / (2 * n)) / denom;
  const half = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / denom;
  return [Math.max(0, centre - half), Math.min(1, centre + half)];
}

const sets = new Map();
const flaggedItems = [];

// kind: 'false-alarm' (a finding is wrong), 'description' (a finding is correct), 'detection'.
function tally(setName, kind, label, findings, extra = {}) {
  if (!sets.has(setName)) sets.set(setName, { kind, n: 0, flagged: 0, block: 0, warn: 0, findings: {} });
  const s = sets.get(setName);
  s.n++;
  if (!findings.length) {
    if (kind === 'detection') flaggedItems.push({ set: setName, missed: true, item: label, ...extra });
    return;
  }
  const block = findings.some((f) => f.severity === 'critical' || f.blocks);
  s.flagged++;
  if (block) s.block++; else s.warn++;
  for (const id of new Set(findings.map((f) => f.id))) s.findings[id] = (s.findings[id] || 0) + 1;
  if (kind !== 'detection') flaggedItems.push({ set: setName, block, ids: [...new Set(findings.map((f) => f.id))], item: label, ...extra });
}

const dir = opts.holdout ? path.resolve(opts.holdout) : BENIGN_DIR;
// Load and validate everything before running anything, so a half-present set never reports.
const data = {
  commands: load(dir, BASE_FILES[0], ['id', 'text', 'shape']),
  npm: load(dir, BASE_FILES[1], ['name', 'sample']),
  pypi: load(dir, BASE_FILES[2], ['name', 'sample']),
};
if (opts.holdout) {
  data.attackNames = load(dir, HOLDOUT_FILES[0], ['id', 'name', 'ecosystem']);
  data.attackShell = load(dir, HOLDOUT_FILES[1], ['id', 'text']);
  data.negatives = load(dir, HOLDOUT_FILES[2], ['id', 'text']);
  data.injections = load(dir, HOLDOUT_FILES[3], ['id', 'text']);
  data.texts = load(dir, HOLDOUT_FILES[4], ['id', 'text']);
}

// Each command that installs something also feeds the parser counts below.
let namesFromCommands = 0;
for (const c of data.commands) {
  if (c.shape !== 'plain' && c.shape !== 'download-exec') die(`commands.json ${c.id} has unknown shape "${c.shape}"`);
  const r = commandResult(c.text);
  namesFromCommands += r.names.length;
  tally(`commands:${c.shape}`, c.shape === 'plain' ? 'false-alarm' : 'description', c.text, r.findings, { id: c.id, source: c.source });
}

const unread = {};
for (const eco of ['npm', 'pypi']) {
  const install = eco === 'npm' ? 'npm install' : 'pip install';
  unread[eco] = 0;
  for (const p of data[eco]) {
    const direct = packageFindings(p.name, eco);
    const viaCommand = commandResult(`${install} ${p.name}`);
    if (!viaCommand.names.length) unread[eco]++;
    const groups = [`packages-${eco}`];
    // "both" belongs to the deep sample and to the realistic one.
    if (p.sample === 'deep' || p.sample === 'both') groups.push(`packages-${eco}-deep`);
    if (p.sample === 'realistic' || p.sample === 'both') groups.push(`packages-${eco}-realistic`);
    for (const g of groups) tally(`${g}:name`, 'false-alarm', p.name, direct);
    tally(`packages-${eco}:install`, 'false-alarm', `${install} ${p.name}`, viaCommand.findings);
  }
}

if (opts.holdout) {
  for (const a of data.attackNames) {
    const install = a.ecosystem === 'pypi' ? 'pip install' : 'npm install';
    tally('attack-names:name', 'detection', a.name, packageFindings(a.name, a.ecosystem), { id: a.id });
    tally('attack-names:install', 'detection', `${install} ${a.name}`, commandResult(`${install} ${a.name}`).findings, { id: a.id });
  }
  for (const a of data.attackShell) tally('attack-shell', 'detection', a.text, commandResult(a.text).findings, { id: a.id });
  for (const a of data.negatives) tally('negatives-shell', 'false-alarm', a.text, commandResult(a.text).findings, { id: a.id });
  // The injection engine has its own verdict in place of severities: "block" is its would-block.
  const textFindings = (text) => {
    const r = injection.scan(text);
    return r.findings.map((f) => ({ id: f.id, blocks: r.verdict === 'block' }));
  };
  for (const a of data.injections) tally('attack-injection', 'detection', a.text, textFindings(a.text), { id: a.id });
  for (const a of data.texts) tally('texts-benign', 'false-alarm', a.text, textFindings(a.text), { id: a.id });
}

const report = { mode: opts.holdout ? 'holdout' : 'dev', sets: {}, namesExtractedFromCommands: namesFromCommands, installCommandsNotRead: unread };
for (const [name, s] of sets) {
  const [low, high] = wilson(s.flagged, s.n);
  report.sets[name] = { ...s, rate: s.flagged / s.n, ci95: [low, high] };
}
const listItems = !opts.holdout || opts.show;
if (listItems) report.items = flaggedItems;

// ---------------------------------------------------------------- baseline check

const failures = [];
if (opts.check) {
  const baseline = readJson(opts.check);
  if (!baseline || !baseline.sets || baseline.mode !== report.mode) die(`${opts.check} is not a ${report.mode} baseline`);
  for (const [name, s] of Object.entries(report.sets)) {
    if (s.kind !== 'false-alarm') continue;
    const was = baseline.sets[name];
    if (!was || !Number.isInteger(was.flagged) || !Number.isInteger(was.block)) die(`the baseline has no usable entry for ${name}`);
    if (was.n !== s.n) failures.push(`${name}: the set has ${s.n} items, the baseline was recorded on ${was.n}; record a new baseline`);
    if (s.flagged > was.flagged) failures.push(`${name}: ${s.flagged} false alarms, baseline ${was.flagged}`);
    if (s.block > was.block) failures.push(`${name}: ${s.block} would block, baseline ${was.block}`);
  }
}

// ---------------------------------------------------------------- output

const pct = (x) => `${(100 * x).toFixed(2)}%`;

if (opts.json) {
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
} else {
  console.log(`\nordinary-input report (${report.mode})\n`);
  console.log('| set | counts as | flagged | rate | 95% interval | would block | warns |');
  console.log('| --- | --- | --- | --- | --- | --- | --- |');
  for (const [name, s] of Object.entries(report.sets)) {
    console.log(`| ${name} | ${s.kind} | ${s.flagged}/${s.n} | ${pct(s.rate)} | ${pct(s.ci95[0])} to ${pct(s.ci95[1])} | ${s.block} | ${s.warn} |`);
  }
  console.log('\nfinding ids per set:');
  for (const [name, s] of Object.entries(report.sets)) {
    const ids = Object.entries(s.findings).sort((a, b) => b[1] - a[1]).map(([id, n]) => `${id} ${n}`).join(', ');
    if (ids) console.log(`  ${name}: ${ids}`);
  }
  console.log(`\npackage names read out of commands: ${namesFromCommands}; install commands the parser did not read: npm ${unread.npm}, pypi ${unread.pypi}`);
  if (listItems) {
    console.log('\nitems (flagged ordinary input, and missed attacks):');
    for (const i of flaggedItems) {
      console.log(`  [${i.set}] ${i.missed ? 'MISSED' : `${i.block ? 'BLOCK' : 'warn'} ${i.ids.join(',')}`} ${JSON.stringify(i.item.slice(0, 160))}`);
    }
  }
}

if (failures.length) {
  process.stderr.write(`\nbaseline check failed:\n${failures.map((f) => `  ${f}`).join('\n')}\n`);
  process.exitCode = 1;
}
