#!/usr/bin/env node
// Fails if any package here has a dependency with a known vulnerability of moderate severity or worse.
//
// Two trees are checked, because they differ. The published packages ship no lockfile, so a stranger
// installing one gets the newest versions its ranges allow: that is resolved fresh, for every package
// with dependencies. Where a lockfile is committed, that exact tree is what CI tests and what gets
// deployed, so it is checked too. Nothing is installed and no install script runs.
//
//   node scripts/audit-deps.js
'use strict';

const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const FAIL_AT = ['moderate', 'high', 'critical'];

// npm is a .cmd on Windows, which needs a shell. Every argument here is a literal.
function npm(args, cwd) {
  const r = spawnSync(`npm ${args}`, { cwd, encoding: 'utf8', shell: true, maxBuffer: 64 * 1024 * 1024 });
  return { status: r.status, out: r.stdout || '', err: r.stderr || '' };
}

// Returns the vulnerable packages, or throws if there is no answer. A registry that does not respond
// must not read as "nothing found".
function audit(cwd) {
  const r = npm('audit --json', cwd);
  let report;
  try { report = JSON.parse(r.out); } catch { throw new Error(`npm audit gave no report: ${(r.err || r.out).trim().slice(0, 300)}`); }
  if (!report.metadata || !report.metadata.vulnerabilities) throw new Error(`npm audit failed: ${JSON.stringify(report.error || report).slice(0, 300)}`);
  return { total: report.metadata.dependencies.total, bad: Object.values(report.vulnerabilities).filter((v) => FAIL_AT.includes(v.severity)) };
}

const packages = fs.readdirSync(ROOT, { withFileTypes: true })
  .filter((d) => d.isDirectory() && fs.existsSync(path.join(ROOT, d.name, 'package.json')))
  .map((d) => d.name)
  .filter((name) => Object.keys(JSON.parse(fs.readFileSync(path.join(ROOT, name, 'package.json'), 'utf8')).dependencies || {}).length);
if (!packages.length) { console.error('no packages with dependencies found, which cannot be right'); process.exit(1); }

let failed = 0;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-audit-'));
function check(label, prepare) {
  try {
    const { total, bad } = audit(prepare());
    console.log(`  ${bad.length ? 'FAIL' : 'ok  '} ${label} (${total} dependencies)`);
    for (const v of bad) {
      failed++;
      const why = v.via.filter((x) => typeof x === 'object').map((x) => `${x.title} ${x.url}`);
      console.log(`       ${v.severity}  ${v.name} ${v.range}  ${why.join('; ') || `through ${v.via.join(', ')}`}`);
    }
  } catch (e) { failed++; console.log(`  FAIL ${label}: ${e.message}`); }
}

try {
  for (const name of packages) {
    check(`${name}, as a new install resolves it`, () => {
      const dir = path.join(tmp, name);
      fs.mkdirSync(dir);
      fs.copyFileSync(path.join(ROOT, name, 'package.json'), path.join(dir, 'package.json'));
      const r = npm('install --package-lock-only --ignore-scripts --no-audit --no-fund', dir);
      if (r.status !== 0) throw new Error(`could not resolve: ${r.err.trim().slice(0, 300)}`);
      return dir;
    });
    if (fs.existsSync(path.join(ROOT, name, 'package-lock.json'))) check(`${name}, as locked`, () => path.join(ROOT, name));
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

console.log(failed ? `\n${failed} problem(s)` : '\nno known vulnerabilities of moderate severity or worse');
process.exit(failed ? 1 : 0);
