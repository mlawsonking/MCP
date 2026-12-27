#!/usr/bin/env node
// PreToolUse on Bash — look at what a command is about to install, before it installs it.
//
// This runs in front of every shell command the agent issues, so the first thing it does is decide
// whether it has any business being here. A command with no package manager, no pipe and no download in
// it exits before a single engine is loaded; that path is the whole cost of the hook for most commands.
//
// The checks that do run are local. No network call happens here, ever: a hook that waits on
// registry.npmjs.org adds that latency to every install, and the first slow day it gets uninstalled.
// So the question this answers is "does this name look like a name chosen to be mistaken for a real
// one", plus anything a previous online run already learned and cached. Whether the package exists,
// whether OSV holds an advisory for it, and what is inside it are NOT checked here, and the message
// says so every time it speaks. `/guard package <name>` does the full online check.

import { createRequire } from 'module';
import { readInput, silent, emit, run, note, disabled } from './lib/hookio.mjs';

const require = createRequire(import.meta.url);
const started = Date.now();

// Bounds for a command of absurd size. The hook is killed after ten seconds and a killed hook lets the
// command through in silence, so it stops early and says so instead.
const MAX_NAMES = 500;
const MAX_LINES = 20;
const clip = (text, id) => `${text.length > 600 ? `${text.slice(0, 600)}…` : text} [${id}]`;
const listed = (items) => items.slice(0, MAX_LINES).map((i) => '  ' + i.line).join('\n')
  + (items.length > MAX_LINES ? `\n  and ${items.length - MAX_LINES} more` : '');

await run('install', async () => {
  if (disabled()) silent();

  const input = await readInput();
  if (!input || input.tool_name !== 'Bash') silent();

  const command = input.tool_input && input.tool_input.command;
  if (!command || typeof command !== 'string') silent();

  // Cheap prefilter. Everything below this line is skipped for the ordinary `ls`, `git status`,
  // `cd` and `npm run build` that make up most of what an agent runs.
  //
  // It has to wake on everything the engine can find, or a rule that works in the tests never runs
  // here. That happened: `bash <(curl …)`, `source <(curl …)` and `eval "$(curl …)"` have no pipe
  // and no package manager in them, so they were dropped before the parser ever saw them. A check
  // that did not run is not a check that passed.
  const WORTH_PARSING = [
    /(^|[\s;&|(])(npm|pnpm|yarn|bun|bunx|npx|pip|pip3|pipx|uv|poetry|python3?)([\s;&|)]|$)/,
    /\|/,
    /\biex\b|\binvoke-expression\b/i,
    /<\(/,                                   // process substitution: bash <(curl …)
    /<<</,                                   // here-string: bash <<< "$(curl …)"
    /(^|[\s;&(])(eval|source|\.)\s/,         // eval "$(curl …)", source <(curl …)
    /\$\(|`/,                                // any command substitution in an execution position
  ];
  // A download or a decode with anything after it: `curl -o x.sh … && bash x.sh`. Both halves have to be
  // present, because a fetch on its own cannot run what it fetched, so `curl -O …` still exits here. The
  // URL test is what catches a fetcher spelled some other way (`cu"r"l`, `$C`, a tool not listed).
  const BRINGS_BYTES = /:\/\/|\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer|aria2c|axel|httpie|https?|xh|scp|rsync|ssh|aws|gsutil|gcloud|gh|certutil|bitsadmin|base64|base32|basenc|xxd|openssl|uudecode|gpg2?|gzip|gunzip|zcat|xz|unxz|xzcat|lzcat|bzip2|bunzip2|bzcat|zstd|unzstd|zstdcat|lz4|brotli|tar|unzip|7za?)\b/i;
  const HAS_ANOTHER_COMMAND = /[;&\n]/;
  if (!WORTH_PARSING.some((re) => re.test(command)) && !(HAS_ANOTHER_COMMAND.test(command) && BRINGS_BYTES.test(command))) silent();

  const { parse } = require('../core/engines/shellcmd.js');
  const parsed = parse(command);
  if (!parsed.installs.length && !parsed.risky.length && !parsed.unchecked.length) silent();

  const { inspect } = require('../core/engines/pkgname.js');

  const blocking = [];
  const warnings = [];
  const checkedNames = [];
  const unread = [];
  // What a size limit left out. Unlike `unread` this is said out loud: it only happens to a command of
  // extraordinary size, and there "nothing found" would be a claim about text nobody looked at.
  const limits = parsed.unchecked.map((u) => u.reason);
  const verdicts = new Map();

  for (const install of parsed.installs) {
    for (const skip of install.skipped) unread.push(`${skip.arg} (${skip.reason})`);
    for (const pkg of install.packages) {
      const key = `${install.ecosystem}:${pkg.name}`;
      if (verdicts.has(key)) continue;
      if (verdicts.size >= MAX_NAMES) { verdicts.set('over', true); continue; }
      verdicts.set(key, true);
      checkedNames.push(pkg.name);
      const result = inspect(pkg.name, install.ecosystem);
      if (!result || !result.ok) continue;
      for (const finding of result.findings || []) {
        const line = clip(`${pkg.name}: ${finding.message}`, finding.id);
        if (finding.severity === 'critical') blocking.push({ line, id: finding.id, name: pkg.name });
        else warnings.push({ line, id: finding.id, name: pkg.name });
      }
    }
  }
  // Every line the user sees carries its rule id, package findings and command findings alike. It is
  // how someone looks a finding up, and how they tell us which rule is wrong.
  for (const r of parsed.risky) warnings.push({ line: clip(r.message, r.id), id: r.id, name: 'command' });
  if (verdicts.has('over')) limits.push(`only the first ${MAX_NAMES} package names in it were checked`);
  for (const reason of limits) warnings.push({ line: `Not fully checked: ${reason}.`, id: 'unchecked', name: 'command' });

  // Only claim a scope for work that was actually done. A command with no package names in it — a
  // curl piped into a shell, say — gets the command-shape sentence and not the package one.
  const scope = checkedNames.length
    ? 'Checked locally: the package names only, against a bundled list of the most-downloaded packages, plus any cached result from an earlier online check. NOT checked here: whether the package exists, OSV advisories, download counts, or package contents.'
    : 'Checked locally: the shape of the command. No package name in it was checked, because none was found.';
  const ms = Date.now() - started;

  if (blocking.length) {
    note(require, {
      event: 'install_check', engine: 'pkgname', verdict: 'danger', action: 'blocked', source: 'hook', ms,
      subject: blocking.map((b) => b.name).join(' '), rules: blocking.map((b) => b.id), findings: blocking.length,
    });
    emit({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason:
          `agent-guards stopped this install.\n\n${listed(blocking)}\n\n` +
          `${scope}\n\n` +
          `If this is the package you meant, the user can run the command themselves, or set AGENT_GUARDS_DISABLE=1 to turn this plugin off for the session. Run /guard package <name> for the full online check before overriding.`,
      },
      systemMessage: `agent-guards blocked an install: ${blocking.slice(0, MAX_LINES).map((b) => b.name.slice(0, 214)).join(', ')}. ${blocking[0].line}`,
    });
  }

  if (warnings.length) {
    note(require, {
      event: 'install_check', engine: 'pkgname', verdict: warnings.length === limits.length ? 'unknown' : 'caution', action: 'warned', source: 'hook', ms,
      subject: warnings.map((w) => w.name).join(' '), rules: warnings.map((w) => w.id).filter((id) => id !== 'unchecked'), findings: warnings.length,
      ...(limits.length ? { skipped: limits.map((l) => `size-limit: ${l}`) } : {}),
    });
    emit({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        additionalContext:
          `agent-guards has something to flag about this command, and is not blocking it:\n${listed(warnings)}\n${scope}`,
      },
      systemMessage: `agent-guards: ${warnings[0].line}`,
    });
  }

  // Clean. Record it so `guard stats` can show how much ran, and say nothing.
  //
  // `unread` holds arguments this parser decided were not registry names — a local path, a git URL,
  // a GitHub shorthand. Those are real installs that were not checked. Saying so out loud on every
  // `npm install .` would be noise, so it goes in the ledger, where `guard stats` reports it as
  // work that did not happen rather than work that came back clean.
  //
  // Only real skips go in `skipped`. This engine never consults a registry or OSV, by design, and
  // recording that on every clean check made `guard stats` report every install as one that "could
  // not finish" — which is a different and much worse thing than "finished, within a scope that is
  // written on the box". What this engine does not do belongs in its description; what did not
  // happen on THIS run belongs here.
  note(require, {
    event: 'install_check', engine: 'pkgname', verdict: 'safe', action: 'none', source: 'hook', ms,
    subject: checkedNames.join(' ').slice(0, 100),
    skipped: unread.map((u) => `unchecked-argument: ${u}`),
  });
  silent();
});
