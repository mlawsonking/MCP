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
import { worthParsing } from './lib/prefilter.mjs';

const require = createRequire(import.meta.url);
const started = Date.now();

// The hook is killed after ten seconds and a killed hook lets the command through in silence, so on a
// command of absurd size it stops here instead and says what it did not get to. There is no limit on the
// number of names below that: a fixed one is an instruction for how much padding to put in front.
const BUDGET_MS = 6000;
const MAX_LINES = 20;
const clip = (text, id) => `${text.length > 600 ? `${text.slice(0, 600)}…` : text} [${id}]`;
const listed = (items) => items.slice(0, MAX_LINES).map((i) => '  ' + i.line).join('\n')
  + (items.length > MAX_LINES ? `\n  and ${items.length - MAX_LINES} more` : '');

const MENTIONS_INSTALL = /\b(npm|pnpm|yarn|bunx?|npx|pip[\d.]*|pipx|uv|poetry)\b/i;

// Something was left unread and it may be installing packages. Neither a warning beside a command that runs
// anyway nor a block on something nobody looked at is right, so the user decides.
function ask(reason) {
  emit({
    hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: reason },
    systemMessage: `agent-guards: ${reason.split('\n')[0]}`,
  });
}

await run('install', async () => {
  if (disabled()) silent();

  const input = await readInput('install', {
    onOversize: (why) => ask(`agent-guards could not check this command: ${why}.`),
  });
  if (input.tool_name !== 'Bash') silent();

  const command = input.tool_input && input.tool_input.command;
  if (!command || typeof command !== 'string') silent();

  if (!worthParsing(command)) silent();

  const { parse } = require('../core/engines/shellcmd.js');
  const { show } = require('../core/lib/show.js');
  const deadline = started + BUDGET_MS;
  const parsed = parse(command, { deadline });
  if (!parsed.installs.length && !parsed.risky.length && !parsed.unchecked.length) silent();

  const { inspect } = require('../core/engines/pkgname.js');

  const blocking = [];
  const warnings = [];
  const checkedNames = [];
  const unread = [];
  // What a size limit left out. Unlike `unread` this is said out loud: it only happens to a command of
  // extraordinary size, and there "nothing found" would be a claim about text nobody looked at.
  const limits = parsed.unchecked.map((u) => u.reason);
  const seen = new Set();
  let unnamed = 0;

  for (const install of parsed.installs) {
    for (const skip of install.skipped) unread.push(`${skip.arg} (${skip.reason})`);
    for (const pkg of install.packages) {
      const key = `${install.ecosystem}:${pkg.name}`;
      if (seen.has(key)) continue;
      seen.add(key);
      // A look at the clock costs about as much as a name does, so it is taken every so often.
      if (unnamed || (seen.size % 64 === 0 && Date.now() > deadline)) { unnamed++; continue; }
      checkedNames.push(pkg.name);
      const result = inspect(pkg.name, install.ecosystem);
      if (!result || !result.ok) continue;
      for (const finding of result.findings || []) {
        const line = clip(`${show(pkg.name)}: ${finding.message}`, finding.id);
        if (finding.severity === 'critical') blocking.push({ line, id: finding.id, name: pkg.name });
        else warnings.push({ line, id: finding.id, name: pkg.name });
      }
    }
  }
  // Every line the user sees carries its rule id, package findings and command findings alike. It is
  // how someone looks a finding up, and how they tell us which rule is wrong.
  // What the command does goes first: the list is cut at twenty lines, and names are what padding is made of.
  warnings.unshift(...parsed.risky.map((r) => ({ line: clip(r.message, r.id), id: r.id, name: 'command' })));
  if (unnamed) limits.push(`${unnamed} of the ${seen.size} package names in it were not checked`);
  const unfinished = [...new Set(limits)].map((reason) => `Not fully checked: ${reason}.`).join('\n');

  // Only claim a scope for work that was actually done. A command with no package names in it — a
  // curl piped into a shell, say — gets the command-shape sentence and not the package one.
  const scope = checkedNames.length
    ? 'Checked locally: the package names only, against a bundled list of the most-downloaded packages, plus any cached result from an earlier online check. NOT checked here: whether the package exists, OSV advisories, download counts, or package contents.'
    : 'Checked locally: the shape of the command. No package name in it was checked, because none was found.';
  const ms = Date.now() - started;

  if (blocking.length) {
    note(require, {
      event: 'install_check', engine: 'pkgname', verdict: 'danger', action: 'blocked', source: 'hook', ms,
      subject: blocking.slice(0, MAX_LINES).map((b) => b.name).join(' '), rules: blocking.map((b) => b.id), findings: blocking.length,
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
      systemMessage: `agent-guards blocked an install: ${blocking.slice(0, MAX_LINES).map((b) => show(b.name, 214)).join(', ')}. ${blocking[0].line}`,
    });
  }

  if (warnings.length || unfinished) {
    const holds = unfinished && (parsed.installs.length > 0 || MENTIONS_INSTALL.test(command));
    note(require, {
      event: 'install_check', engine: 'pkgname', verdict: warnings.length ? 'caution' : 'unknown', action: holds ? 'asked' : 'warned', source: 'hook', ms,
      subject: warnings.slice(0, MAX_LINES).map((w) => w.name).join(' '), rules: warnings.map((w) => w.id), findings: warnings.length,
      ...(limits.length ? { skipped: limits.map((l) => `size-limit: ${l}`) } : {}),
    });
    const said = [unfinished, warnings.length ? listed(warnings) : ''].filter(Boolean).join('\n');
    if (holds) ask(`This command installs packages and is too large to check completely, so it is yours to decide.\n${said}\n${scope}`);
    emit({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        additionalContext:
          `agent-guards has something to flag about this command, and is not blocking it:\n${said}\n${scope}`,
      },
      systemMessage: `agent-guards: ${warnings.length ? warnings[0].line : unfinished}`,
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
