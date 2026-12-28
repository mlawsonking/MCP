#!/usr/bin/env node
// PreToolUse on Bash and PowerShell: look at what a command is about to install, before it installs it.
//
// This runs in front of every shell command the agent issues, so the first thing it does is decide
// whether it has any business being here. A command with no package manager, no pipe and no download in
// it exits before a single engine is loaded; that path is the whole cost of the hook for most commands.
// Once a session has downloaded something, every later command is read, because any of them could run it.
//
// The checks that do run are local. No network call happens here, ever: a hook that waits on
// registry.npmjs.org adds that latency to every install, and the first slow day it gets uninstalled.
// So the question this answers is "does this name look like a name chosen to be mistaken for a real
// one", plus anything a previous online run already learned and cached. Whether the package exists,
// whether OSV holds an advisory for it, and what is inside it are NOT checked here, and the message
// says so every time it speaks. `/guard package <name>` does the full online check.

import { createRequire } from 'module';
import { homedir, tmpdir } from 'os';
import { spawn } from 'child_process';
import { runInThisContext } from 'vm';
import { fileURLToPath } from 'url';
import { readInput, silent, emit, run, note, disabled } from './lib/hookio.mjs';
import { worthParsing } from './lib/prefilter.mjs';
import { analyse, MAX_LINES } from './lib/analyse.mjs';
import { openSession } from './lib/session.mjs';

const require = createRequire(import.meta.url);
const started = Date.now();

// The hook is killed after ten seconds, and a killed hook lets the command through in silence. Two things
// keep that from happening. The analysis watches the clock, and stops with what it has. And whatever it is
// doing, it is stopped from outside at STOP_MS, which does not depend on anyone having thought of the loop. For
// a short command node's own time limit on a script does that, at no cost. A long one can also fill the memory,
// so it runs in a process of its own with a limit, and this one stays free to answer. It is a process and not a thread because a thread that is busy collecting garbage cannot be stopped: the
// answer was written in time and then this process could not exit.
const STOP_MS = 8000;
const LONG_COMMAND = 4000;
const MAX_MEMORY_MB = 768;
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

function analyseApart(command, context) {
  return new Promise((resolve) => {
    let child = null;
    const gaveUp = (why) => {
      try { if (child) child.kill('SIGKILL'); } catch { /* it is gone already */ }
      ask(`agent-guards could not check this command: ${why}. Nothing in it was checked, so it is yours to decide.`);
    };
    // performance.now() counts from the start of the process, which is when the ten seconds began.
    setTimeout(() => gaveUp(`it took longer than ${STOP_MS / 1000} seconds to read`), Math.max(0, STOP_MS - performance.now()));
    // Most failures to start arrive as an 'error' event, but some are thrown from here.
    try {
      child = spawn(process.execPath, [...process.execArgv, `--max-old-space-size=${MAX_MEMORY_MB}`, fileURLToPath(new URL('./lib/analyse.mjs', import.meta.url)), '--child'],
        { stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true });
    } catch (e) {
      gaveUp(`the check could not be started (${e.message})`);
      return;
    }
    let answer = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { answer += chunk; });
    child.on('error', (e) => gaveUp(`the check could not be started (${e.message})`));
    child.stdin.on('error', () => { /* it ended early, which `close` reports */ });
    child.on('close', () => {
      let m = null;
      try { m = JSON.parse(answer); } catch { /* cut off, or never written */ }
      if (m && 'result' in m) resolve(m);
      else gaveUp(m && m.error ? m.error : 'the check stopped before it finished');
    });
    child.stdin.end(JSON.stringify({ command, started, context }));
  });
}

// Undefined when it had to be stopped.
function analyseHere(command, context) {
  globalThis.agentGuardsAnalyse = () => analyse(command, started, context);
  try {
    return runInThisContext('agentGuardsAnalyse()', { timeout: Math.max(1, Math.round(STOP_MS - performance.now())) });
  } catch (e) {
    if (e && e.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') return undefined;
    throw e;
  }
}

await run('install', async () => {
  if (disabled()) silent();

  const input = await readInput('install', {
    onOversize: (why) => ask(`agent-guards could not check this command: ${why}.`),
  });
  if (input.tool_name !== 'Bash' && input.tool_name !== 'PowerShell') silent();

  const command = input.tool_input && input.tool_input.command;
  if (!command || typeof command !== 'string') silent();

  const session = openSession(input.session_id);
  if (!session.state && !worthParsing(command)) silent();

  const { show } = require('../core/lib/show.js');
  const context = {
    language: input.tool_name === 'PowerShell' ? 'powershell' : 'sh',
    cwd: typeof input.cwd === 'string' ? input.cwd : undefined,
    home: process.env.HOME || process.env.USERPROFILE || homedir(),
    temp: tmpdir(),
    windows: process.platform === 'win32',
    state: session.state,
    keepState: session.on,
  };
  const answer = command.length > LONG_COMMAND ? await analyseApart(command, context) : analyseHere(command, context);
  if (!answer) ask(`agent-guards could not check this command: it took longer than ${STOP_MS / 1000} seconds to read. Nothing in it was checked, so it is yours to decide.`);
  const { result, state } = answer;
  session.save(state);
  if (!result) silent();
  const { blocking, warnings, checked, unread, limits, installs } = result;
  const unfinished = [...new Set(limits)].map((reason) => `Not fully checked: ${reason}.`).join('\n');

  // Only claim a scope for work that was actually done. A command with no package names in it — a
  // curl piped into a shell, say — gets the command-shape sentence and not the package one.
  const scope = checked.count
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
    const holds = unfinished && (installs > 0 || MENTIONS_INSTALL.test(command));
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
    subject: checked.subject,
    skipped: unread.map((u) => `unchecked-argument: ${u}`),
  });
  silent();
});
