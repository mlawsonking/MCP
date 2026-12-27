// GENERATED FILE - do not edit here. Your change will be overwritten.
// Source of truth: agent-guards/engines/shellcmd.js
// Regenerate: node scripts/sync-shared.js
// Reading a shell command well enough to know what it is about to install.
//
// This exists because the useful moment to check a package is the moment before it is installed, and
// on an agent that moment is a shell command someone is about to run. So the command has to be taken
// apart: which of its pipeline stages is an install, which arguments are package names rather than
// flags or file paths or git URLs, and which of them carry a version.
//
// It is a parser for a purpose, not a shell. It does not expand variables, do glob expansion, follow
// `xargs`, or understand a package name arriving through a subshell. Anything it cannot read it
// reports as unread rather than dropping, because a silently skipped argument is the same failure as
// a check that did not run: the caller would see "nothing found" and believe it.

const { NAME_RULES_VERSION } = require('../lib/version');
const { show } = require('../lib/show');
const { trackDownloads, programOf, wordsOf, mayWriteFiles } = require('./shellflow');
const {
  binaryNames, commandStart, impliedShell, redirectionLength, isInterpreter, isShell, isDecoderCall, trimEnd,
  EVAL_BUILTINS, FETCHER_NAMES, SHELL_PROGRAM_FLAG,
} = require('./shellwords');

// Shapes in the first this-many characters are always read, counted after comments and heredoc bodies are
// gone so that padding a command with either buys nothing. What comes after is read for as long as the
// caller's deadline allows, and package names are read before shapes there, because a name is what can
// block. The hook is killed after ten seconds and a killed hook allows the command in silence, so running
// out is reported in `unchecked`: a command that was partly read must not look like one that came back clean.
const MAX_COMMAND = 200000;
const DEFAULT_BUDGET_MS = 20000;
// What brace lists may add to one command line, in words and in characters of text built on the way. A dozen
// two-way lists in one word is 4,096 words, and nothing stops a line from having a thousand such words.
const MAX_BRACE_WORDS = 3000;
const MAX_BRACE_TEXT = 1000000;

const NPM_INSTALL_ACTIONS = new Set(['install', 'i', 'add', 'in', 'ins', 'inst', 'isnt', 'isntall', 'update', 'up', 'upgrade']);
const PIP_INSTALL_ACTIONS = new Set(['install']);

// Flags that swallow the argument after them. Without this list, `pip install -r requirements.txt`
// reads "requirements.txt" as a package and `npm i --registry https://…` reads the URL as one.
const VALUE_FLAGS = new Set([
  '-r', '--requirement', '-c', '--constraint', '-e', '--editable', '-i', '--index-url',
  '--extra-index-url', '-f', '--find-links', '-t', '--target', '--prefix', '--root',
  '--python', '-p', '--registry', '-w', '--workspace', '--tag', '--cache', '--userconfig',
  '--globalconfig', '--prefer-offline-timeout', '--filter', '--dir', '-C', '--cwd', '--index',
]);

// A heredoc is data for the command on the line above it, not another shell command. Claude Code
// passes the whole Bash input to this parser, including heredoc bodies. Treating those bodies as
// commands made prose in a commit message look like install arguments. Keep the command lines and
// remove each body (including its delimiter) before splitting on newlines.
//
// The scan runs over the whole command with a stack of what it is inside, because quoting nests:
// `git commit -m "$(cat <<'EOF'` opens a heredoc inside a substitution inside a double-quoted string.
// Reading one line at a time saw only the open quote, and took the message for commands.
//
// With an unquoted delimiter the shell still runs every `$(…)` and backtick in the body. Those come back
// in `substitutions`, so that they are read as the commands they are.
function readHeredocs(command) {
  const text = String(command || '');
  const kept = [];
  const substitutions = [];
  const stack = ['top'];
  let from = 0;        // start of the text not yet copied to `kept`
  let pending = [];
  let close = 0;       // the next `))` and the next newline, found once each rather than per `$((`
  let newline = 0;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const mode = stack[stack.length - 1];
    if (mode === "'") { if (ch === "'") stack.pop(); continue; }
    if (ch === '\\') { i++; continue; }
    if (ch === '`') { if (mode === '`') stack.pop(); else stack.push('`'); continue; }
    if (ch === '$' && text[i + 1] === '(' && text[i + 2] !== '(') { stack.push('$('); i++; continue; }
    // `$((1<<2))` is arithmetic, not a heredoc. Reading it as one made the delimiter `2))`, which
    // never appeared again, so every following line was swallowed as a heredoc body.
    if (ch === '(' && text[i + 1] === '(' && (mode !== '"' || text[i - 1] === '$')) {
      if (close !== -1 && close < i + 2) close = text.indexOf('))', i + 2);
      if (newline !== -1 && newline <= i) newline = text.indexOf('\n', i);
      if (close !== -1 && (newline === -1 || close < newline)) { i = close + 1; continue; }
      if (text[i - 1] === '$') { stack.push('$('); continue; }
    }
    if (mode === '"') { if (ch === '"') stack.pop(); continue; }
    if (ch === '"' || ch === "'") { stack.push(ch); continue; }
    if (ch === '(') { stack.push('('); continue; }
    if (ch === ')' && (mode === '(' || mode === '$(')) { stack.pop(); continue; }
    if (ch === '#' && (i === 0 || /[\s;&|(]/.test(text[i - 1]))) {
      while (i + 1 < text.length && text[i + 1] !== '\n') i++;
      continue;
    }
    if (ch === '<' && text[i + 1] === '<') {
      if (text[i + 2] === '<') { i += 2; continue; }
      const found = readDelimiter(text, i + 2);
      if (found.delimiter) pending.push(found);
      i = found.end - 1;
      continue;
    }
    if (ch !== '\n' || !pending.length) continue;

    // The bodies start on the line after the command, one after another.
    kept.push(text.slice(from, i));
    let at = i + 1;
    for (const doc of pending) {
      const start = at;
      let stop = text.length;
      while (at <= text.length) {
        let end = text.indexOf('\n', at);
        if (end === -1) end = text.length;
        let line = text.slice(at, end);
        if (line.endsWith('\r')) line = line.slice(0, -1);
        if (doc.stripTabs) line = line.replace(/^\t+/, '');
        const closes = line === doc.delimiter;
        if (closes) stop = at;
        at = end + 1;
        kept.push('\n');
        if (closes || end === text.length) break;
      }
      if (!doc.quoted) collectSubstitutions(text.slice(start, stop), substitutions);
      if (at > text.length) break;
    }
    pending = [];
    from = Math.min(at - 1, text.length);
    i = at - 2;         // read the newline that ends the last body as an ordinary one
    if (at > text.length) { from = text.length; break; }
  }
  kept.push(text.slice(from));
  return { text: kept.join(''), substitutions };
}

// The delimiter can be spelled with quotes or escapes anywhere in it: `<<E"OF"`, `<<EO\F` and
// `<<'EOF'` all end at a line reading EOF. Read the whole word, then take the quoting out.
function readDelimiter(line, i) {
  let stripTabs = false;
  if (line[i] === '-') { stripTabs = true; i++; }
  while (line[i] === ' ' || line[i] === '\t') i++;
  let delimiter = '';
  let inner = null;
  let quoted = false;
  while (i < line.length && line[i] !== '\n') {
    const c = line[i];
    if (inner) { if (c === inner) inner = null; else delimiter += c; i++; continue; }
    if (c === '"' || c === "'") { inner = c; quoted = true; i++; continue; }
    if (c === '\\') { quoted = true; if (line[i + 1] !== undefined) delimiter += line[i + 1]; i += 2; continue; }
    if (/[\s;|&()<>]/.test(c)) break;
    delimiter += c;
    i++;
  }
  return { delimiter, stripTabs, quoted, end: Math.max(i, 1) };
}

function collectSubstitutions(body, out) {
  for (let i = 0; i < body.length; i++) {
    if (body[i] === '\\') { i++; continue; }
    if (body[i] === '`') {
      const end = body.indexOf('`', i + 1);
      if (end === -1) return;
      out.push(body.slice(i + 1, end));
      i = end;
    } else if (body[i] === '$' && body[i + 1] === '(' && body[i + 2] !== '(') {
      let depth = 1;
      let j = i + 2;
      for (; j < body.length && depth; j++) { if (body[j] === '(') depth++; else if (body[j] === ')') depth--; }
      out.push(body.slice(i + 2, depth ? j : j - 1));
      i = j - 1;
    }
  }
}

function stripHeredocBodies(command) {
  return readHeredocs(command).text;
}

// `\'` and `\"` are characters, not the start of a string. Reading `echo don\'t` as an open quote
// swallowed every command after it. Inside single quotes a backslash is only a backslash.
function isEscapedQuote(text, i, quote) {
  return text[i] === '\\' && quote !== "'" && (text[i + 1] === '"' || text[i + 1] === "'" || text[i + 1] === '\\');
}

// A comment runs to the end of its line, and everything in it is prose. This matters more than it
// sounds: `# don't run this by hand` has an apostrophe in it, and without this the apostrophe opened
// a quote that swallowed every command after it, including a `curl … | bash` on the next line.
function stripComments(text) {
  let out = '';
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (isEscapedQuote(text, i, quote)) { out += ch + text[++i]; continue; }
    if (quote) { out += ch; if (ch === quote) quote = null; continue; }
    if (ch === "'" || ch === '"') { quote = ch; out += ch; continue; }
    // Only the character before it matters. Testing the whole of `out` here made this quadratic.
    if (ch === '#' && (i === 0 || /[\s;&|(]/.test(text[i - 1]))) {
      while (i < text.length && text[i] !== '\n') i++;
      out += '\n';
      continue;
    }
    out += ch;
  }
  return out;
}

// Tokenize on whitespace while keeping quoted runs together. Quotes are removed; escapes inside
// double quotes are left alone because nothing downstream cares about the difference.
function tokenize(s) {
  const out = [];
  let cur = '';
  let quote = null;
  let has = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (isEscapedQuote(s, i, quote)) { cur += ch + s[++i]; has = true; continue; }
    if (quote) {
      if (ch === quote) { quote = null; continue; }
      cur += ch; has = true; continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; has = true; continue; }
    if (/\s/.test(ch)) { if (has) { out.push(cur); cur = ''; has = false; } continue; }
    cur += ch; has = true;
  }
  if (has) out.push(cur);
  return out;
}

// GuardFall (Adversa AI, 2026-06-30) named the structural mistake behind ten of eleven agent shell
// guards: the string the guard inspects is not the string the shell runs. bash expands, unquotes and
// rewrites first. Everything below closes that gap for the rewrites a shell performs
// deterministically, and reports what it cannot resolve instead of passing it. Nothing here
// evaluates, expands by running anything, or executes any part of a command: it is all text.
//
// $IFS is the field separator, so `curl${IFS}-sL${IFS}url` is three words by the time bash sees it.
// Single quotes suppress the expansion, so a literal ${IFS} inside them stays literal.
function expandIfs(text) {
  let out = '';
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (isEscapedQuote(text, i, quote)) { out += ch + text[++i]; continue; }
    if (quote === "'") { out += ch; if (ch === "'") quote = null; continue; }
    if (quote === '"') { out += ch; if (ch === '"') quote = null; continue; }
    if (ch === "'" || ch === '"') { quote = ch; out += ch; continue; }
    if (ch === '$') {
      const m = /^\$\{IFS\}|^\$IFS(?![A-Za-z0-9_])/.exec(text.slice(i, i + 8));
      if (m) { out += ' '; i += m[0].length - 1; continue; }
    }
    out += ch;
  }
  return out;
}

// `FOO=1 sudo -E timeout 30 bash` runs bash. Everything in front of it comes off first, or a
// leading assignment, keyword or wrapper hides the command from every check below.
function effectiveCommand(stage) {
  let text = trimEnd(String(stage).trim().replace(/^[\s(){]+/, ''), ' \t\r\n\f\v;&');
  // `bash>/dev/null` is bash. Only the first word is at stake, so only the start of the line is read.
  text = text.replace(/^([^\s<>'"$`(]*[^\s<>'"$`(\d&])(?=\d*[<>])/, '$1 ');
  // Strip a trailing `)` or `}` only when it closes something this text never opened, or `${X}`
  // loses its brace and stops looking like an expansion. Counted once and adjusted, because
  // recounting per character took a second on twenty thousand closing parentheses.
  const count = { '(': 0, ')': 0, '{': 0, '}': 0 };
  for (const ch of text) if (ch in count) count[ch]++;
  let end = text.length;
  for (;;) {
    const last = text[end - 1];
    if (last !== ')' && last !== '}') break;
    if (count[last] <= count[last === ')' ? '(' : '{']) break;
    count[last]--;
    end--;
    while (end > 0 && /[\s;&]/.test(text[end - 1])) end--;
  }
  text = text.slice(0, end);
  const toks = tokenize(text);
  return toks.slice(commandStart(toks)).join(' ').trim();
}

// Bytes can reach an interpreter without a pipe: `bash <(curl …)`, `source <(curl …)`,
// `bash <<< "$(curl …)"`. The download still runs. Only a fetch or a decode inside the substitution
// counts, so `diff <(sort a) <(sort b)` and `bash -c "echo $(date)"` stay quiet.
// `curl … > >(bash)` and `curl … | tee >(bash)` send the download into an interpreter through an
// output substitution rather than a pipe. Same bytes, same execution.
function outputSubstitutionInterpreter(stage) {
  for (const m of String(stage).matchAll(/>\s*\(([^()]*)\)/g)) {
    const first = tokenize(effectiveCommand(m[1] || ''))[0];
    if (!first) continue;
    const name = binaryNames(first).find((n) => isInterpreter(n) || EVAL_BUILTINS.has(n));
    if (name) return name;
  }
  return null;
}

function embeddedSource(stage) {
  for (const m of String(stage).matchAll(/<\(([^()]*)\)|\$\(([^()]*)\)|`([^`]*)`/g)) {
    const inner = effectiveCommand(m[1] || m[2] || m[3] || '');
    if (!inner) continue;
    if (binaryNames(tokenize(inner)[0] || '').some((n) => FETCHER_NAMES.has(n))) return 'fetch';
    if (isDecoder(inner)) return 'decode';
  }
  return null;
}

// A sentinel that cannot occur in a command, marking the spot where an expansion could not be
// resolved. Written as an escape so the source stays plain text.
const UNRESOLVED_MARK = String.fromCharCode(0);
const MAX_NAME = 4096;

// What sits in an execution position: a name, something built by another command, or a variable
// whose value is not knowable from the text. The last two are the honest part. A command
// substitution can produce anything, so no static reading of it is possible, and saying so is the
// only correct answer.
function classifyBinary(stage, env) {
  if (impliedShell(commandTokens(stage))) return { names: ['sh'] };
  const text = effectiveCommand(stage);
  if (!text) return null;
  if (/^\$\(|^`/.test(text)) return { dynamic: true };
  const toks = tokenize(text);
  const first = toks[0];
  if (!first) return null;
  if (/\$\(|`/.test(first)) return { dynamic: true };
  // An expansion does not have to be the whole word: `${X}sh`, `b${Z}ash` and `${UNSET:-bash}` all
  // produce a command name. Only the plain $VAR and ${VAR} spellings can be read from an assignment
  // in the same command line. Every other form (`${VAR:-default}`, `${VAR#trim}`, `${!indirect}`,
  // `$((…))`) is computed while the shell runs, so it is reported rather than guessed at.
  if (first.includes('$')) {
    let firstUnknown = null;
    let expanded = 0;
    const resolved = first.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (m, braced, bare) => {
      const name = braced || bare;
      const value = Object.prototype.hasOwnProperty.call(env, name) ? env[name] : undefined;
      // No command name is longer than a path can be. Substituting without a limit let one long
      // assignment referenced ten thousand times build gigabytes out of a few kilobytes.
      if (typeof value === 'string' && value && value.length <= MAX_NAME && (expanded += value.length) <= MAX_NAME) return value;
      if (!firstUnknown) firstUnknown = name;
      return UNRESOLVED_MARK;
    });
    if (resolved.includes(UNRESOLVED_MARK) || resolved.includes('$')) {
      return { unresolved: firstUnknown || first, spelling: first };
    }
    return { names: binaryNames(resolved), from: first };
  }
  return { names: binaryNames(first) };
}

function commandTokens(stage) {
  return tokenize(String(stage).trim().replace(/^[\s(){]+/, ''));
}

// `X=bash` then `… | $X` is two pipelines, so assignments are collected across the whole command
// line rather than per stage. A value that is itself computed is recorded as unknown, which sends it
// down the unresolved path instead of inventing an answer.
function collectAssignments(stage, env) {
  const toks = tokenize(stage);
  let i = toks[0] === 'export' ? 1 : 0;
  for (; i < toks.length; i++) {
    const m = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/.exec(toks[i]);
    if (!m) break;
    env[m[1]] = /[$`]/.test(m[2]) ? null : m[2];
  }
}

function isDecoder(stage) {
  return isDecoderCall(tokenize(effectiveCommand(stage)));
}

// Split a command line into pipelines, then each pipeline into its stages. Operators inside quotes
// are left alone; the scan tracks quoting as it goes.
function normalize(command, depth = 0) {
  const { text, substitutions } = readHeredocs(command);
  const inner = depth < 5 ? substitutions.map((s) => normalize(s, depth + 1)).filter((s) => s.trim()) : [];
  return [expandIfs(stripComments(text)), ...inner].join('\n');
}

function split(command) {
  return splitNormalized(normalize(command));
}

function splitNormalized(text) {
  const pipelines = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (isEscapedQuote(text, i, quote)) { cur += ch + text[++i]; continue; }
    if (quote) { cur += ch; if (ch === quote) quote = null; continue; }
    if (ch === '"' || ch === "'") { quote = ch; cur += ch; continue; }
    const two = text.slice(i, i + 2);
    if (two === '&&' || two === '||') { pipelines.push(cur); cur = ''; i++; continue; }
    // `|&` pipes stderr as well as stdout, and it is still a pipe.
    if (two === '|&') { cur += '|'; i++; continue; }
    // A lone `&` backgrounds what came before it and starts a new command, so `true & curl … | bash`
    // is two commands, not one long one.
    // In `2>&1`, `>& log` and `&> log` it is part of a redirection, and splitting there cut the rest of
    // the pipeline off.
    if (ch === '&' && ((/[<>]/.test(text[i - 1] || '') && text[i - 2] !== '\\') || (text[i + 1] === '>' && text[i + 2] !== '('))) { cur += ch; continue; }
    if (ch === '&') { pipelines.push(cur); cur = ''; continue; }
    // A newline does not always end a command. A trailing backslash escapes it, and a line ending in
    // `|` leaves the pipeline open. Both are ordinary README formatting, and treating them as
    // terminators put the fetch and the shell in separate pipelines where nothing compared them.
    if (ch === '\n') {
      // Read back from the newline in the input rather than trimming `cur`, which would copy the whole
      // command once per continued line.
      let back = i - 1;
      while (back >= 0 && (text[back] === ' ' || text[back] === '\t' || text[back] === '\r')) back--;
      if (text[back] === '\\') { cur = `${cur.slice(0, cur.length - (i - back))} `; continue; }
      if (text[back] === '|' && text[back - 1] !== '|') { cur += ' '; continue; }
    }
    if (ch === ';' || ch === '\n') { pipelines.push(cur); cur = ''; continue; }
    cur += ch;
  }
  pipelines.push(cur);

  return pipelines.map((p) => p.trim()).filter(Boolean).map((p) => {
    const stages = [];
    let s = '';
    let q = null;
    for (let i = 0; i < p.length; i++) {
      const ch = p[i];
      if (isEscapedQuote(p, i, q)) { s += ch + p[++i]; continue; }
      if (q) { s += ch; if (ch === q) q = null; continue; }
      if (ch === '"' || ch === "'") { q = ch; s += ch; continue; }
      if (ch === '|') { stages.push(s); s = ''; continue; }
      s += ch;
    }
    stages.push(s);
    return { raw: p, stages: stages.map((x) => x.trim()).filter(Boolean) };
  });
}

// "express@4.17.1" -> { name: express, version: 4.17.1 }. Scopes keep their leading @.
function parseNpmSpec(token) {
  const t = String(token);
  const scoped = t.startsWith('@');
  const at = t.indexOf('@', scoped ? 1 : 0);
  if (at > 0) return { name: t.slice(0, at), version: t.slice(at + 1) || undefined, raw: t };
  return { name: t, version: undefined, raw: t };
}

// "requests[socks]==2.31.0" -> { name: requests, version: 2.31.0 }
function parsePipSpec(token) {
  const t = String(token);
  const m = t.match(/^([A-Za-z0-9._-]+)(\[[^\]]*\])?\s*(?:(===|==|>=|<=|~=|!=|>|<)\s*([^\s,;]+))?/);
  if (!m) return { name: t, raw: t };
  return { name: m[1], version: m[4] || undefined, raw: t };
}

// `crossenv@{1.0.0,2}` and `requests==$V` are still crossenv and requests: only an expansion in the name
// itself leaves nothing to check.
function namePart(t) {
  const at = t.indexOf('@', 1);
  const pip = t.search(/[=<>~!\[]/);
  const ends = [at, pip].filter((n) => n > 0);
  return ends.length ? t.slice(0, Math.min(...ends)) : t;
}

// `npm i {crossenv,lodash}@latest` installs two packages. Only comma lists of fixed text are expanded.
// Returns null when the result would be larger than a command anyone means to run.
//
// `room` is shared by the whole command line. Once it is used up nothing more is expanded, and the words that
// are left are read as they stand.
function expandBraces(token, room) {
  const done = [];
  const todo = [token];
  while (todo.length) {
    const t = todo.pop();
    room.text -= t.length;
    const list = room.text >= 0 ? innermostList(t) : null;
    if (room.text < 0) { room.words = 0; return null; }
    if (!list) { done.push(t); continue; }
    const items = t.slice(list.open + 1, list.close).split(',');
    room.words -= items.length - 1;
    room.text -= items.length * (t.length - (list.close - list.open));
    if (room.words < 0 || room.text < 0) { room.words = 0; return null; }
    const head = t.slice(0, list.open);
    const tail = t.slice(list.close + 1);
    for (let i = items.length - 1; i >= 0; i--) todo.push(head + items[i] + tail);
  }
  return done.filter(Boolean);
}
function innermostList(t) {
  let open = -1;
  let comma = false;
  for (let i = 0; i < t.length; i++) {
    const ch = t[i];
    if (ch === '{') { open = t[i - 1] === '$' ? -1 : i; comma = false; }
    else if (ch === ',') comma = true;
    else if (ch === '}') { if (open !== -1 && comma) return { open, close: i }; open = -1; }
  }
  return null;
}

// Reasons an argument is not a package name. Each one is returned so the caller can say what it
// chose not to check instead of quietly ignoring it.
function notPackage(token) {
  const t = String(token);
  if (t.startsWith('-')) return null; // a flag, not something skipped
  if (t === '.' || t === '..') return 'a local path';
  if (/^[.~/\\]/.test(t)) return 'a local path';
  if (/^[A-Za-z]:[\\/]/.test(t)) return 'a local path';
  if (/^(git\+|https?:|ssh:|file:|github:|gitlab:|bitbucket:|npm:|link:|workspace:|portal:)/i.test(t)) return 'an install from a URL or the filesystem rather than a registry name';
  if (/^[^@/\s]+\/[^@/\s]+$/.test(t) && !t.startsWith('@')) return 'a GitHub owner/repo shorthand rather than a registry name';
  if (/[$`*?{}]/.test(namePart(t))) return 'a shell expansion or placeholder this parser does not expand';
  return null;
}

const MANAGER_NAME = /^(npm|pnpm|yarn|bun|npx|bunx|pip[\d.]*|pipx|uv|poetry|python[\d.]*)$/;
// A cheap look before the stage is taken apart, for commands with thousands of stages.
const MANAGER = /(?:npm|yarn|bun|npx|pip|uv|poetry|python)/i;

// `npm -g install x`, `pip --proxy p install x`, `yarn global add x`: what comes before the action. A flag
// that is not known might take a value, so one plain word after it is passed over as well, but only when an
// install action follows.
function skipGlobalFlags(rest, bin) {
  if (/^(npx|bunx|python)/.test(bin)) return rest;
  const isAction = (t) => /^(dlx|x|pip|tool)$/i.test(t) || NPM_INSTALL_ACTIONS.has(t.toLowerCase());
  let i = 0;
  while (i < rest.length && rest[i][0] === '-') {
    i++;
    if (i + 1 < rest.length && rest[i][0] !== '-' && !isAction(rest[i]) && isAction(rest[i + 1])) i++;
  }
  if (bin === 'yarn' && rest[i] === 'global') i++;
  return i < rest.length ? rest.slice(i) : rest;
}

// One pipeline stage -> an install description, or null.
function readStage(stage, room = { words: MAX_BRACE_WORDS, text: MAX_BRACE_TEXT }) {
  if (!MANAGER.test(stage.replace(/["'\\]/g, ''))) return null;
  let overflow = false;
  const tokens = [];
  for (const t of tokenize(stage.trim().replace(/^(?:[\s(]|\{\s)+/, ''))) {
    const lists = t.includes('{') && t.includes(',');
    const words = lists && room.words > 0 ? expandBraces(t, room) : null;
    if (lists && !words) overflow = true;
    for (const w of words || [t]) tokens.push(w);
  }
  // `(npm install x)` and `{ npm install x; }`: the closing half belongs to the shell.
  if (/^\s*[({]/.test(stage) || /\)\s*$/.test(stage)) {
    while (tokens.length && /^[)}]+$/.test(tokens[tokens.length - 1])) tokens.pop();
    const last = tokens.length - 1;
    if (last >= 0 && !tokens[last].includes('(')) tokens[last] = trimEnd(tokens[last], ')');
  }

  // Assignments, keywords (`then npm install x`) and wrappers with their own flags (`sudo -E`).
  const idx = commandStart(tokens);
  if (idx >= tokens.length) return null;

  const names = binaryNames(tokens[idx]);
  const bin = names.find((n) => MANAGER_NAME.test(n));
  if (!bin) return null;
  let rest = skipGlobalFlags(tokens.slice(idx + 1), bin);

  let manager = null, ecosystem = null, action = null, specParser = parseNpmSpec;

  if (bin === 'npm' || bin === 'pnpm' || bin === 'yarn' || bin === 'bun') {
    // `pnpm dlx` / `yarn dlx` / `bun x` run a package without installing it, which is the same risk.
    if (rest[0] === 'dlx' || (bin === 'bun' && rest[0] === 'x')) {
      manager = `${bin} ${rest[0]}`; ecosystem = 'npm'; action = 'exec'; rest = rest.slice(1);
    } else if (rest[0] && NPM_INSTALL_ACTIONS.has(rest[0].toLowerCase())) {
      manager = bin; ecosystem = 'npm'; action = rest[0].toLowerCase(); rest = rest.slice(1);
    } else if (bin === 'yarn' && rest.length && !rest[0].startsWith('-') && !NPM_INSTALL_ACTIONS.has(rest[0].toLowerCase())) {
      return null; // `yarn build` and friends
    } else if (bin === 'yarn' && rest.length === 0) {
      return null; // bare `yarn` installs the lockfile, no names to check
    } else return null;
  } else if (bin === 'npx' || bin === 'bunx') {
    manager = bin; ecosystem = 'npm'; action = 'exec';
  } else if (/^pip(x|[\d.]*)$/.test(bin)) {
    if (!rest[0] || !PIP_INSTALL_ACTIONS.has(rest[0].toLowerCase())) return null;
    manager = bin; ecosystem = 'pypi'; action = 'install'; rest = rest.slice(1); specParser = parsePipSpec;
  } else if (bin === 'uv') {
    if (rest[0] === 'pip' && rest[1] === 'install') { manager = 'uv pip'; ecosystem = 'pypi'; action = 'install'; rest = rest.slice(2); specParser = parsePipSpec; }
    else if (rest[0] === 'add') { manager = 'uv'; ecosystem = 'pypi'; action = 'add'; rest = rest.slice(1); specParser = parsePipSpec; }
    else if (rest[0] === 'tool' && (rest[1] === 'install' || rest[1] === 'run')) { manager = 'uv tool'; ecosystem = 'pypi'; action = rest[1]; rest = rest.slice(2); specParser = parsePipSpec; }
    else return null;
  } else if (bin === 'poetry') {
    if (rest[0] !== 'add') return null;
    manager = 'poetry'; ecosystem = 'pypi'; action = 'add'; rest = rest.slice(1); specParser = parsePipSpec;
  } else if (/^python/.test(bin)) {
    // python -m pip install X
    const m = rest.indexOf('-m');
    if (m === -1 || rest[m + 1] !== 'pip' || rest[m + 2] !== 'install') return null;
    manager = 'python -m pip'; ecosystem = 'pypi'; action = 'install'; rest = rest.slice(m + 3); specParser = parsePipSpec;
  } else return null;

  const packages = [];
  const skipped = [];
  const flags = [];
  for (let i = 0; i < rest.length; i++) {
    const tok = rest[i];
    if (tok.startsWith('-')) {
      flags.push(tok);
      const bare = tok.split('=')[0];
      if (VALUE_FLAGS.has(bare) && !tok.includes('=') && rest[i + 1] !== undefined) i++;
      continue;
    }
    const redirected = redirectionLength(tok);
    if (redirected) { i += redirected - 1; continue; }
    const why = notPackage(tok);
    if (why) { skipped.push({ arg: tok, reason: why }); continue; }
    const spec = specParser(ecosystem === 'npm' && /^[^@<>]+[<>]/.test(tok) ? tok.split(/[<>]/)[0] : tok);
    if (spec.name) packages.push(spec);
    // `npx pkg arg arg` — everything after the package is that command's own arguments.
    if (action === 'exec') break;
  }

  return { manager, ecosystem, action, packages, skipped, flags, raw: stage.trim(), ...(overflow ? { overflow } : {}) };
}

// Interpreters that can take their program as an argument instead of reading it from stdin. Keyed by
// the flag that carries the program.
const INLINE_PROGRAM_FLAGS = {
  python: ['-c'], python3: ['-c'], perl: ['-e'], ruby: ['-e'],
  node: ['-e', '-p', '--eval', '--print'],
  sh: ['-c'], bash: ['-c'], zsh: ['-c'], ksh: ['-c'], dash: ['-c'], fish: ['-c'], csh: ['-c'], tcsh: ['-c'],
};

// Modules that read stdin as a program rather than as data, so `-m` is not a promise of safety for
// these the way it is for `json.tool`.
const STDIN_RUNNING_MODULES = new Set(['code', 'pdb', 'runpy', 'idlelib', 'asyncio', 'timeit', 'py_compile', 'compileall']);

// Returns the program text when the interpreter was handed one on the command line, otherwise null.
// `python -` and a bare `python` both read the program from stdin, and `bash -s` does too, so those
// return null and stay on the risky path.
function inlineProgram(all, bare) {
  const flags = INLINE_PROGRAM_FLAGS[bare];
  if (!flags) return null;
  // From the command's own name on, and without redirections: in `xargs bash -c 2>&1` there is no program.
  const tokens = [];
  for (let i = commandStart(all); i < all.length; i++) {
    const n = /\s/.test(all[i]) ? 0 : redirectionLength(all[i]);
    if (n) i += n - 1; else tokens.push(all[i]);
  }
  for (let i = 1; i < tokens.length; i++) {
    const tok = String(tokens[i]);
    if (tok === '-') return null;
    // After `--`, and after `bash -s`, everything belongs to the script: `| bash -s -- -c stable`.
    if (tok === '--' || (isShell(bare) && /^-[A-Za-z]*s[A-Za-z]*$/.test(tok) && !tok.includes('c'))) return null;
    // `python -m json.tool` runs a module that is already on the machine and reads the pipe as data,
    // which is one of the most common shapes there is. The handful of modules that do execute stdin
    // are named above and stay on the risky path.
    if (tok === '-m' && /^python/.test(bare)) {
      const mod = String(tokens[i + 1] || '');
      if (!mod) return null;
      return STDIN_RUNNING_MODULES.has(mod.split('.')[0]) ? null : `module:${mod}`;
    }
    // `bash -c` with nothing after it is not an inline program. With xargs the piped data becomes
    // that argument, so this must not read as an exemption.
    if (flags.includes(tok) || (isShell(bare) && SHELL_PROGRAM_FLAG.test(tok))) return tokens[i + 1] === undefined ? null : String(tokens[i + 1]);
  }
  return null;
}

// `… | bash -c sh`: the inner shell has the same standard input, so it runs the pipe. So does `$(cat)` as the
// program, and `cat | sh` inside it. Only the first command of each pipeline inherits the input; one that
// comes after a pipe reads what is before it.
const PASSES_INPUT_ON = new Set(['cat', 'tee', 'tr', 'sed', 'head', 'tail', 'base64', 'gunzip', 'zcat', 'xz', 'openssl']);
const READ_INPUT = /^(\$\(\s*(cat(\s+(-|\/dev\/stdin))?|<\s*\/dev\/stdin)\s*\)|`\s*cat\s*(-|\/dev\/stdin)?\s*`)$/;
function shellRunsStdin(program, depth) {
  if (depth > 5) return true;
  if (program.length > 20000) return true;          // not something to clear without reading it
  if (/\bread\b/.test(program) && /\beval\b/.test(program)) return true;
  return split(program).some((p) => {
    let stage = p.stages[0] || '';
    let argv = stageWords(stage);
    if (p.stages.length > 1 && PASSES_INPUT_ON.has(binaryNames(argv[0] || '')[0]) && !(binaryNames(argv[0])[0] === 'cat' && argv.slice(1).some((t) => /^[^-]/.test(t)))) {
      stage = p.stages.slice(1).find((s) => !PASSES_INPUT_ON.has(binaryNames(stageWords(s)[0] || '')[0])) || '';
      argv = stageWords(stage);
    }
    if (READ_INPUT.test(trimEnd(stage.trim().replace(/^"/, ''), '"'))) return true;
    if (impliedShell(wordsOf(stage))) return true;
    const names = binaryNames(argv[0] || '');
    if (names.some((n) => EVAL_BUILTINS.has(n))) return READ_INPUT.test(argv.slice(1).join(' ')) || IS_STDIN.test(argv[1] || '');
    if (!names.some(isInterpreter)) return false;
    const run = programOf(argv);
    if (!run) return true;                          // iex and the like
    if (run.mode === 'stdin' || (run.mode === 'file' && (!run.sure || IS_STDIN.test(argv[run.index])))) return true;
    return run.mode === 'program' && names.some(isShell) && (READ_INPUT.test(argv[run.index]) || shellRunsStdin(argv[run.index], depth + 1));
  });
}

// An inline script can still read stdin and execute it, which is the original shape wearing a hat.
// Only the combination counts: reading stdin is ordinary, executing what it read is not.
function inlineProgramRunsStdin(src, bare) {
  if (!src) return false;
  if (isShell(bare || '') && shellRunsStdin(src, 0)) return true;
  // `open(0)`, `/dev/fd/0`, `$(cat)` and perl's `<>` are all spellings of "read what was piped in",
  // and each one showed up in a real attempt to get around the exemption.
  const readsStdin = /stdin|\/dev\/stdin|\/dev\/fd\/0|readFileSync\s*\(\s*0|open\s*\(\s*0|\bARGF\b|\bfileinput\b|\$\(\s*cat\s*\)|`\s*cat\s*`|<>|\bcat\b|\binput\s*\(/i.test(src);
  if (!readsStdin) return false;
  return /\b(exec|eval|execfile|compile|Function|system|instance_eval|source|subprocess|popen|spawn|do)\b|^\s*\.\s/i.test(src);
}

// `sh -c 'curl … | bash'` hides a whole command line inside an argument. The text is right there, so
// it gets read the same way the outer one does. One level only: the point is to look inside a quoted
// program, not to chase an unbounded chain.
let nestingDepth = 0;
function nestedRisk(program, wroteEarlier = false) {
  if (!program || nestingDepth > 0) return false;
  if (!/[|;&\n]|<\(|\$\(|`/.test(program)) return false;
  nestingDepth += 1;
  try {
    // A download that is run later is reported by the file tracker, which follows it into quoted
    // programs itself and can say which file it was.
    return parse(program, { wroteEarlier }).risky.some((r) => r.id !== 'cmd-download-then-run');
  } catch {
    return false;
  } finally {
    nestingDepth -= 1;
  }
}

// `iex … iwr` with no pipe between them. Written as two searches per segment because the single pattern
// for it rescans the rest of the line from every `iex`.
function evaluatesFetch(raw) {
  return String(raw).split('|').some((part) => {
    const m = /\b(iex|invoke-expression)\b/i.exec(part);
    return !!m && /\b(iwr|invoke-webrequest|irm|invoke-restmethod|curl|wget|downloadstring|downloaddata)\b/i.test(part.slice(m.index + m[0].length));
  });
}

// The words of a stage's own command: redirections out, everything in front of it out.
function stageWords(stage) {
  const words = wordsOf(stage);
  return words.slice(commandStart(words));
}

// `curl … | python3 parse.py` runs parse.py, and the download is what parse.py reads. The interpreter
// only executes the pipe when nothing else was named as its program.
//
// This takes a finding away, so it has to be sure. Redirections are not arguments (`bash 2>&1`), a flag
// that is not known here may own the word after it (`node --max-old-space-size 8`), a name that is itself
// stdin or that cannot be read here does not count, and xargs turns the piped text into arguments.
const IS_STDIN = /^\/+(\.\/+)*(dev|proc)\/|(^|\/)dev\/+(stdin|fd)\b|(^|\/)(stdin|\d+)$/;
const READS_A_SCRIPT = /^(sh|bash|zsh|ksh|dash|ash|fish|csh|tcsh|python|perl|ruby|node|deno|bun|php)[\d.]*$/;
function readsPipeAsData(stage) {
  const words = wordsOf(String(stage));
  const start = commandStart(words);
  if (words.slice(0, start).some((t) => binaryNames(t).includes('xargs')) || impliedShell(words)) return false;
  const argv = words.slice(start);
  if (!argv.length || !binaryNames(argv[0]).some((n) => READS_A_SCRIPT.test(n))) return false;
  const run = programOf(argv);
  if (!run || run.mode !== 'file' || !run.sure) return false;
  const file = argv[run.index] || '-';
  return !/[$`{}*?]|^-|^<\(/.test(file) && !IS_STDIN.test(file);
}

// `xargs -I{} sh -c '{}'`: the piped text is the whole program.
function xargsRunsInput(stage, program) {
  return /^\s*["']?(\{\}|\$\{?[@*01]\}?)["']?\s*$/.test(String(program))
    && wordsOf(String(stage)).some((t) => binaryNames(t).includes('xargs'));
}

// PowerShell takes the rest of the line as its program.
function powershellProgram(stage) {
  const argv = stageWords(stage);
  if (!binaryNames(argv[0] || '').some((n) => n === 'powershell' || n === 'pwsh')) return null;
  const run = programOf(argv);
  return run && run.mode === 'program' ? argv.slice(run.index).join(' ') : null;
}

// `. "$NVM_DIR/nvm.sh"` reads a file that is already on this machine. The variable says which folder it
// is in; it does not produce the text that runs, which is what makes `eval "$X"` unreadable. Only a
// path that still ends in a written-out file name counts: `source "$X"` could be any file at all, and a
// command substitution anywhere in the arguments keeps the finding. So does any earlier command in the same
// input that could have put the file there, which is everything not known to write nothing: an archive, a
// clone, a copy from another machine. A file that was downloaded earlier in the same command is reported by
// the file tracker whatever its path is made of.
function sourcesNamedFile(toks, argText) {
  if (!binaryNames(toks[0]).some((n) => n === 'source' || n === '.')) return false;
  if (/\$\(|`|<\(/.test(argText)) return false;
  const file = toks[1] || '';
  if (/\$(?!\{?[A-Za-z_])|\$\{\w*[^\w}]/.test(file)) return false;
  return file.includes('/') && !IS_STDIN.test(file) && /^[\w.+-]*\w$/.test(file.slice(file.lastIndexOf('/') + 1));
}

// Command shapes that are worth a word regardless of any package name. Both of these hand control of
// the machine to whatever a server returns, which is not something to notice after the fact.
function riskyPatterns(pipeline, env = Object.create(null), wroteEarlier = () => false) {
  const out = [];
  const stages = pipeline.stages;
  const add = (id, message) => { out.push({ id, severity: 'medium', message, raw: pipeline.raw }); };

  // No pipe needed: `bash <(curl …)`, `source <(curl …)` and `bash <<< "$(curl …)"` hand the same
  // bytes to the same interpreter through a file descriptor instead.
  for (const stage of stages) {
    if (out.length) break;
    const target = classifyBinary(stage, env);

    // `curl … > >(bash)` is one stage, and the interpreter is inside the redirect rather than at the
    // far end of a pipe, so this runs before the check for what the stage itself is.
    const outTarget = outputSubstitutionInterpreter(stage);
    if (outTarget) {
      const producerNames = (target && target.names) || [];
      const isFetch = producerNames.some((n) => FETCHER_NAMES.has(n));
      if (isFetch || isDecoder(effectiveCommand(stage))) {
        add(isFetch ? 'cmd-remote-to-shell' : 'cmd-decode-to-shell', `This sends what it ${isFetch ? 'downloads' : 'decodes'} straight into \`${outTarget}\` through an output substitution (\`${show(stage, 50)}\`), which runs it without a pipe ever appearing.`);
        continue;
      }
    }

    const name = target && target.names && target.names.find((n) => isInterpreter(n) || EVAL_BUILTINS.has(n));
    if (!name) continue;

    // `sh -c 'curl … | bash'` carries a whole command line as an argument. Read it.
    const carried = inlineProgram(commandTokens(stage), name) || powershellProgram(stage);
    if (carried && nestedRisk(carried, wroteEarlier())) {
      add('cmd-remote-to-shell', `This runs a command line handed to \`${name}\` as an argument (\`${show(carried, 50)}\`), and that command line downloads or decodes something and runs it.`);
      continue;
    }

    const embedded = embeddedSource(stage);
    if (!embedded) continue;
    if (embedded === 'fetch') {
      add('cmd-remote-to-shell', `This downloads something and runs it immediately (\`${show(stage, 60)}\`). The download reaches ${name} through a file descriptor rather than a pipe, and nothing here has read it.`);
    } else {
      add('cmd-decode-to-shell', `This decodes something and runs the result (\`${show(stage, 60)}\`). Decoding first hides what runs from anything that reads the command, including this check.`);
    }
  }

  // A source stage is one that brings in bytes nobody here has read: fetched from a URL, or decoded
  // from a blob. Any interpreter downstream of one is running those bytes, whether the pipe is
  // direct or has something in between.
  //
  // Whether a later stage runs its input depends on what kind of source came before it, not on which
  // one. So once one source of a kind has been followed to the end of the pipe and nothing ran it, a
  // later source of the same kind has nothing left to find. Without that, a pipeline of a few thousand
  // fetches took minutes.
  const targets = new Map();
  const targetAt = (j) => {
    if (!targets.has(j)) targets.set(j, classifyBinary(stages[j], env));
    return targets.get(j);
  };
  const followed = { known: false, unknown: false };
  for (let i = 0; i < stages.length - 1 && !out.length; i++) {
    const source = effectiveCommand(stages[i]);
    // The producing side goes through the same reading as the receiving side. Anything less makes
    // the quoting and variable work above apply to only half the pipe.
    const producer = targetAt(i);
    const fetched = !!(producer && (producer.names || []).some((n) => FETCHER_NAMES.has(n)));
    const decoded = isDecoder(source);
    const producerUnknown = !!(producer && (producer.dynamic || producer.unresolved));
    if (!fetched && !decoded && !producerUnknown) continue;

    // The interpreter can be on the other side of a `>(…)` instead of downstream of the pipe.
    const viaOutput = outputSubstitutionInterpreter(stages[i]) || (stages[i + 1] && outputSubstitutionInterpreter(stages[i + 1]));
    if (viaOutput) {
      add(fetched ? 'cmd-remote-to-shell' : 'cmd-decode-to-shell', `This sends what it ${fetched ? 'downloads' : 'decodes'} straight into \`${viaOutput}\` through an output substitution (\`${show(stages[i], 50)}\`), which runs it without a pipe ever appearing.`);
      break;
    }

    const kind = producerUnknown ? 'unknown' : 'known';
    if (followed[kind]) continue;
    followed[kind] = true;
    for (let j = i + 1; j < stages.length; j++) {
      const target = targetAt(j);
      if (!target) continue;

      // An unreadable producer only matters when something runs what it produces. `$X | jq .` is
      // nobody's business; `$X | bash` is.
      if (producerUnknown) {
        const runs = (target.names || []).find((n) => isInterpreter(n) || (EVAL_BUILTINS.has(n) && IS_STDIN.test(stageWords(stages[j])[1] || '')));
        if (!runs) continue;
        if (readsPipeAsData(stages[j])) continue;
        const inlineHere = inlineProgram(commandTokens(stages[j]), runs);
        if (inlineHere !== null && !inlineProgramRunsStdin(inlineHere, runs) && !xargsRunsInput(stages[j], inlineHere)) continue;
        add('cmd-unresolved-exec', `What feeds this pipe is \`${show(stages[i], 40)}\`, which is built while the command runs, and \`${runs}\` executes whatever it produces. Neither half can be read beforehand, so this check cannot clear it either way.`);
        break;
      }

      if (target.dynamic) {
        add('cmd-dynamic-exec', `The command on the receiving end of this pipe is built by another command (\`${show(stages[j], 40)}\`), so what actually runs cannot be read before it runs. This check cannot clear it either way.`);
        break;
      }
      if (target.unresolved) {
        add('cmd-unresolved-exec', `The receiving end of this pipe is \`${show(target.spelling || '$' + target.unresolved, 60)}\`, and what it expands to is not knowable from this command, so what runs here is unknown. This check cannot clear it either way.`);
        break;
      }
      // A hook runs this on every Bash call, so an unexpected shape reports nothing rather than
      // throwing and taking the tool call down with it.
      const shell = (target.names || []).find((n) => isInterpreter(n) || (EVAL_BUILTINS.has(n) && IS_STDIN.test(stageWords(stages[j])[1] || '')));
      if (!shell) continue;

      // `… | python -c '<script>'` runs the script written right there and reads the pipe as data.
      // That is a pipe into a parser, not a download being executed.
      if (readsPipeAsData(stages[j])) continue;
      const inline = inlineProgram(commandTokens(stages[j]), shell);
      if (inline !== null && !inlineProgramRunsStdin(inline, shell) && !xargsRunsInput(stages[j], inline) && !nestedRisk(inline)) continue;

      const spelling = target.from ? `${shell} (via ${show(target.from, 60)})` : shell;
      if (fetched) {
        add('cmd-remote-to-shell', `This downloads something and runs it immediately (\`${show(source, 60)} | ${spelling}\`). Whatever that URL returns at the moment it is fetched gets executed, and nothing here has read it.`);
      } else {
        add('cmd-decode-to-shell', `This decodes something and runs the result (\`${show(source, 40)} | ${spelling}\`). Decoding first hides what runs from anything that reads the command, including this check.`);
      }
      break;
    }
  }

  // `eval` and `source` run whatever their argument turns out to be. The common shells-init idiom
  // (`eval "$(pyenv init -)"`) is the same shape as the dangerous one, so the generators that
  // everyone actually uses are named here rather than warned about forever.
  const EVALS = new Set(['eval', 'source', '.', 'iex', 'invoke-expression']);
  const KNOWN_INIT = /\b(ssh-agent|pyenv|rbenv|nodenv|jenv|goenv|direnv|starship|zoxide|fnm|mise|asdf|brew|conda|micromamba|thefuck|atuin|navi|oh-my-posh|keychain|gpg-agent)\b/;
  for (const stage of stages) {
    if (out.length) break;
    const all = commandTokens(stage);
    const toks = all.slice(commandStart(all));
    if (!toks.length) continue;
    if (!binaryNames(toks[0]).some((n) => EVALS.has(n))) continue;
    const argText = stage.slice(stage.indexOf(toks[0]) + toks[0].length);
    if (sourcesNamedFile(toks, argText) && !wroteEarlier()) continue;
    if (!/\$\(|`|\$\{?[A-Za-z_]/.test(argText)) continue;
    if (KNOWN_INIT.test(argText)) continue;
    add('cmd-dynamic-exec', `\`${show(binaryNames(toks[0])[0], 40)}\` here runs text that is produced when the command runs, so what executes cannot be read beforehand. This check cannot clear it either way.`);
  }
  // The PowerShell spelling has no pipe: iwr … | iex is covered above, but `iex (iwr …)` is not.
  if (evaluatesFetch(pipeline.raw)) {
    out.push({
      id: 'cmd-remote-to-shell',
      severity: 'medium',
      message: 'This fetches a script and evaluates it in the same expression. Whatever that URL returns gets executed, and nothing here has read it.',
      raw: pipeline.raw,
    });
  }
  return out;
}

function parse(command, options = {}) {
  const unchecked = [];
  const deadline = options.deadline || Date.now() + DEFAULT_BUDGET_MS;
  const normalized = normalize(String(command || ''));
  const pipelines = splitNormalized(normalized);
  const installs = [];
  const risky = [];

  // Names first and all of them, wherever they are in the command.
  let left = 0;
  let sinceLook = 0;
  const room = { words: MAX_BRACE_WORDS, text: MAX_BRACE_TEXT };
  pipelines.forEach((p) => {
    // The clock is looked at by the amount of text read, since one command can be as long as thousands.
    sinceLook += p.raw.length + 50;
    if (left) { left++; return; }
    if (sinceLook > 20000) { sinceLook = 0; if (Date.now() > deadline) { left++; return; } }
    for (const stage of p.stages) {
      const read = readStage(stage, room);
      if (!read) continue;
      installs.push(read);
      if (read.overflow) unchecked.push({ id: 'too-many-names', reason: `its brace lists expand to more than ${MAX_BRACE_WORDS} words, and those past that were not read` });
    }
  });
  if (left) unchecked.push({ id: 'installs-unread', reason: `it ran out of time with ${left} of its ${pipelines.length} commands not read for packages` });

  // Assignments carry forward across pipelines, so the map is built as the command line is walked
  // rather than per pipeline.
  const env = Object.create(null);
  let wrote = !!options.wroteEarlier;
  let looked = 0;
  let read = 0;
  for (let n = 0; n < pipelines.length; n++) {
    const p = pipelines[n];
    if (read + p.raw.length > MAX_COMMAND && (p.raw.length > MAX_COMMAND || Date.now() > deadline)) {
      unchecked.push({ id: 'command-too-long', reason: `it is ${normalized.length} characters long and only the first ${read} were read for risky shapes` });
      break;
    }
    read += p.raw.length + 1;
    for (const stage of p.stages) collectAssignments(stage, env);
    // Asked only when something is sourced, and each command is looked at once.
    risky.push(...riskyPatterns(p, env, () => {
      while (!wrote && looked <= n) wrote = mayWriteFiles(pipelines[looked++].raw);
      return wrote;
    }));
  }

  // Files that were downloaded or decoded by one command and executed by a later one. This runs before
  // every shell command, so a fault in it must neither take the call down nor read as a clean result.
  try {
    const flow = trackDownloads(normalized.slice(0, MAX_COMMAND));
    if (normalized.length > MAX_COMMAND) unchecked.push({ id: 'command-too-long', reason: `it is ${normalized.length} characters long and only the first ${MAX_COMMAND} were read for a download that is run later` });
    risky.push(...flow.risky);
    unchecked.push(...flow.unchecked);
  } catch (err) {
    unchecked.push({ id: 'file-tracking-failed', reason: `the check for a download that is run later stopped early (${show((err && err.message) || err)})` });
  }

  // The same shape appearing twice in one command line is one thing to say, not two.
  const seen = new Set();
  const uniqueRisky = risky.filter((r) => { const k = r.id + r.raw; if (seen.has(k)) return false; seen.add(k); return true; });
  // `unchecked` is empty for anything of ordinary size. When it is not, the lists beside it describe
  // only the part that was read, and a caller has to say so.
  return { installs, risky: uniqueRisky, unchecked, pipelines: pipelines.length, rules_version: NAME_RULES_VERSION };
}

module.exports = { parse, split, tokenize, parseNpmSpec, parsePipSpec, readStage, notPackage, stripHeredocBodies };
