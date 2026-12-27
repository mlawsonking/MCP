// GENERATED FILE - do not edit here. Your change will be overwritten.
// Source of truth: agent-guards/engines/shellflow.js
// Regenerate: node scripts/sync-shared.js
// Following a file from the command that downloaded it to the command that runs it.
//
// `curl -o x.sh URL && bash x.sh` is `curl URL | bash` with a file in the middle, and the pipeline
// rules cannot see it: each half is ordinary on its own. This walks the whole command line in order,
// remembers which files were written by a download or a decode, and reports a later command that
// executes one of them.
//
// What it follows is the file, not the spelling. curl, wget, Invoke-WebRequest and friends say where
// they write; so do `>`, tee, dd, cp, mv, ln and in-place gunzip. Folders come from cd, names from
// variables, and execution can be `bash x`, `./x`, `. x`, `bash < x`, `cat x | sh`, `sh -c "./x"` or a
// bare name that PATH finds in a folder the file was put in.
//
// Three rules keep it quiet:
//   Order counts. Running a file and then downloading over it is not this shape.
//   Only execution counts. Hashing, reading, extracting, parsing, chmod and `bash -n` are not it.
//   A path is matched, never guessed. A variable whose value is unknown still equals itself until it is
//   assigned again, so `T=$(mktemp); curl -o "$T" …; bash "$T"` matches. Two separate `$(mktemp)`s, a
//   glob, or a file pulled out of an archive do not, because nothing here knows what they name.
//
// Known limits, all of them recorded as misses in corpus/index.js where they can be written as a case:
//   THE STATE LASTS ONE CALL. A download in one Bash tool call and the run in the next are two separate
//   parse() calls, and nothing is carried between them. That is deliberate: a guard that kept a list of
//   every file an agent downloaded would be a persistent record of what people do.
//   The Claude Code plugin's hook runs on the Bash tool only. A command given to the PowerShell tool is not
//   read at all, whatever is in it.
//   Archives (`tar xzf x.tgz && ./x/install.sh`), functions called with the file as an argument, heredoc
//   bodies fed to a shell, and downloads made by a script's own code are not followed.
//
// A download that is checked before it runs (`sha256sum -c`, `gpg --verify`) is STILL reported, with a
// message that says a check was seen. The safer default: from the text alone this cannot tell a hash the
// author pinned from one fetched off the same server, or from one supplied by whoever wrote the command,
// and it cannot tell that a failed check stops the run. It is a warning and never blocks.

const {
  binaryNames, commandStart, impliedShell, isInterpreter, isShell, isDecoderCall,
  EVAL_BUILTINS, SHELL_PROGRAM_FLAG,
} = require('./shellwords');
const { show } = require('../lib/show');

// Bounds on the work, not on what is suspicious. Hitting one is reported as unchecked.
const MAX_NESTING = 8;        // $( … ), sh -c "…" inside each other
const MAX_GROUPS = 200;       // ( … ), { … }, if, for, while, case inside each other
const MAX_FILES = 500;        // files being followed at once
const MAX_EXPANSION = 2000000; // characters produced by substituting variables, over the whole command
const MAX_WORK = 1000000;     // path lookups, weighted by length, over the whole command
const MAX_FINDINGS = 10;

class OutOfWork extends Error {}

// ---------------------------------------------------------------- lexing

// Find the end of `$( … )` starting just after the opening parenthesis. Iterative, so nesting depth in
// the input is not stack depth here. An unclosed one runs to the end of the text.
function closeParen(text, from) {
  const stack = ['('];
  let i = from;
  for (; i < text.length; i++) {
    const ch = text[i];
    const top = stack[stack.length - 1];
    if (ch === '\\') { i++; continue; }
    if (top === '"') {
      if (ch === '"') stack.pop();
      else if (ch === '$' && text[i + 1] === '(') { stack.push('('); i++; }
      continue;
    }
    if (ch === "'") { const end = text.indexOf("'", i + 1); if (end === -1) return text.length; i = end; continue; }
    if (ch === '"') { stack.push('"'); continue; }
    if (ch === '(') stack.push('(');
    else if (ch === ')') { stack.pop(); if (!stack.length) return i; }
  }
  return text.length;
}

function closeUnescaped(text, from, ch) {
  for (let i = from; i < text.length; i++) {
    if (text[i] === '\\') { i++; continue; }
    if (text[i] === ch) return i;
  }
  return text.length;
}

// One `$…` or backtick expansion at `i`. Returns the part and the index after it, or null when the
// dollar is only a dollar.
function readExpansion(text, i) {
  if (text[i] === '`') {
    const end = closeUnescaped(text, i + 1, '`');
    return { part: { k: 'sub', text: text.slice(i + 1, end) }, next: end + 1 };
  }
  const n = text[i + 1];
  if (n === '(') {
    const end = closeParen(text, i + 2);
    const inner = text.slice(i + 2, end);
    // $(( … )) is arithmetic. Nothing in it runs.
    return { part: inner[0] === '(' ? { k: 'opaque', text: inner } : { k: 'sub', text: inner }, next: end + 1 };
  }
  if (n === '{') {
    const end = closeUnescaped(text, i + 2, '}');
    return { part: { k: 'brace', text: text.slice(i + 2, end) }, next: end + 1 };
  }
  let end = i + 1;
  while (end < text.length && /\w/.test(text[end])) end++;
  if (end > i + 1) {
    // $1 is one digit; $10 is $1 followed by a zero.
    if (/\d/.test(n)) end = i + 2;
    return { part: { k: 'var', name: text.slice(i + 1, end) }, next: end };
  }
  if (n && '@*#?$!-'.includes(n)) return { part: { k: 'var', name: n }, next: i + 2 };
  return null;
}

function ansiString(s) {
  const named = { n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', v: '\v' };
  return s.replace(/\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,6}|[0-7]{1,3}|[\s\S])/g, (m, e) => {
    let code = null;
    if (/^[xuU]./.test(e)) code = parseInt(e.slice(1), 16);
    else if (/^[0-7]/.test(e)) code = parseInt(e, 8);
    if (code !== null) return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '';
    return named[e] || e;
  });
}

const OPERATORS = ['&&', '||', '|&', ';', '&', '|', '\n', '(', ')'];

// Text -> operators, words and redirections, in order. Unlike the tokenizer in shellcmd.js this keeps
// what was quoted apart from what was not, because `'> x'` is text and `> x` writes a file.
function lex(text) {
  const out = [];
  let word = null;
  const lit = (v) => {
    const last = word.parts[word.parts.length - 1];
    if (last && last.k === 'lit') last.v += v; else word.parts.push({ k: 'lit', v });
  };
  const open = (i) => { if (!word) word = { t: 'word', parts: [], start: i, end: i, quoted: false }; };
  const close = (i) => { if (word) { word.end = i; out.push(word); word = null; } };

  for (let i = 0; i < text.length;) {
    const ch = text[i];
    if (ch === '\\') {
      if (text[i + 1] === '\n') { i += 2; continue; }
      if (text[i + 1] === '\r' && text[i + 2] === '\n') { i += 3; continue; }
      open(i);
      if (i + 1 < text.length) word.parts.push({ k: 'esc', v: text[i + 1] });
      i += 2;
      continue;
    }
    if (ch === "'") {
      open(i);
      word.quoted = true;
      let end = text.indexOf("'", i + 1);
      if (end === -1) end = text.length;
      lit(text.slice(i + 1, end));
      i = end + 1;
      continue;
    }
    if (ch === '"') {
      open(i);
      word.quoted = true;
      i++;
      let from = i;
      while (i < text.length && text[i] !== '"') {
        if (text[i] === '\\' && '$`"\\\n'.includes(text[i + 1] || 'x')) {
          lit(text.slice(from, i) + (text[i + 1] === '\n' ? '' : text[i + 1]));
          i += 2; from = i;
          continue;
        }
        if (text[i] === '$' || text[i] === '`') {
          const e = readExpansion(text, i);
          if (e) { lit(text.slice(from, i)); word.parts.push(e.part); i = e.next; from = i; continue; }
        }
        i++;
      }
      lit(text.slice(from, Math.min(i, text.length)));
      i++;
      continue;
    }
    // $'x.sh' is a quoted string with escapes in it, and $"x.sh" is an ordinary one.
    if (ch === '$' && text[i + 1] === "'") {
      open(i);
      word.quoted = true;
      const end = closeUnescaped(text, i + 2, "'");
      lit(ansiString(text.slice(i + 2, end)));
      i = end + 1;
      continue;
    }
    if (ch === '$' && text[i + 1] === '"') { i++; continue; }
    if (ch === '$' || ch === '`') {
      const e = readExpansion(text, i);
      if (e) { open(i); word.parts.push(e.part); i = e.next; continue; }
    }
    if ((ch === '<' || ch === '>') && text[i + 1] === '(') {
      open(i);
      const end = closeParen(text, i + 2);
      word.parts.push({ k: 'proc', dir: ch, text: text.slice(i + 2, end) });
      i = end + 1;
      continue;
    }
    if (ch === '<' || ch === '>' || (ch === '&' && text[i + 1] === '>')) {
      // `2>` is a redirection of stream 2, but `a2>` is the word a2 and then a redirection.
      let fd = ch === '<' ? '0' : '1';
      if (word && !word.quoted && word.parts.length === 1 && word.parts[0].k === 'lit' && /^\d$/.test(word.parts[0].v)) {
        fd = word.parts[0].v;
        word = null;
      } else close(i);
      let op = ch;
      i++;
      while (i < text.length && op.length < 3 && (text[i] === '<' || text[i] === '>' || text[i] === '&' || text[i] === '|')) {
        if (text[i + 1] === '(' && (text[i] === '<' || text[i] === '>')) break; // `> >(bash)`
        op += text[i++];
      }
      out.push({ t: 'redir', op, fd });
      continue;
    }
    // `X=(a b)` is an array, not a subshell.
    if (ch === '(' && word && !word.quoted && word.parts.length === 1 && /^\w+\+?=$/.test(word.parts[0].v || '')) {
      const end = closeParen(text, i + 1);
      word.parts.push({ k: 'opaque', text: `array${i}` });
      i = end + 1;
      continue;
    }
    const two = text.slice(i, i + 2);
    const op = OPERATORS.includes(two) ? two : OPERATORS.includes(ch) ? ch : null;
    if (op) { close(i); out.push({ t: 'op', v: op, at: i }); i += op.length; continue; }
    if (/\s/.test(ch)) { close(i); i++; continue; }
    open(i);
    lit(ch);
    i++;
  }
  close(text.length);
  return out;
}

// The words of one simple command with every redirection taken out: `bash 2>&1 > log -x` is `bash -x`.
// Expansions stay as they were written, so a caller can see that a word is not fixed text. Reading
// redirections as arguments made `| bash 2>&1` look like bash running a script called `2>&1`.
function wordsOf(text) {
  const out = [];
  const tokens = lex(text);
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].t === 'word') out.push(written(tokens[i]));
    else if (tokens[i].t === 'redir' && tokens[i + 1] && tokens[i + 1].t === 'word') i++;
  }
  return out;
}
function written(word) {
  return word.parts.map((p) => (p.k === 'lit' ? p.v
    : p.k === 'esc' ? (/[\s'"$`\\]/.test(p.v) ? p.v : `\\${p.v}`)
      : p.k === 'var' ? `$${p.name}` : p.k === 'brace' ? `\${${p.text}}`
        : p.k === 'proc' ? `${p.dir}(${p.text})` : `$(${p.text})`)).join('');
}

// ---------------------------------------------------------------- values and paths

// Something whose value is not in the text is written into a string as a numbered mark between two NUL
// characters. Two marks are equal exactly when they stand for the same unknown, which is what lets an
// unknown path match itself and nothing else. NULs in the input are removed first, so a command cannot
// forge one.
const NUL = String.fromCharCode(0);
const ONE_MARK = new RegExp(`^${NUL}(\\d+)${NUL}$`);

class Flow {
  constructor() {
    this.vars = new Map();       // name -> value string
    this.undo = [];              // so leaving a subshell can put variables back without copying them all
    this.marks = new Map();      // what a mark stands for -> its number
    this.fresh = 0;
    this.markTaint = new Map();  // mark number -> taint, when the unknown is the output of a download
    this.files = new Map();      // path -> { kind, label, ctx, clearedIn, order }
    this.pathDirs = [];
    this.expansion = 0;
    this.work = 0;
    this.findings = [];
    this.unchecked = new Map();
    this.reported = new Set();
    this.verified = 0;           // how many downloads had been seen when a checksum was last verified
    this.order = 0;
    this.home = this.mark('var:HOME:');
    this.cwd = this.mark('cwd');
    this.dirStack = [];
    this.oldCwd = this.cwd;
    this.vars.set('HOME', this.home);
  }

  mark(what) {
    if (!this.marks.has(what)) this.marks.set(what, this.marks.size + 1);
    return `${NUL}${this.marks.get(what)}${NUL}`;
  }

  unknown() { return this.mark(`fresh:${++this.fresh}`); }

  // Every path that is looked at is paid for here, so no arrangement of commands can make this slow.
  spend(units) {
    this.work += units;
    if (this.work > MAX_WORK) throw new OutOfWork();
  }

  skip(id, reason) { if (!this.unchecked.has(id)) this.unchecked.set(id, { id, reason }); }

  assign(name, value) {
    this.undo.push([name, this.vars.get(name)]);
    this.vars.set(name, value);
    if (name === 'PATH') {
      this.pathDirs = value.split(':').slice(0, 20).filter((d) => d && d !== this.mark('var:PATH:')).map((d) => this.resolve(d));
    }
  }

  leave(saved) {
    while (this.undo.length > saved.undo) {
      const [name, was] = this.undo.pop();
      if (was === undefined) this.vars.delete(name); else this.vars.set(name, was);
    }
    this.cwd = saved.cwd;
  }

  enter() { return { undo: this.undo.length, cwd: this.cwd }; }

  lookup(name) {
    if (name === 'PWD') return this.cwd;
    if (name === 'RANDOM') return this.unknown();
    const v = this.vars.get(name);
    if (v === undefined) return this.mark(`var:${name}:`);
    this.expansion += v.length;
    if (this.expansion > MAX_EXPANSION) {
      this.skip('expansion-too-large', 'the variables in this command expand to more text than this check will follow');
      return this.unknown();
    }
    return v;
  }

  // Absolute form of a path, with `.` and `..` folded. A path that starts with an unknown is taken as
  // absolute: an unset or relative one would not survive a cd in the real shell either.
  resolve(p) {
    let s = String(p).replace(/\\/g, '/');
    this.spend(1 + ((s.length + this.cwd.length) >> 5));
    if (s === '~' || s.startsWith('~/')) s = this.home + s.slice(1);
    // Git Bash writes C:/tmp as /c/tmp. They are the same folder.
    s = s.replace(/^([A-Za-z]):(?=\/|$)/, (m, d) => `/${d.toLowerCase()}`);
    if (!/^(\/|[A-Za-z]:)/.test(s) && s[0] !== NUL) s = `${this.cwd}/${s}`;
    const parts = [];
    for (const seg of s.split('/')) {
      if (seg === '' || seg === '.') continue;
      const last = parts[parts.length - 1];
      if (seg === '..' && last !== undefined && last !== '..' && !last.includes(NUL)) { parts.pop(); continue; }
      parts.push(seg);
    }
    return (s[0] === '/' ? '/' : '') + parts.join('/');
  }

  baseName(value) {
    const s = String(value).replace(/[?#].*$/s, '').replace(/\\/g, '/');
    const m = ONE_MARK.exec(s);
    if (m) return this.mark(`base:${m[1]}`);
    return s.slice(s.lastIndexOf('/') + 1);
  }
}

// Whether context `a` contains context `b`, or is it. Contexts form a tree: a branch of an if, or a
// list joined with &&, is a child of what surrounds it. A command in an outer context runs whenever the
// inner one did, so it can clear a file the inner one wrote. The other way round it only might have.
function contains(a, b) {
  while (b && b.depth > a.depth) b = b.parent;
  return a === b;
}
const child = (parent) => ({ parent, depth: parent ? parent.depth + 1 : 0 });

// ---------------------------------------------------------------- reading one command's arguments

// Short options can be bundled and can carry a value attached or as the next word: `-sSLo x`, `-ox`.
// `takes` lists the letters that take one. Returns plain arguments and options in order.
function options(args, takes, long = {}) {
  const plain = [];
  const opts = [];
  let onlyPlain = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (onlyPlain || a[0] !== '-' || a === '-') { plain.push({ v: a, i }); continue; }
    if (a === '--') { onlyPlain = true; continue; }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq === -1 ? a : a.slice(0, eq);
      if (eq !== -1) opts.push({ name: long[name] || name, v: a.slice(eq + 1) });
      else if (long[name]) opts.push({ name: long[name], v: args[++i] });
      else opts.push({ name });
      continue;
    }
    for (let c = 1; c < a.length; c++) {
      if (!takes.includes(a[c])) { opts.push({ name: a[c] }); continue; }
      opts.push({ name: a[c], v: c + 1 < a.length ? a.slice(c + 1) : args[++i] });
      break;
    }
  }
  return { plain, opts, all: (n) => opts.filter((o) => o.name === n && o.v !== undefined).map((o) => o.v), has: (n) => opts.some((o) => o.name === n) };
}

// PowerShell parameters: case-insensitive, may be shortened to any prefix, value next or after a colon.
function psParam(args, names) {
  for (let i = 0; i < args.length; i++) {
    const m = /^-([A-Za-z]+)(?::([\s\S]*))?$/.exec(args[i]);
    if (!m || !names.some((n) => n.startsWith(m[1].toLowerCase()))) continue;
    return m[2] || args[i + 1];
  }
  return undefined;
}

// Flags of an interpreter that take a separate value, so the value is not read as the script.
const SCRIPT_VALUE_FLAGS = {
  shell: ['-o', '+o', '-O', '+O'],
  python: ['-W', '-X', '--check-hash-based-pycs'],
  node: ['-C', '--conditions', '--env-file', '--inspect-port', '--title', '--loader', '--experimental-loader', '-r', '--require', '--import'],
  perl: ['-I'], ruby: ['-I', '-r', '-E', '-C'], php: ['-d', '-c', '-t'],
  deno: ['-c', '--config', '--import-map', '--lock'], bun: ['-c', '--config', '--cwd', '--env-file', '-r', '--preload'],
  powershell: ['-executionpolicy', '-ep', '-ex', '-exec', '-version', '-windowstyle', '-w', '-inputformat', '-outputformat', '-workingdirectory', '-wd', '-configurationname'],
  java: ['-cp', '-classpath', '--class-path', '-p', '--module-path'],
  other: ['-l', '-L'], opener: ['-argumentlist', '-args', '-workingdirectory', '-wd', '-verb', '-windowstyle'],
  uv: ['--with', '--python', '-p', '--project', '--extra', '--group', '--directory', '--env-file', '--with-requirements'],
};
// Flags known to take no value, so that the word after them really is the script. Anything else might
// swallow it: `node --max-old-space-size 8` names no script at all, and still executes its input.
const PLAIN_FLAGS = {
  shell: /^[-+][euxvfhklmptC]+$|^--(norc|noprofile|posix|login|verbose|restricted)$/,
  python: /^-[bBdEIOPqRsSuvx]+$/, node: /^--(no-warnings|no-deprecation|trace-warnings|trace-uncaught|enable-source-maps|inspect|inspect-brk|watch|experimental-strip-types)$|^--[\w-]+=/,
  perl: /^-[wtTuUWX]+$/, ruby: /^-[wvW]\d?$/, php: /^-[qn]$/, deno: /^-[Aqr]$|^--(allow-[\w-]+|quiet|no-check|reload)(=.*)?$/, bun: /^--(hot|watch|smol|bun|silent)$/,
};
const OTHER_RUNNERS = /^(lua|luajit|tclsh|wish|expect|rscript|osascript|julia|groovy|escript|elixir|tsx|ts-node|pypy|nu|xonsh|mono|wine|wine64|dotnet|scala|swift)[\d.]*$/;

// These open a file with whatever handles its type, which runs it only when it is a program. A report or a
// picture that was just downloaded is being looked at.
const OPENERS = new Set(['start', 'start-process', 'saps', 'invoke-item', 'ii']);
const RUNNABLE = /\.(exe|msi|msix|bat|cmd|com|scr|ps1|psm1|vbs|vbe|js|jse|wsf|hta|jar|sh|py|pyw|lnk|cpl|reg|appx)$|(^|[\\/])[^.\\/]+$/i;

function family(name) {
  const n = name.replace(/[\d.]+$/, '');
  if (isShell(n)) return 'shell';
  if (n === 'pwsh' || n === 'powershell') return 'powershell';
  if (['python', 'node', 'perl', 'ruby', 'php', 'deno', 'bun', 'java', 'uv', 'go', 'make', 'cmd'].includes(n)) return n;
  if (n === 'pypy') return 'python';
  if (OPENERS.has(name)) return 'opener';
  return OTHER_RUNNERS.test(name) ? 'other' : null;
}

// What an interpreter invocation will execute: { mode, index }.
//   file     the word at `index` is its script (`also` lists further files it loads and runs)
//   program  the word at `index` is the program text itself
//   module   python -m, with the module name at `index`
//   stdin    nothing was named, so it executes standard input
// `sure` is false when a flag that is not known here came first, so the script could be another word, or
// there could be none and it reads standard input. `maybe` then lists the words that flag might have taken.
//   none     it only checks syntax, or does not run anything
// null when the word is not an interpreter this knows.
function programOf(argv) {
  const found = findProgram(argv);
  if (!found) return null;
  // Every word an unknown flag might have swallowed was passed over. With nothing left, one of them may
  // have been the script after all.
  if (found.mode === 'stdin' && found.maybe.length) found.sure = false;
  return found;
}

function findProgram(argv) {
  const names = binaryNames(argv[0] || '');
  const kind = names.map(family).find(Boolean);
  if (!kind) return null;
  const maybe = [];
  let sure = true;
  const also = [];
  const answer = (mode, extra) => ({ mode, also, maybe, sure, ...extra });
  const values = SCRIPT_VALUE_FLAGS[kind] || [];
  let i = 1;

  if (kind === 'cmd') {
    const at = argv.findIndex((t, n) => n > 0 && /^\/{1,2}[ck]$/i.test(t));
    return at === -1 || at + 1 >= argv.length ? answer('none') : answer('program', { index: at + 1, rest: true });
  }
  if (kind === 'make') {
    const at = argv.findIndex((t, n) => n > 0 && (t === '-f' || t === '--file' || t === '--makefile'));
    return at === -1 || at + 1 >= argv.length ? answer('none') : answer('file', { index: at + 1 });
  }
  if ((kind === 'go' || kind === 'uv') && argv[1] !== 'run') return answer('none');
  if (kind === 'go' || kind === 'uv') i = 2;
  if (kind === 'deno' || kind === 'bun') {
    if (kind === 'deno' && argv[1] === 'eval') return argv.length > 2 ? answer('program', { index: argv.length - 1 }) : answer('none');
    if (['run', 'test', 'bench', 'serve', 'x'].includes(argv[1])) i = 2;
  }

  for (; i < argv.length; i++) {
    const t = argv[i];
    const next = i + 1 < argv.length;
    if (t === '-') return answer('stdin');
    if (t === '--') { return next ? answer('file', { index: i + 1 }) : answer('stdin'); }
    if (t[0] !== '-' && !(kind === 'shell' && t[0] === '+')) return answer('file', { index: i });
    if (kind === 'shell') {
      if (t === '--rcfile' || t === '--init-file') { if (next) also.push(i + 1); i++; continue; }
      if (SHELL_PROGRAM_FLAG.test(t)) {
        // The program is the first word after the flags: `bash -c -e 'cmd'` is legal.
        let p = i + 1;
        while (p < argv.length && /^[-+]./.test(argv[p])) p++;
        return p < argv.length ? answer('program', { index: p }) : answer('none');
      }
      if (/^-[a-zA-Z]*n[a-zA-Z]*$/.test(t)) return answer('none'); // bash -n reads, never runs
      if (/^-[a-zA-Z]*s[a-zA-Z]*$/.test(t)) return answer('stdin');
    } else if (kind === 'python') {
      if (/^-[A-Za-z]*c$/.test(t)) return next ? answer('program', { index: i + 1 }) : answer('none');
      if (/^-[A-Za-z]*m$/.test(t)) return next ? answer('module', { index: i + 1 }) : answer('none');
    } else if (kind === 'node') {
      if (['-e', '-p', '-pe', '--eval', '--print'].includes(t)) return next ? answer('program', { index: i + 1 }) : answer('none');
      if (t === '-c' || t === '--check') return answer('none');
      if (['-r', '--require', '--import', '--loader', '--experimental-loader'].includes(t) && next) also.push(i + 1);
    } else if (kind === 'perl' || kind === 'ruby') {
      if (/^-[A-Za-z]*[eE]$/.test(t)) return next ? answer('program', { index: i + 1 }) : answer('none');
      if (/^-w?c$/.test(t)) return answer('none');
      if (kind === 'ruby' && t === '-r' && next) also.push(i + 1);
    } else if (kind === 'php') {
      if (t === '-r') return next ? answer('program', { index: i + 1 }) : answer('none');
      if (t === '-l') return answer('none');
      if (t === '-f') return next ? answer('file', { index: i + 1 }) : answer('none');
    } else if (kind === 'powershell') {
      if (/^-f(i(le?)?)?$/i.test(t)) return next ? answer('file', { index: i + 1 }) : answer('none');
      if (/^-c(o(m(m(a(nd?)?)?)?)?)?$/i.test(t)) return next ? answer('program', { index: i + 1, rest: true }) : answer('none');
    } else if (kind === 'java') {
      if (t === '-jar') return next ? answer('file', { index: i + 1 }) : answer('none');
    } else if (kind === 'other' || kind === 'opener') {
      if (t === '-e') return next ? answer('program', { index: i + 1 }) : answer('none');
      if (/^-filepath$/i.test(t)) return next ? answer('file', { index: i + 1 }) : answer('none');
    }
    if (values.includes(t) || values.includes(t.toLowerCase())) { i++; continue; }
    // `bash -euo pipefail x.sh`: a bundle ending in o or O takes the next word.
    if (kind === 'shell' && /^[-+][a-zA-Z]*[oO]$/.test(t)) { i++; continue; }
    if (PLAIN_FLAGS[kind] && PLAIN_FLAGS[kind].test(t)) continue;
    sure = false;
    if (next && argv[i + 1][0] !== '-' && i + 2 < argv.length) maybe.push(++i);
  }
  return answer(['other', 'opener', 'java', 'uv', 'go'].includes(kind) && !/^(lua|tclsh|wish|rscript|osascript|pypy)/.test(names[0]) ? 'none' : 'stdin');
}

// ---------------------------------------------------------------- what each command does to files

const URL_LIKE = /^[a-z][a-z0-9+.-]*:\/\//i;
const REMOTE_COPY = /^(s3|gs|https?|ftp|sftp):\/\/|^[^/:\\]{2,}:[^:]/;

// Fetchers this follows files from. Each returns the files it writes and whether the download also goes
// to standard output, where a redirect or a pipe can pick it up.
function fetchOutputs(name, sub, args, flow) {
  const fromUrls = (urls, dir) => urls.map((u) => flow.baseName(u) || 'index.html').map((f) => (dir ? `${dir}/${f}` : f));
  if (name === 'curl' && !args.some((a) => /^-outf/i.test(a))) {
    const o = options(args, 'AbcCdDeEFHKmoPQrtTuUwxXyYzh', { '--output': 'o', '--output-dir': 'dir', '--url': 'url', '--header': 'H', '--data': 'd', '--user': 'u', '--user-agent': 'A', '--request': 'X', '--retry': 'x', '--max-time': 'm', '--connect-timeout': 'x', '--write-out': 'w', '--proxy': 'x', '--cacert': 'E', '--data-raw': 'd', '--data-binary': 'd', '--form': 'F', '--cookie': 'b', '--referer': 'e', '--dump-header': 'D', '--retry-delay': 'x', '--retry-max-time': 'x', '--proto': 'x', '--resolve': 'x', '--range': 'r', '--config': 'K' });
    const dir = o.all('dir')[0];
    const urls = [...o.plain.map((p) => p.v), ...o.all('url')];
    const named = o.all('o').filter((f) => f !== '-' && f !== '/dev/stdout');
    const files = named.map((f) => (dir ? `${dir}/${f}` : f));
    const byName = o.has('O') || o.has('--remote-name') || o.has('--remote-name-all') || o.has('J');
    if (byName) files.push(...fromUrls(urls, dir));
    return { files, stdout: !files.length };
  }
  if (name === 'wget') {
    if (!args.some((a) => /^-outf/i.test(a))) {
      const o = options(args, 'aoetOTwQPlARDIXiBUn', { '--output-document': 'O', '--directory-prefix': 'P', '--output-file': 'o', '--header': 'x', '--user-agent': 'U', '--tries': 't', '--timeout': 'T', '--user': 'x', '--password': 'x' });
      const to = o.all('O')[0];
      if (to !== undefined) return to === '-' || to === '/dev/stdout' ? { files: [], stdout: true } : { files: [to], stdout: false };
      return { files: fromUrls(o.plain.map((p) => p.v), o.all('P')[0]), stdout: false };
    }
  }
  if (['curl', 'wget', 'iwr', 'invoke-webrequest', 'irm', 'invoke-restmethod'].includes(name)) {
    const to = psParam(args, ['outfile']);
    return to ? { files: [to], stdout: false } : { files: [], stdout: true };
  }
  if (name === 'start-bitstransfer') {
    const plain = args.filter((a, i) => a[0] !== '-' && !(args[i - 1] || '').startsWith('-'));
    const to = psParam(args, ['destination']) || plain[1];
    return { files: to ? [to] : fromUrls([psParam(args, ['source']) || plain[0] || '']), stdout: false };
  }
  if (name === 'aria2c' || name === 'axel') {
    const o = options(args, 'odxsjknic', { '--out': 'o', '--dir': 'd', '--output': 'o' });
    const dir = name === 'aria2c' ? o.all('d')[0] : undefined;
    const to = o.all('o');
    return { files: to.length ? to.map((f) => (dir ? `${dir}/${f}` : f)) : fromUrls(o.plain.map((p) => p.v), dir), stdout: false };
  }
  if (['http', 'https', 'httpie', 'xh'].includes(name)) {
    const o = options(args, 'oaA', { '--output': 'o' });
    const to = o.all('o');
    if (to.length) return { files: to, stdout: false };
    if (o.has('d') || o.has('--download')) return { files: fromUrls(o.plain.map((p) => p.v).filter((v) => v !== 'GET').slice(0, 1)), stdout: false };
    return { files: [], stdout: true };
  }
  if (name === 'lwp-download') return { files: args[1] ? [args[1]] : fromUrls(args.slice(0, 1)), stdout: false };
  if (name === 'bitsadmin' || (name === 'certutil' && args.some((a) => /^[-/]urlcache$/i.test(a)))) {
    const at = args.findIndex((a) => URL_LIKE.test(a));
    return at === -1 ? null : { files: args[at + 1] ? [args[at + 1]] : fromUrls([args[at]]), stdout: false };
  }
  if (name === 'fetch') {
    const o = options(args, 'o', { '--output': 'o' });
    const to = o.all('o').filter((f) => f !== '-');
    return to.length ? { files: to, stdout: false } : { files: [], stdout: true };
  }
  if (name === 'ssh' || name === 'get' || name === 'lynx') return { files: [], stdout: true };
  if (name === 'gh' && sub === 'api') return { files: [], stdout: true };
  if (name === 'gh' && sub === 'release' && args[1] === 'download') {
    const o = options(args.slice(2), 'OpDARo', { '--output': 'O', '--pattern': 'p', '--dir': 'D', '--repo': 'R' });
    const to = o.all('O')[0];
    if (to === '-') return { files: [], stdout: true };
    const dir = o.all('D')[0];
    // A --pattern with no wildcard in it is the file's own name.
    const files = to ? [to] : o.all('p').filter((p) => !/[*?[]/.test(p)).map((p) => (dir ? `${dir}/${p}` : p));
    return { files, stdout: false };
  }
  // Copies from another machine or a bucket. The last argument is where they land.
  const copy = name === 'scp' || name === 'rsync' ? args
    : (name === 'aws' && sub === 's3' && args[1] === 'cp') || (name === 'gcloud' && sub === 'storage' && args[1] === 'cp') ? args.slice(2)
      : name === 'gsutil' && args.includes('cp') ? args.slice(args.indexOf('cp') + 1) : null;
  if (copy) {
    const plain = options(copy, 'iPoFJce', {}).plain.map((p) => p.v);
    const to = plain.pop();
    const remote = plain.filter((p) => REMOTE_COPY.test(p));
    if (!to || !remote.length || REMOTE_COPY.test(to)) return null;
    if (to === '-') return { files: [], stdout: true };
    return { files: remote.flatMap((r) => [to, `${to}/${flow.baseName(r.replace(/^[^/:]+:(?!\/\/)/, ''))}`]), stdout: false };
  }
  return null;
}

// Where a decoder writes when it is not standard output.
const COMPRESSED = /\.(gz|xz|bz2|zst|lz4|lzma|br|Z)$/;
function decodeOutputs(name, args) {
  if (/^(gunzip|unxz|bunzip2|unzstd|gzip|xz|bzip2|zstd|lz4|brotli)$/.test(name)) {
    const o = options(args, 'oST', { '--output': 'o', '--stdout': 'c', '--to-stdout': 'c', '--suffix': 'S' });
    if (o.all('o').length) return o.all('o');
    if (args.includes('--stdout') || args.includes('--to-stdout') || o.has('c')) return [];
    return o.plain.map((p) => p.v).filter((f) => COMPRESSED.test(f)).map((f) => f.replace(COMPRESSED, ''));
  }
  if (name === 'xxd') {
    const plain = args.filter((a) => a[0] !== '-');
    return plain[1] ? [plain[1]] : [];
  }
  const out = [];
  args.forEach((a, i) => {
    if (['-out', '-o', '--output'].includes(a) && args[i + 1] !== undefined) out.push(args[i + 1]);
    else if (a.startsWith('--output=')) out.push(a.slice(9));
  });
  return out.filter((f) => f !== '-');
}

// Commands that print a file they were given, so redirecting them copies it.
const READERS = new Set([
  'cat', 'sed', 'awk', 'gawk', 'tr', 'head', 'tail', 'grep', 'egrep', 'cut', 'envsubst', 'iconv', 'dos2unix', 'tac', 'nl', 'sort', 'uniq', 'jq', 'yq', 'dd', 'pv',
  'perl', 'gc', 'get-content', 'type', 'bat',
  'base64', 'base32', 'basenc', 'xxd', 'openssl', 'gpg', 'gpg2', 'gzip', 'gunzip', 'zcat', 'xz', 'unxz', 'xzcat', 'lzcat', 'bzip2', 'bunzip2', 'bzcat', 'zstd', 'unzstd', 'zstdcat', 'lz4', 'brotli', 'tar', 'unzip',
]);

// Folders a bare command name is looked up in. `mv tool /usr/local/bin/ && tool` runs that file.
const BIN_DIRS = ['/usr/local/bin', '/usr/bin', '/bin', '/usr/local/sbin', '/usr/sbin', '/sbin', '/opt/homebrew/bin', '/opt/bin', '/snap/bin', '~/bin', '~/.local/bin', '~/.cargo/bin', '~/go/bin'];

const RUN_WRAPPERS = { npx: 1, bunx: 1, poetry: 2, pipenv: 2, hatch: 2, pdm: 2, rye: 2 };

function isVerification(name, args) {
  if (/^(sha\d*sum|shasum|md5sum|b2sum|b3sum|cksum|gsha\d+sum)$/.test(name)) return args.some((a) => /^-[a-z]*c[a-z]*$|^--check$/.test(a));
  if (name === 'gpg' || name === 'gpg2') return args.includes('--verify');
  if (name === 'openssl') return args.includes('-verify') || args.includes('-signature');
  if (name === 'cosign') return /^verify/.test(args[0] || '');
  if (name === 'gh') return args[0] === 'attestation' && args[1] === 'verify';
  return ['gpgv', 'minisign', 'signify', 'slsa-verifier', 'get-filehash', 'get-authenticodesignature'].includes(name);
}

// ---------------------------------------------------------------- walking the command

const KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'fi', 'do', 'done', 'while', 'until', 'time', '!', '{', '}', 'esac', 'for', 'select', 'case', 'function']);
const DECLARE = new Set(['export', 'local', 'declare', 'typeset', 'readonly']);

// Whether the text of an inline program (`python -c`, `node -e`) executes the file it names. Loading it as
// code counts, and so does starting it as a command. Being an argument to some other command does not:
// `subprocess.run(['wc', 'data.csv'])` runs wc.
const LOADS_CODE = /\b(exec|eval|execfile|compile|run_path|require|import|do|load|instance_eval)\b/i;
const STARTS_COMMAND = /\b(system|popen|run|call|check_call|check_output|spawn|spawnSync|exec|execSync|execFile|execFileSync|execv\w*|Popen)\s*\(?\s*([^;\n]*)$/;
const DATA_FILE = /\.(json|csv|tsv|txt|ya?ml|toml|xml|html?|md|png|jpe?g|gif|svg|pdf|lock|log)$/i;
function programRuns(text, name) {
  if (!name || name.length < 3) return false;
  let budget = 50;
  for (let at = text.indexOf(name); at !== -1 && budget-- > 0; at = text.indexOf(name, at + name.length)) {
    if (/[\w-]/.test(text[at - 1] || '') || /[\w-]/.test(text[at + name.length] || '')) continue;
    const before = text.slice(Math.max(0, at - 200), at).split(/[;\n]/).pop();
    const start = STARTS_COMMAND.exec(before);
    if (start && !/\b(open|read\w*|slurp)\s*\(/i.test(start[2])) {
      const words = start[2].split(/[\s'"`[\](),]+/).map((w) => w.replace(/^\.\/$/, '')).filter(Boolean);
      if (!words.length || binaryNames(words[0]).some(isInterpreter)) return true;
      continue;
    }
    if (LOADS_CODE.test(before) && !DATA_FILE.test(name)) return true;
  }
  return false;
}

class Walker {
  constructor(flow) {
    this.flow = flow;
    this.nesting = 0;
    this.said = null;            // the words an echo just printed, for an xargs after the pipe
    this.piped = null;
  }

  // The value of a word: one string, plus a second reading where a backslash is a folder separator
  // rather than an escape. `C:\tools\x.ps1` and `b\ash` cannot be told apart, so a path counts as the
  // same file when either reading agrees.
  value(word, stdin) {
    const flow = this.flow;
    let v = '';
    let p = null;
    const put = (s) => { v += s; if (p !== null) p += s; };
    for (const part of word.parts) {
      if (part.k === 'lit') put(part.v);
      else if (part.k === 'esc') {
        if (p === null) p = v;
        v += part.v;
        p += /[\w.]/.test(part.v) ? `/${part.v}` : part.v;
      } else if (part.k === 'var') put(part.name === '$' ? flow.mark('pid') : flow.lookup(part.name));
      else if (part.k === 'brace') put(this.braceValue(part.text));
      else if (part.k === 'sub') put(this.substitution(part.text));
      else if (part.k === 'proc') put(this.processSubstitution(part, stdin));
      else put(flow.unknown());
    }
    return { v, p, word };
  }

  braceValue(text) {
    const flow = this.flow;
    const plain = /^([A-Za-z_]\w*|[0-9@*#?$!-])$/.exec(text);
    if (plain) return flow.lookup(plain[1]);
    const m = /^([A-Za-z_]\w*)([\s\S]*)$/.exec(text);
    if (!m) return flow.unknown();
    const known = flow.vars.has(m[1]) || m[1] === 'PWD';
    const value = flow.lookup(m[1]);
    if (m[2] === '##*/') return flow.baseName(value);
    // ${X:-default}: the value when there is one. Unset, it is the same unknown each time it is written.
    if (known && value && /^:?[-?]/.test(m[2])) return value;
    const suffix = /^%%?([\w.-]+)$/.exec(m[2]);
    if (suffix && known && !value.includes(NUL)) return value.endsWith(suffix[1]) ? value.slice(0, -suffix[1].length) : value;
    return flow.mark(`brace:${text}:${value.slice(0, 4096)}`);
  }

  // Output of a command. Unknown text, except for the two that name a path this can work out.
  substitution(text) {
    const flow = this.flow;
    if (/^\s*pwd\s*$/.test(text)) return flow.cwd;
    if (/^\s*<\s*[^<(]/.test(text)) text = `cat ${text}`; // $(<file)
    const base = /^\s*basename\s+(?:--\s+)?([^\s;|&]+)\s*$/.exec(text);
    if (base) {
      const words = lex(base[1]);
      if (words.length === 1 && words[0].t === 'word') return flow.baseName(this.value(words[0]).v);
    }
    const real = /^\s*(?:realpath|readlink\s+-f)\s+(?:--\s+)?([^\s;|&]+)\s*$/.exec(text);
    if (real) {
      const words = lex(real[1]);
      if (words.length === 1 && words[0].t === 'word') return flow.resolve(this.value(words[0]).v);
    }
    const out = this.nested(text, null);
    const mark = flow.unknown();
    if (out) flow.markTaint.set(ONE_MARK.exec(mark)[1], out);
    return mark;
  }

  processSubstitution(part, stdin) {
    const flow = this.flow;
    const out = this.nested(part.text, part.dir === '>' ? stdin : null);
    const mark = flow.unknown();
    if (out && part.dir === '<') flow.markTaint.set(ONE_MARK.exec(mark)[1], out);
    return mark;
  }

  // Commands inside a substitution or a quoted program: same files, own variables and folder.
  nested(text, stdin, context) {
    if (this.nesting >= MAX_NESTING) {
      this.flow.skip('nested-too-deep', `commands nested more than ${MAX_NESTING} levels deep were not followed`);
      return null;
    }
    this.nesting++;
    const saved = this.flow.enter();
    const outer = this.ctx;
    try {
      return this.run(text, stdin, context);
    } finally {
      this.flow.leave(saved);
      this.ctx = outer;
      this.nesting--;
    }
  }

  // Run one command text in order. Returns the taint of what it prints, if any of it is a download.
  run(text, stdin) {
    const tokens = lex(text);
    const groups = [];
    const base = this.ctx || (this.ctx = child(null));
    const top = () => (groups.length ? groups[groups.length - 1].ctx : base);
    let words = [];
    let redirs = [];
    let pipe = stdin || null;   // what is on standard input of the next stage
    let list = null;            // context of an a && b list, once there is one
    let join = null;            // the operator in front of the current command
    let printed = null;
    let forIn = null;
    const openGroup = (type) => {
      if (groups.length >= MAX_GROUPS) { this.flow.skip('grouped-too-deep', `groups nested more than ${MAX_GROUPS} levels deep were not followed`); return false; }
      const parent = list && join ? list : top();
      groups.push({ type, parent, ctx: type === '(' || type === '{' ? parent : child(parent), saved: type === '(' ? this.flow.enter() : null, list, join });
      list = null; join = null;
      return true;
    };
    const closeGroup = (types) => {
      if (!groups.some((g) => types.includes(g.type))) return;
      for (;;) {
        const g = groups.pop();
        if (g.saved) this.flow.leave(g.saved);
        if (types.includes(g.type)) { list = g.list; join = g.join; return; }
      }
    };
    const branch = () => {
      const g = groups[groups.length - 1];
      if (g && g.type !== '(' && g.type !== '{') g.ctx = child(g.parent);
    };

    const flush = (piped) => {
      if (words.length || redirs.length) {
        const said = this.said;
        this.said = null;
        this.piped = said;
        const out = this.command(words, redirs, pipe, {
          clear: join === '||' ? null : join === '&&' ? list : top(),
          write: list || top(),
        }, forIn);
        this.piped = null;
        if (!piped) this.said = null;
        pipe = piped ? out : null;
        if (!piped && out) printed = printed || out;
      } else if (!piped) pipe = null;
      words = []; redirs = []; forIn = null;
    };

    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (this.flow.findings.length >= MAX_FINDINGS) return printed;
      if (tok.t === 'word') {
        // Reserved words count only at the start of a command, and only unquoted.
        const bare = !words.length && !redirs.length && !tok.quoted && tok.parts.length === 1 && tok.parts[0].k === 'lit' ? tok.parts[0].v : null;
        if (bare && KEYWORDS.has(bare)) {
          if (bare === '{') openGroup('{');
          else if (bare === '}') closeGroup(['{']);
          else if (bare === 'if') openGroup('if');
          else if (bare === 'while' || bare === 'until') openGroup('loop');
          else if (bare === 'then' || bare === 'else' || bare === 'elif' || bare === 'do') branch();
          else if (bare === 'fi') closeGroup(['if']);
          else if (bare === 'done') closeGroup(['loop']);
          else if (bare === 'esac') closeGroup(['case']);
          else if (bare === 'for' || bare === 'select') {
            openGroup('loop');
            const name = tokens[i + 1];
            if (name && name.t === 'word') { forIn = name; i++; }
          } else if (bare === 'case') {
            openGroup('case');
            while (i + 1 < tokens.length && tokens[i + 1].t === 'word') i++;
            // `case $x in a) …`: the pattern sits after `in` and ends at the parenthesis.
          } else if (bare === 'function' && tokens[i + 1] && tokens[i + 1].t === 'word') i++;
          continue;
        }
        words.push(tok);
        continue;
      }
      if (tok.t === 'redir') {
        const target = tokens[i + 1] && tokens[i + 1].t === 'word' ? tokens[++i] : null;
        redirs.push({ op: tok.op, fd: tok.fd, target });
        continue;
      }

      const op = tok.v;
      if (op === '|' || op === '|&') { flush(true); continue; }
      if (op === '(') {
        const next = tokens[i + 1];
        // `name()` defines a function. Its body is read where it stands.
        if (words.length === 1 && next && next.t === 'op' && next.v === ')') { words = []; i++; continue; }
        // PowerShell: `$client.DownloadFile('https://…', 'x.ps1')`.
        const method = words.length && this.literal(words[words.length - 1]);
        if (method && /\.DownloadFile(Async)?$/i.test(method) && next && next.t === 'word') {
          words = [];
          this.downloadFile(tokens, i + 1, list || top());
          while (i + 1 < tokens.length && !(tokens[i + 1].t === 'op' && tokens[i + 1].v === ')')) i++;
          i++;
          continue;
        }
        if (words.length) flush(false);
        openGroup('(');
        continue;
      }
      if (op === ')') {
        const inCase = groups.length && groups[groups.length - 1].type === 'case';
        if (inCase) { words = []; redirs = []; branch(); continue; }
        flush(false);
        closeGroup(['(']);
        continue;
      }
      if (op === '&&' || op === '||') {
        // Created before the first command is run, so the files that command writes belong to the list
        // and a later member of it can clear them.
        if (!list) list = child(top());
        flush(false);
        join = op;
        continue;
      }
      flush(false);
      // A line ending in && continues on the next one.
      if (op === '\n' && join && i > 0 && tokens[i - 1].t === 'op' && (tokens[i - 1].v === '&&' || tokens[i - 1].v === '||' || tokens[i - 1].v === '\n')) continue;
      list = null; join = null;
    }
    flush(false);
    while (groups.length) { const g = groups.pop(); if (g.saved) this.flow.leave(g.saved); }
    return printed;
  }

  literal(word) { return word.parts.map((x) => (x.k === 'lit' ? x.v : 'x')).join(''); }

  downloadFile(tokens, from, ctx) {
    const args = [];
    for (let i = from; i < tokens.length && tokens[i].t === 'word'; i++) args.push(this.value(tokens[i]).v);
    const joined = args.join(' ').split(',');
    if (joined.length < 2) return;
    this.write([joined[joined.length - 1].trim()], { kind: 'fetch' }, { write: ctx });
  }

  // ---------------------------------------------------------------- files

  readings(x) {
    if (x === undefined || x === null) return [];
    const list = typeof x === 'string' ? [x] : [x.v, x.p];
    return list.filter((s) => s !== null && s !== undefined && s !== '').map((s) => this.flow.resolve(s));
  }

  write(targets, taint, ctx) {
    const flow = this.flow;
    for (const t of targets) {
      const shown = typeof t === 'string' ? t : t.v;
      if (!shown || /^\/dev\//.test(shown) || shown === '-') continue;
      const order = ++flow.order;
      for (const key of new Set(this.readings(t))) {
        if (!flow.files.has(key) && flow.files.size >= MAX_FILES) {
          flow.skip('too-many-files', `more than ${MAX_FILES} downloaded files; the ones after that were not followed`);
          return;
        }
        flow.files.set(key, { kind: taint.kind, label: this.show(shown), name: shown.split(NUL).length > 1 ? '' : flow.baseName(shown), ctx: ctx.write, clearedIn: [], order });
      }
    }
  }

  // The file now holds something else, or is gone.
  clear(targets, ctx) {
    if (!ctx.clear) return;
    for (const t of targets) {
      for (const key of this.readings(t)) {
        const f = this.flow.files.get(key);
        if (!f) continue;
        if (contains(ctx.clear, f.ctx)) this.flow.files.delete(key);
        else if (f.clearedIn.length < 20) f.clearedIn.push(ctx.clear);
      }
    }
  }

  // The file a word names, when that file is a download.
  tainted(x, ctx) {
    if (!this.flow.files.size) return null;
    for (const key of this.readings(x)) {
      const f = this.flow.files.get(key);
      if (f && !f.clearedIn.some((c) => contains(c, ctx.write))) return f;
    }
    return null;
  }

  // A word that is, whole, the output of a download: `"$(curl …)"`, or a variable holding it.
  outputOf(x) {
    const m = ONE_MARK.exec(String(x && x.v).trim());
    return m ? this.flow.markTaint.get(m[1]) || null : null;
  }

  show(s) {
    return show(String(s).slice(0, 2000).split(NUL).map((part, i) => (i % 2 ? '…' : part)).join(''), 60);
  }

  report(taint, how) {
    const flow = this.flow;
    if (!taint || !taint.label || flow.findings.length >= MAX_FINDINGS) return;
    const key = `${taint.label}${taint.order || ''}`;
    if (flow.reported.has(key)) return;
    flow.reported.add(key);
    const verb = taint.kind === 'decode' ? 'decodes something into' : 'downloads';
    const checked = flow.verified >= (taint.order || Infinity)
      ? ' A checksum or signature check appears in between, which only helps if the expected value came from somewhere other than the same download.'
      : '';
    flow.findings.push({
      id: 'cmd-download-then-run',
      severity: 'medium',
      message: `This ${verb} \`${taint.label}\` and a later part of the same command runs it (\`${this.show(how)}\`). Whatever arrived in that file gets executed, and nothing here has read it.${checked}`,
      raw: this.show(how),
    });
  }

  // ---------------------------------------------------------------- one command

  command(words, redirs, stdin, ctx, forIn) {
    const flow = this.flow;
    const how = words.length ? words.slice(0, 12).map((w) => this.source(w)).join(' ') : '';
    const vals = [];
    for (const w of words) vals.push(this.value(w, stdin));

    // `for f in a.sh b.sh`: the same unknown for the whole body.
    if (forIn) {
      const name = this.literal(forIn);
      const items = vals.slice(1);
      if (/^[A-Za-z_]\w*$/.test(name)) flow.assign(name, items.length === 1 && !/[*?[{]/.test(items[0].v) ? items[0].v : flow.unknown());
      return null;
    }

    // Standard input replaced by a file, a here-string or a process substitution.
    let input = stdin;
    for (const r of redirs) {
      if (r.op[0] !== '<' || r.fd !== '0') continue;
      if (r.op === '<<' || r.op === '<<-') { input = null; continue; }
      if (!r.target) continue;
      const x = this.value(r.target);
      input = r.op === '<<<' ? this.outputOf(x) : this.tainted(x, ctx) || this.outputOf(x);
    }

    // Assignments on their own set variables. In front of a command they are that command's business.
    let first = 0;
    const assignment = (w) => {
      const p = w.parts[0];
      const m = p && p.k === 'lit' ? /^([A-Za-z_]\w*)(\+?)=/.exec(p.v) : null;
      return m;
    };
    while (first < words.length && assignment(words[first])) first++;
    const declares = first < words.length && DECLARE.has(vals[first].v);
    if (first === words.length || declares) {
      for (let i = declares ? first + 1 : 0; i < words.length; i++) {
        const m = assignment(words[i]);
        if (!m) continue;
        const value = vals[i].v.slice(m[0].length);
        flow.assign(m[1], m[2] ? flow.unknown() : value);
        const held = this.outputOf({ v: value });
        if (held && !held.label) flow.markTaint.set(ONE_MARK.exec(value.trim())[1], { ...held, label: `$${show(m[1], 60)}`, order: ++flow.order });
      }
      return this.redirect(redirs, null, ctx);
    }
    // PowerShell writes `$x = …` with spaces.
    if (vals.length > 1 && vals[1].v === '=' && words[0].parts.length === 1 && words[0].parts[0].k === 'var') {
      flow.assign(words[0].parts[0].name, vals.length === 3 ? vals[2].v : flow.unknown());
      return null;
    }

    const texts = vals.map((x) => x.v);
    const start = commandStart(texts);
    // `su -c "…"` and `script -c "…"` carry the command as an argument.
    const carrier = texts.slice(0, start).some((t) => /^(su|script|runuser)$/.test(t));
    if (carrier) {
      const at = texts.findIndex((t) => t === '-c' || t === '--command' || t === '-qc');
      if (at !== -1 && vals[at + 1]) return this.program(vals[at + 1], ctx, how);
    }
    let argv = vals.slice(start);
    // `echo x.sh | xargs bash`: the words that were printed are the arguments.
    if (this.piped && texts.slice(0, start).some((t) => binaryNames(t)[0] === 'xargs')) {
      const slot = argv.findIndex((x) => x.v === '{}');
      if (slot === -1) argv.push(...this.piped); else argv.splice(slot, 1, ...this.piped);
    }
    if (impliedShell(texts)) { this.report(input, how); return this.redirect(redirs, null, ctx); }
    if (!argv.length) return this.redirect(redirs, null, ctx);

    // `poetry run python x.py`, `npx tsx x.ts`: the command is further along.
    for (let guard = 0; guard < 4; guard++) {
      const n = binaryNames(argv[0].v)[0];
      const skipTo = Object.prototype.hasOwnProperty.call(RUN_WRAPPERS, n) ? RUN_WRAPPERS[n]
        : n === 'uv' && argv[1] && argv[1].v === 'run' ? this.afterFlags(argv, 2, SCRIPT_VALUE_FLAGS.uv)
          : (n === 'conda' || n === 'mamba' || n === 'micromamba') && argv[1] && argv[1].v === 'run' ? this.afterFlags(argv, 2, ['-n', '--name', '-p', '--prefix']) : 0;
      if (!skipTo || skipTo >= argv.length || (skipTo === 2 && argv[1].v !== 'run')) break;
      const at = this.afterFlags(argv, skipTo, []);
      if (at >= argv.length) break;
      if (n === 'uv' && this.tainted(argv[at], ctx)) { this.report(this.tainted(argv[at], ctx), how); break; }
      argv = argv.slice(at);
    }

    const names = binaryNames(argv[0].v);
    const name = names[0] || '';
    const args = argv.slice(1).map((x) => x.v);

    this.execution(argv, names, input, ctx, how);

    let out = null;
    if (name === 'cd' || name === 'set-location' || name === 'pushd' || name === 'sl' || name === 'chdir') this.changeFolder(name, args);
    else if (name === 'popd') { if (flow.dirStack.length) flow.cwd = flow.dirStack.pop(); }
    else if (name === 'read' || name === 'mapfile' || name === 'readarray' || name === 'unset') {
      for (const a of args) if (/^[A-Za-z_]\w*$/.test(a)) flow.assign(a, flow.unknown());
    } else out = this.effects(name, argv, args, input, ctx);

    if (isVerification(name, args)) flow.verified = flow.order;
    return this.redirect(redirs, out, ctx);
  }

  source(word) {
    return word.parts.map((p) => (p.k === 'lit' || p.k === 'esc' ? p.v : p.k === 'var' ? `$${p.name}` : p.k === 'brace' ? `\${${p.text.slice(0, 40)}}` : p.k === 'sub' ? `$(${p.text.slice(0, 40)})` : p.k === 'proc' ? `${p.dir}(${p.text.slice(0, 40)})` : '…')).join('').slice(0, 80);
  }

  afterFlags(argv, from, values) {
    let i = from;
    while (i < argv.length && argv[i].v[0] === '-') i += values.includes(argv[i].v) ? 2 : 1;
    return i;
  }

  changeFolder(name, args) {
    const flow = this.flow;
    const to = args.filter((a) => a === '-' || a[0] !== '-')[0];
    const was = flow.cwd;
    if (name === 'pushd' && flow.dirStack.length < MAX_GROUPS) flow.dirStack.push(was);
    if (to === '-') flow.cwd = flow.oldCwd;
    else if (to === undefined) flow.cwd = flow.home;
    // A folder path too long to exist is not worth carrying; it would grow with every cd.
    else { const next = flow.resolve(to); flow.cwd = next.length > 4096 ? flow.unknown() : next; }
    flow.oldCwd = was;
  }

  redirect(redirs, out, ctx) {
    let printed = out;
    for (const r of redirs) {
      if (r.op[0] === '<' || !r.target) continue;
      const both = r.op[0] === '&';
      if (!both && r.fd !== '1') continue;
      if (r.op === '>&' && /^\d$|^-$/.test(this.literal(r.target))) continue;
      const x = this.value(r.target, out);
      if (out) this.write([x], out, ctx);
      else if (!r.op.includes('>>')) this.clear([x], ctx);
      printed = /^\/dev\/(stdout|fd\/1|tty)$/.test(x.v) ? out : null;
    }
    return printed;
  }

  // Program text handed over as an argument. Its commands act on the same files.
  program(x, ctx, how) {
    const whole = this.outputOf(x);
    if (whole) { this.report(whole, how); return null; }
    if (!this.flow.files.size && !/[;&|\n<>]/.test(x.v)) return null;
    const saved = this.ctx;
    this.ctx = child(ctx.write);
    try { return this.nested(x.v, null); } finally { this.ctx = saved; }
  }

  execution(argv, names, input, ctx, how) {
    const flow = this.flow;
    const head = argv[0];
    if (!flow.files.size && !flow.markTaint.size && !names.some((n) => isInterpreter(n) || EVAL_BUILTINS.has(n) || n === 'cmd')) return;

    // Running the file itself. A bare name is never looked up in the current folder, only in PATH.
    if (/[\\/]/.test(head.v) || head.p !== null || head.v.includes(NUL)) {
      // Windows finds x.exe when asked for ./x.
      const f = this.tainted(head, ctx) || (/\.\w+$/.test(head.v) ? null : this.tainted(`${head.v}.exe`, ctx));
      if (f && (/[\\/]/.test(head.v) || head.p !== null || head.v[0] === NUL)) { this.report(f, how); return; }
    } else if (flow.files.size) {
      for (const dir of [...flow.pathDirs, ...BIN_DIRS]) {
        const f = this.tainted(`${dir}/${head.v}`, ctx);
        if (f) { this.report(f, how); return; }
      }
    }

    if (names.some((n) => n === 'source' || n === '.')) {
      // `source x.sh` does look in the current folder.
      const at = this.afterFlags(argv, 1, []);
      if (argv[at]) this.report(this.tainted(argv[at], ctx) || this.stored(argv[at]), how);
      return;
    }
    if (names.some((n) => n === 'eval' || n === 'iex' || n === 'invoke-expression')) {
      for (const x of argv.slice(1)) this.report(this.stored(x), how);
      if (input) this.report(input, how);
      if (argv.length > 1) this.program({ v: argv.slice(1).map((x) => x.v).join(' ') }, ctx, how);
      return;
    }

    const run = programOf(argv.map((x) => x.v));
    if (!run) {
      if (input && names.some(isInterpreter)) this.report(input, how);
      return;
    }
    for (const i of [...run.also, ...run.maybe]) this.report(this.tainted(argv[i], ctx), how);
    if (run.mode === 'stdin') { this.report(input, how); return; }
    // An unknown flag may have taken the only word there was, leaving standard input as the program.
    if (!run.sure) this.report(input, how);
    const x = run.index === undefined ? null : argv[run.index];
    if (!x) return;
    if (run.mode === 'file') {
      if (/^\/dev\/(stdin|fd\/0)$|^\/proc\/self\/fd\/0$/.test(x.v)) { this.report(input, how); return; }
      if (names.some((n) => family(n) === 'opener') && !RUNNABLE.test(x.v)) return;
      this.report(this.tainted(x, ctx) || this.stored(x), how);
      if (names.some((n) => family(n) === 'powershell')) this.program({ v: argv.slice(run.index).map((a) => a.v).join(' ') }, ctx, how);
    } else if (run.mode === 'module') {
      if (/^[\w.]+$/.test(x.v)) this.report(this.tainted(`${x.v.replace(/\./g, '/')}.py`, ctx), how);
    } else if (run.mode === 'program') {
      // cmd.exe, unlike a Unix shell, does look for a bare name in the current folder.
      if (names.some((n) => family(n) === 'cmd')) this.report(this.tainted(x, ctx), how);
      const shellLike = names.some((n) => ['shell', 'powershell', 'cmd'].includes(family(n)));
      if (shellLike) this.program(run.rest ? { v: argv.slice(run.index).map((a) => a.v).join(' ') } : x, ctx, how);
      else if (this.stored(x)) this.report(this.stored(x), how);
      else if (flow.files.size) {
        for (const f of flow.files.values()) if (programRuns(x.v, f.name)) this.report(f, how);
      }
    }
  }

  // The output of a download that went through a variable or a file. A download handed straight to the
  // interpreter (`bash <(curl …)`) has no label and is left to the pipeline rules, which report it.
  stored(x) {
    const t = this.outputOf(x);
    return t && t.label ? t : null;
  }

  // What a command writes and prints.
  effects(name, argv, args, input, ctx) {
    const sub = args[0];
    const fetched = fetchOutputs(name, sub, args, this.flow);
    if (fetched) {
      this.write(fetched.files, { kind: 'fetch' }, ctx);
      return fetched.stdout ? { kind: 'fetch' } : null;
    }

    const plain = () => argv.slice(1).filter((x) => x.v[0] !== '-' || x.v === '-');

    if (name === 'tee' || name === 'sponge' || name === 'tee-object' || name === 'out-file' || name === 'set-content' || name === 'add-content' || name === 'sc') {
      const files = plain();
      if (input) this.write(files, input, ctx);
      else if (!args.some((a) => /^-[a-z]*a[a-z]*$|^--append$/i.test(a)) && name !== 'add-content') this.clear(files, ctx);
      return name.startsWith('tee') ? input : null;
    }
    if (name === 'rm' || name === 'del' || name === 'unlink' || name === 'shred' || name === 'remove-item' || name === 'ri' || name === 'erase') {
      const files = plain();
      this.clear(files, ctx);
      this.under(files, (key) => this.clear([key], ctx));
      return null;
    }
    if (['cp', 'mv', 'install', 'ln', 'copy-item', 'move-item', 'copy', 'move', 'cpi', 'mi', 'ren', 'rename-item', 'rsync', 'scp', 'ditto'].includes(name)) {
      this.copy(name, argv, args, ctx);
      return null;
    }
    if (name === 'dd') {
      const from = args.find((a) => a.startsWith('if='));
      const to = args.find((a) => a.startsWith('of='));
      const source = from ? this.tainted(from.slice(3), ctx) : input;
      if (!to) return source;
      if (source) this.write([to.slice(3)], source, ctx); else this.clear([to.slice(3)], ctx);
      return null;
    }
    if (name === 'echo' || name === 'printf' || name === 'write-output') {
      // Only when the download is the whole of what is printed. `echo "V=$V" > env.sh` with a version
      // number looked up from an API is not a downloaded script.
      const said = argv.slice(1).filter((x) => x.v[0] !== '-' && !/^%s(\\n)?$/.test(x.v));
      this.said = said.slice(0, 50);
      return said.length === 1 ? this.outputOf(said[0]) : null;
    }

    // Everything else that reads a download and prints passes it on.
    let source = input;
    if (!source && this.flow.files.size && READERS.has(name)) {
      for (const x of argv.slice(1)) { source = this.tainted(x, ctx); if (source) break; }
    }
    if (isDecoderCall([name, ...args])) {
      const files = decodeOutputs(name, args);
      const kind = source || { kind: 'decode' };
      if (files.length) { this.write(files, kind, ctx); return null; }
      return kind;
    }
    if (name === 'certutil' && args.some((a) => /^[-/]decode(hex)?$/i.test(a))) {
      this.write(args.slice(-1), { kind: 'decode' }, ctx);
      return null;
    }
    return source;
  }

  // Files that sit inside a folder being moved or removed.
  under(folders, each) {
    if (!this.flow.files.size) return;
    for (const folder of folders) {
      for (const dir of new Set(this.readings(folder))) {
        this.flow.spend(this.flow.files.size);
        for (const key of [...this.flow.files.keys()]) if (key.startsWith(`${dir}/`)) each(key, dir);
      }
    }
  }

  copy(name, argv, args, ctx) {
    const flow = this.flow;
    let into = null;
    const files = [];
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i].v;
      if (a === '-t' || a === '--target-directory' || /^-dest(ination)?$/i.test(a)) { into = argv[++i]; continue; }
      if (a.startsWith('--target-directory=')) { into = { v: a.slice(19), p: null }; continue; }
      if (/^-(path|literalpath|newname)$/i.test(a)) continue;
      if (name === 'install' && /^-[mogS]$/.test(a)) { i++; continue; }
      if (a[0] === '-' && a.length > 1) continue;
      files.push(argv[i]);
    }
    if (!into) {
      // `ln -s /opt/x/tool` with one name links it here.
      if (files.length < 2) { if (name !== 'ln' || !files.length) return; into = { v: '.', p: null }; } else into = files.pop();
    }
    const moves = name === 'mv' || name === 'move-item' || name === 'move' || name === 'mi' || name === 'ren' || name === 'rename-item';
    for (const f of files) {
      const t = this.tainted(f, ctx);
      const base = flow.baseName(f.v);
      const spots = [into.v, `${into.v}/${base}`];
      if (into.p !== null && into.p !== undefined) spots.push(into.p, `${into.p}/${base}`);
      // `into` may be a folder or the new name. The file is at one of the two, and the other does not
      // exist, so following both cannot match the wrong thing.
      if (t) {
        this.write(spots, t, ctx);
        if (moves) this.clear([f], ctx);
      } else {
        this.clear(spots, ctx);
        this.under([f], (key, dir) => {
          const inner = flow.files.get(key);
          if (!inner) return;
          this.write([`${into.v}${key.slice(dir.length)}`, `${into.v}/${base}${key.slice(dir.length)}`], inner, ctx);
          if (moves) this.clear([key], ctx);
        });
      }
    }
  }
}

function trackDownloads(text) {
  const flow = new Flow();
  const clean = String(text || '').split(NUL).join('');
  try {
    new Walker(flow).run(clean, null);
  } catch (err) {
    if (!(err instanceof OutOfWork)) throw err;
    flow.skip('too-much-work', 'the command names more files and folders than this check will follow, so the rest of it was not checked for a download that is run later');
  }
  return { risky: flow.findings, unchecked: [...flow.unchecked.values()] };
}

// ---------------------------------------------------------------- could a file have been written?

// Commands that leave no file behind that a later `source` could pick up. A list of what is harmless
// rather than of what writes: anything missing from it only costs a warning that used to be there anyway.
const WRITES_NOTHING = new Set([
  '[', '[[', 'test', 'echo', 'printf', 'cd', 'pushd', 'popd', 'export', 'set', 'unset', 'shopt', 'setopt', 'local', 'declare', 'typeset', 'readonly', 'read',
  'trap', 'true', 'false', ':', 'pwd', 'ls', 'cat', 'grep', 'head', 'tail', 'wc', 'which', 'type', 'command', 'uname', 'id', 'whoami', 'date', 'dirname', 'basename',
  'realpath', 'readlink', 'mkdir', 'chmod', 'sleep', 'exit', 'return', 'umask', 'alias', 'hash', 'cut', 'tr', 'source', '.', 'nvm', 'node', 'fi', 'done', 'esac', 'virtualenv',
]);
function mayWriteFiles(text, depth = 0) {
  if (depth > 4) return true;
  const tokens = lex(text);
  let words = [];
  const writes = () => {
    if (!words.length) return false;
    const texts = words.map(written);
    const argv = texts.slice(commandStart(texts));
    words = [];
    if (!argv.length) return false;
    const name = binaryNames(argv[0])[0];
    // `bash -c '…'` writes what its program writes.
    const run = isShell(name) ? programOf(argv) : null;
    if (run && run.mode === 'program') return mayWriteFiles(argv[run.index], depth + 1);
    if (WRITES_NOTHING.has(name) || KEYWORDS.has(argv[0])) return name === 'node' && argv.length > 1 && !/^(-v|--version)$/.test(argv[1]);
    // Creating a virtual environment writes activate scripts, but python itself writes them.
    return !((/^python[\d.]*$/.test(name) && argv[1] === '-m' && /^(venv|virtualenv)$/.test(argv[2] || '')) || (name === 'uv' && argv.includes('venv')));
  };
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok.t === 'op') { if (writes()) return true; continue; }
    if (tok.t === 'redir') {
      const target = tokens[i + 1] && tokens[i + 1].t === 'word' ? written(tokens[++i]) : '';
      if (tok.op.includes('>') && !/^\/dev\/(null|stderr|stdout|tty)$|^\d$|^-$/.test(target)) return true;
      continue;
    }
    for (const p of tok.parts) if ((p.k === 'sub' || p.k === 'proc') && mayWriteFiles(p.text, depth + 1)) return true;
    words.push(tok);
  }
  return writes();
}

module.exports = { trackDownloads, programOf, lex, wordsOf, mayWriteFiles };
