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
//   assigned again, so `T=$(mktemp); curl -o "$T" …; bash "$T"` matches. Two separate `$(mktemp)`s do not.
//
// It also reads what is inside: heredocs and quoted programs handed to a shell, functions with their
// arguments, archives (everything in a folder made for one, and in a shared folder what is named after it),
// and commands in a container or over ssh, which have files of their own. PowerShell is read by the same
// tracker, from powershell.js and powershellflow.js.
//
// One call to trackDownloads is one command. A caller that wants to connect a download to a run in a later
// command asks for `state` and passes it back. The engine stores nothing itself; the Claude Code plugin keeps
// that state for one session (hooks/lib/session.mjs).
//
// Known limits, recorded as misses in corpus/index.js and in the MISSED lists of the tests:
//   A repository that is cloned and run is not reported, nor is a package manager's own install.
//   An archive unpacked beside other files counts only when the path that runs shares a name with it.
//   A script of your own that downloads and runs something is not opened. It is a file, not part of the command.
//   A name set outside the command, such as a CI variable holding the program's path, is unknown here.
//   A temporary name that changes every time cannot be connected across two calls.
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
const { readHeredocs, stripComments, expandIfs, BODY_MARK } = require('./shelltext');
const { unpacking, containerCall } = require('./shellunpack');
const { inlineProgram } = require('./scriptflow');

// Bounds on the work, not on what is suspicious. Hitting one is reported as unchecked.
const MAX_NESTING = 8;        // $( … ), sh -c "…" inside each other
const MAX_GROUPS = 200;       // ( … ), { … }, if, for, while, case inside each other
const MAX_FILES = 500;        // files being followed at once
const MAX_EXPANSION = 2000000; // characters produced by substituting variables, over the whole command
const MAX_WORK = 1000000;     // path lookups, weighted by length, over the whole command
const MAX_FINDINGS = 10;
const MAX_TREES = 100;        // unpacked archives being followed at once
const MAX_CHOICES = 20;       // values a loop variable is tried with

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

// Folders that many unrelated things share. An archive unpacked into one of them does not own what is there.
const SHARED = new Set(['', '/', '/tmp', '/var/tmp', '/usr', '/usr/local', '/opt', '/etc', '/home', '/root', '/app', '/src', '/work', '/workspace', '/usr/local/src', '/usr/src', '/usr/share', '/usr/local/lib', '/usr/lib', '/c', '/d']);

// Folders a project fills with files of its own.
const PROJECT = new Set('assets build dist docs data fixtures out public resources scripts src static target test tests www'.split(' '));

// The words in a name that could say which archive a file came from. Version numbers, platforms and words every
// download has in it do not.
const GENERIC = new Set(('releases release download downloads latest main master archive refs heads tags raw blob dist bin lib src file files get com org net www io github githubusercontent '
  + 'http https linux darwin macos osx mac windows win win32 win64 x64 x86 i386 amd64 arm64 aarch64 armv7 gnu musl gnueabihf unknown apple pc msvc static portable tar gz tgz zip xz bz2 zst '
  + 'sh install installer setup script scripts test tests tmp temp run build data assets package packages project repo app tool tools stable nightly full bundle code docs config').split(' '));
const wordsIn = (text) => String(text).toLowerCase().split(/[^a-z0-9]+/).filter((w) => w && !GENERIC.has(w) && !/^v?\d+$/.test(w));
// `dist-1.2.tgz` usually unpacks into `dist-1.2`, however ordinary the word.
const stemOf = (name) => name.toLowerCase().split(/[\\/]/).pop().replace(/(\.(tar|t[gxb]z2?|tzst|zip|7z|rar|gz|xz|bz2|zst))+$/, '');
function archiveWords(args) {
  const out = [];
  for (const a of args.slice(0, 200)) {
    if (/:\/\//.test(a)) out.push(...wordsIn(a.replace(/^[a-z][\w+.-]*:\/\/[^/]*/i, '').replace(/[?#].*$/s, '').split('/').slice(-6).join('/').slice(0, 400)), ...(/\.(tar|t[gxb]z|zip|7z|rar)\b/i.test(a) ? [stemOf(a.replace(/[?#].*$/s, '')).slice(0, 80)] : []));
  }
  return [...new Set(out)].slice(0, 30);
}

const ROOT = String.fromCharCode(2);   // starts the name of a container's or another machine's own files

class Flow {
  constructor(options = {}) {
    this.vars = new Map();       // name -> value string
    this.undo = [];              // so leaving a subshell can put variables back without copying them all
    this.marks = new Map();      // what a mark stands for -> its number
    this.fresh = 0;
    this.markTaint = new Map();  // mark number -> taint, when the unknown is the output of a download
    this.choices = new Map();    // mark number -> the values a loop gives it
    this.blocks = new Map();     // mark number -> PowerShell text, when the unknown is a script block
    this.tables = new Map();     // PowerShell hash tables, for splatting
    this.functions = new Map();
    this.files = new Map();      // path -> { kind, label, ctx, clearedIn, order }
    this.trees = [];             // unpacked archives: { dir, loose, words, label, order, ctx, clearedIn, clean }
    this.images = [];            // container images loaded from a downloaded file
    this.containers = new Map(); // name -> the folders mounted in it
    this.bodies = [];            // heredoc bodies, by the number in their mark
    this.root = '';
    this.mounts = [];
    this.fold = !!options.windows;
    this.temp = null;
    this.pathDirs = [];
    this.expansion = 0;
    this.work = 0;
    this.looked = 0;
    this.deadline = options.deadline || Infinity;
    this.findings = [];
    this.unchecked = new Map();
    this.reported = new Set();
    this.verified = 0;           // how many downloads had been seen when a checksum was last verified
    this.order = 0;
    this.base = child(null);
    this.home = this.mark('var:HOME:');
    this.cwd = this.mark('cwd');
    if (options.home) this.home = this.resolve(options.home);
    if (options.cwd) this.cwd = this.resolve(options.cwd);
    if (options.temp) this.temp = this.resolve(options.temp);
    this.start = this.cwd;
    this.dirStack = [];
    this.oldCwd = this.cwd;
    this.vars.set('HOME', this.home);
    this.vars.set('0', 'bash');
  }

  mark(what) {
    if (!this.marks.has(what)) this.marks.set(what, this.marks.size + 1);
    return `${NUL}${this.marks.get(what)}${NUL}`;
  }

  unknown() { return this.mark(`fresh:${++this.fresh}`); }

  // The number of a value that is one unknown and nothing else, or null.
  numberOf(value) { const m = ONE_MARK.exec(String(value).trim()); return m ? m[1] : null; }

  // Every path that is looked at and every text that is read again is paid for here, so no arrangement of
  // commands can make this slow. The clock is the second limit, for a machine slower than the prices assume.
  spend(units) {
    this.work += units;
    if (this.work > MAX_WORK) throw new OutOfWork();
    if (this.work - this.looked > 2000) {
      this.looked = this.work;
      if (Date.now() > this.deadline) throw new OutOfWork();
    }
  }

  // Reading a program costs far more per character than looking at a path.
  spendText(length) { this.spend(20 + length * 2); }

  skip(id, reason) { if (!this.unchecked.has(id)) this.unchecked.set(id, { id, reason }); }

  assign(name, value) {
    this.undo.push([name, this.vars.get(name)]);
    this.vars.set(name, value);
    if (name === 'PATH' || name === 'env:path') {
      this.pathDirs = value.split(name === 'PATH' ? ':' : ';').slice(0, 20).filter((d) => d && d !== this.mark('var:PATH:') && d !== this.mark('var:env:path:')).map((d) => this.resolve(d));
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
    if (v === undefined) {
      // One folder under several names, and one shell can name it for another.
      if (/^(env:)?(temp|tmp)$/i.test(name)) return '/tmp';
      if (/^(env:home|env:userprofile|USERPROFILE)$/.test(name)) return this.home;
      return this.mark(`var:${name}:`);
    }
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
    // Git Bash writes C:/tmp as /c/tmp, and WSL as /mnt/c/tmp. They are the same folder.
    s = s.replace(/^(?:\/mnt\/([a-z])|([A-Za-z]):)(?=\/|$)/, (m, w, d) => `/${(w || d).toLowerCase()}`);
    // The home and current folders are finished paths. Only one written out in full is inside the container.
    if (s === '~' || s.startsWith('~/')) s = this.home + s.slice(1);
    else if (!/^(\/|[A-Za-z]:)/.test(s) && s[0] !== NUL) s = `${this.cwd}/${s}`;
    else if (this.root && s[0] === '/') s = this.root + s;
    const parts = [];
    for (const seg of s.split('/')) {
      if (seg === '' || seg === '.') continue;
      const last = parts[parts.length - 1];
      if (seg === '..' && last !== undefined && last !== '..' && !last.includes(NUL)) { parts.pop(); continue; }
      parts.push(seg);
    }
    let out = (s[0] === '/' ? '/' : '') + parts.join('/');
    // On macOS these are the same folders under two names.
    if (!this.root) out = out.replace(/^\/private(?=\/(tmp|var|etc)(\/|$))/, '');
    if (this.root && out.startsWith(`${this.root}/`)) {
      const inside = out.slice(this.root.length);
      let best = null;
      for (const m of this.mounts) if ((inside === m[1] || inside.startsWith(`${m[1]}/`)) && (!best || m[1].length > best[1].length)) best = m;
      if (best) out = best[0] + inside.slice(best[1].length);
    }
    if (this.fold || /^\/[a-z](\/|$)/.test(out)) out = out.toLowerCase();
    if (this.temp && (out === this.temp || out.startsWith(`${this.temp}/`))) out = `/tmp${out.slice(this.temp.length)}`;
    return out;
  }

  // Whether other things live in this folder too.
  shared(dir) {
    const at = this.root && dir.startsWith(this.root) ? dir.slice(this.root.length) : dir;
    if (SHARED.has(at) || dir === this.home || dir === this.start || this.start.startsWith(`${dir}/`)) return true;
    return /\/(bin|sbin|downloads|desktop|documents|\.local|program files( \(x86\))?)$/i.test(at);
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
// Windows programs whose argument is a file with code in it, or an installer.
const LOADERS = new Set(['msiexec', 'rundll32', 'regsvr32', 'mshta', 'cscript', 'wscript', 'installutil', 'regasm', 'regsvcs']);
const OPENERS = new Set(['start', 'start-process', 'saps', 'invoke-item', 'ii']);
const RUNNABLE = /\.(exe|msi|msix|bat|cmd|com|scr|ps1|psm1|vbs|vbe|js|jse|wsf|hta|jar|sh|py|pyw|lnk|cpl|reg|appx)$|(^|[\\/])[^.\\/]+$/i;

function family(name) {
  const n = name.replace(/[\d.]+$/, '');
  if (isShell(n)) return 'shell';
  if (n === 'pwsh' || n === 'powershell') return 'powershell';
  if (['python', 'node', 'perl', 'ruby', 'php', 'deno', 'bun', 'java', 'uv', 'go', 'make', 'cmd'].includes(n)) return n;
  if (n === 'gmake' || n === 'nmake') return 'make';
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
      if (/^-e(c|nc|nco\w*)?$/i.test(t)) return next ? answer('encoded', { index: i + 1 }) : answer('none');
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
    if (o.has('I') || o.has('--head')) return { files: [], stdout: false }; // headers, not the file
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
      if (o.has('--spider')) return { files: [], stdout: false }; // asks whether it is there, and saves nothing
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
  if (name === 'gh' && (sub === 'api' || (sub === 'gist' && args[1] === 'view'))) return { files: [], stdout: true };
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
    // `require('fs').readFileSync('x.js')` reads it. Only a call that is still open can be the one loading it.
    const open = before.replace(/[\w$]*\s*\([^()]*\)/g, ' ').replace(/[\w$]*\s*\([^()]*\)/g, ' ');
    if (LOADS_CODE.test(open) && !DATA_FILE.test(name)) return true;
  }
  return false;
}

class Walker {
  constructor(flow) {
    this.flow = flow;
    this.nesting = 0;
    this.said = null;            // the words an echo just printed, for an xargs after the pipe
    this.piped = null;
    this.names = [];             // the program being run, for reading text it is given
    this.now = null;             // the contexts of the command being read
    this.how = '';
    this.lang = 'sh';
    this.commands = 0;
    this.inherited = false;      // standard input comes from around the command, not from a pipe of its own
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
      } else if (part.k === 'var') put(part.name === '$' ? flow.mark('pid') : part.name === '@' || part.name === '*' ? this.allArgs() : flow.lookup(part.name));
      else if (part.k === 'brace') put(this.braceValue(part.text));
      else if (part.k === 'sub') put(this.substitution(part.text));
      else if (part.k === 'proc') put(this.processSubstitution(part, stdin));
      else put(flow.unknown());
    }
    return { v, p, word };
  }

  wordsOfUrls(args) { return archiveWords(args); }

  allArgs() { return this.args ? this.args.map((x) => x.v).join(' ') : this.flow.mark('var:@:'); }

  braceValue(text) {
    const flow = this.flow;
    if (text === '@' || text === '*') return this.allArgs();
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
    const before = this.commands;
    const out = this.nested(text, null);
    // `$(echo x)` and `$(cat <<EOF …)`, with nothing else in there, are the text itself.
    if (out && out.kind === 'text' && this.commands === before + 1) {
      flow.expansion += out.text.length;
      if (flow.expansion <= MAX_EXPANSION) return out.text.replace(/\n+$/, '');
    }
    return this.markFor(out);
  }

  // An unknown value, remembering what is known about where it came from.
  markFor(taint) {
    const mark = this.flow.unknown();
    if (taint) this.flow.markTaint.set(ONE_MARK.exec(mark)[1], taint);
    return mark;
  }

  processSubstitution(part, stdin) {
    const out = this.nested(part.text, part.dir === '>' ? stdin : null);
    // Unlike `$( … )` this is the name of a file with that output in it.
    return this.markFor(out && part.dir === '<' ? { ...out, file: true } : null);
  }

  // Commands inside a substitution or a quoted program: same files, own variables and folder.
  nested(text, stdin, lang = this.lang) {
    if (this.nesting >= MAX_NESTING) {
      this.flow.skip('nested-too-deep', `commands nested more than ${MAX_NESTING} levels deep were not followed`);
      return null;
    }
    this.flow.spendText(text.length);
    this.nesting++;
    const saved = this.flow.enter();
    const outer = this.keep();
    this.lang = lang;
    try {
      return lang === 'powershell' ? this.runPowerShell(text, stdin) : this.run(text, stdin);
    } finally {
      this.flow.leave(saved);
      Object.assign(this, outer);
      this.nesting--;
    }
  }

  // What belongs to the command being read, and has to be put back after reading another in the middle of it.
  keep() {
    const { ctx, names, now, how, lang, args, inherited, said, piped } = this;
    return { ctx, names, now, how, lang, args, inherited, said, piped };
  }

  // A function runs in the same shell: its variables and folder stay changed, and only $1, $2 … are its own.
  callFunction(fn, argv, input) {
    if (fn.active || this.nesting >= MAX_NESTING) return null;
    fn.called = true;
    fn.active = true;
    this.nesting++;
    this.flow.spendText(fn.body.length);
    const outer = this.keep();
    const was = [];
    for (let i = 1; i <= 9; i++) was.push(this.flow.vars.get(String(i)));
    this.args = argv.slice(1);
    for (let i = 1; i <= 9; i++) this.flow.assign(String(i), argv[i] ? argv[i].v : '');
    this.ctx = child(this.now.write);
    this.lang = fn.lang;
    try {
      return fn.lang === 'powershell' ? this.runPowerShell(fn.body, input) : this.run(fn.body, input);
    } finally {
      for (let i = 1; i <= 9; i++) if (was[i - 1] === undefined) this.flow.vars.delete(String(i)); else this.flow.assign(String(i), was[i - 1]);
      Object.assign(this, outer);
      this.nesting--;
      fn.active = false;
    }
  }

  // Two outputs, one after the other. A download anywhere in it makes the whole thing one.
  static both(a, b) {
    if (!a || !b) return a || b;
    if (a.kind === 'text' && b.kind === 'text') return a.text.length + b.text.length > MAX_EXPANSION ? a : { kind: 'text', text: a.text + b.text };
    return a.kind === 'text' ? b : a;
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
    let testEnds = 0;           // the index of the `]]` that closes a `[[`
    let after = null;           // what a group that just closed printed
    const defined = [];
    const around = () => { for (let g = groups.length - 1; g >= 0; g--) if (groups[g].input) return groups[g].input; return stdin || null; };
    const say = (out) => {
      if (!out) return;
      const g = groups[groups.length - 1];
      if (g) g.printed = Walker.both(g.printed, out); else printed = Walker.both(printed, out);
    };
    const openGroup = (type) => {
      if (groups.length >= MAX_GROUPS) { this.flow.skip('grouped-too-deep', `groups nested more than ${MAX_GROUPS} levels deep were not followed`); return false; }
      const parent = list && join ? list : top();
      groups.push({ type, parent, ctx: type === '(' || type === '{' ? parent : child(parent), saved: type === '(' ? this.flow.enter() : null, list, join, input: pipe !== stdin ? pipe : null, printed: null });
      pipe = null;
      list = null; join = null;
      return true;
    };
    const closeGroup = (types) => {
      if (!groups.some((g) => types.includes(g.type))) return;
      for (;;) {
        const g = groups.pop();
        if (g.saved) this.flow.leave(g.saved);
        if (types.includes(g.type)) { list = g.list; join = g.join; after = { out: g.printed }; return; }
        say(g.printed);
      }
    };
    const branch = () => {
      const g = groups[groups.length - 1];
      if (g && g.type !== '(' && g.type !== '{') g.ctx = child(g.parent);
    };

    const flush = (piped) => {
      let out = null;
      if (after && !words.length) {
        // `( … ) > x.sh` and `{ … } | bash`
        const ctx = { clear: join === '||' ? null : join === '&&' ? list : top(), write: list || top() };
        this.now = ctx;
        out = this.redirect(redirs, after.out, ctx);
        if (piped) pipe = out; else { say(out); pipe = null; }
      } else if (words.length || redirs.length) {
        const said = this.said;
        this.said = null;
        this.piped = said;
        const given = pipe || around();
        this.inherited = !pipe || pipe === stdin;
        out = this.command(words, redirs, given, {
          clear: join === '||' ? null : join === '&&' ? list : top(),
          write: list || top(),
        }, forIn);
        this.piped = null;
        if (!piped) this.said = null;
        pipe = piped ? out : null;
        if (!piped) say(out);
      } else if (!piped) pipe = null;
      words = []; redirs = []; forIn = null; after = null;
    };
    // `{` at token `at`: the index of the `}` that closes it, or -1.
    const closing = (at) => {
      let depth = 0;
      for (let k = at; k < tokens.length; k++) {
        const w = tokens[k];
        if (w.t !== 'word' || w.quoted || w.parts.length !== 1 || w.parts[0].k !== 'lit') continue;
        if (w.parts[0].v === '{') depth++;
        else if (w.parts[0].v === '}' && --depth === 0) return k;
      }
      return -1;
    };
    // `while read x; do …; done < file`: what the loop reads is written after it.
    const fedFrom = (at) => {
      let depth = 0;
      for (let k = at; k < tokens.length; k++) {
        const w = tokens[k];
        if (w.t !== 'word' || w.quoted || w.parts.length !== 1) continue;
        if (['while', 'until', 'for', 'select'].includes(w.parts[0].v)) depth++;
        else if (w.parts[0].v === 'done' && --depth === 0) {
          this.flow.spend((k - at) >> 3);
          const r = tokens[k + 1];
          if (r && r.t === 'redir' && r.op[0] === '<' && tokens[k + 2] && tokens[k + 2].t === 'word') {
            const g = groups[groups.length - 1];
            g.input = this.inputFrom({ op: r.op, target: tokens[k + 2] }, { clear: g.ctx, write: g.ctx });
          }
          return;
        }
      }
    };
    // A function's body is read when it is called, with what it is called with. One that never is gets read at
    // the end. Returns the index of its last token, or `at` when this is not a body.
    const define = (name, at) => {
      let k = at + 1;
      while (tokens[k] && tokens[k].t === 'op' && (tokens[k].v === '\n' || tokens[k].v === '(' || tokens[k].v === ')')) k++;
      if (!tokens[k] || tokens[k].t !== 'word' || this.literal(tokens[k]) !== '{') return at;
      const end = closing(k);
      if (end === -1) return at;
      const fn = { body: text.slice(tokens[k].end, tokens[end].start), lang: 'sh', called: false, active: false };
      this.flow.functions.set(name, fn);
      defined.push(fn);
      return end;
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
          else if (bare === 'while' || bare === 'until') { if (openGroup('loop')) fedFrom(i); }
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
          } else if (bare === 'function' && tokens[i + 1] && tokens[i + 1].t === 'word') i = define(this.literal(tokens[i + 1]), i + 1);
          continue;
        }
        if (bare === '[[') {
          for (let k = i + 1; k < tokens.length; k++) {
            if (tokens[k].t === 'op' && (tokens[k].v === ';' || tokens[k].v === '|' || tokens[k].v === '&')) break;
            if (tokens[k].t === 'word' && !tokens[k].quoted && this.literal(tokens[k]) === ']]') { testEnds = k; break; }
          }
        }
        words.push(tok);
        continue;
      }
      if (tok.t === 'redir') {
        if (i < testEnds) continue;
        const target = tokens[i + 1] && tokens[i + 1].t === 'word' ? tokens[++i] : null;
        redirs.push({ op: tok.op, fd: tok.fd, target });
        continue;
      }

      const op = tok.v;
      // `[[ $a != b || $c == d ]]`: these compare. They do not start a command.
      if (i < testEnds && (op === '&&' || op === '||' || op === '(' || op === ')' || op === '\n')) continue;
      if (op === '|' || op === '|&') { flush(true); continue; }
      if (op === '(') {
        const next = tokens[i + 1];
        // `name()` defines a function. Its body is read where it stands.
        if (words.length === 1 && next && next.t === 'op' && next.v === ')') { const name = this.literal(words[0]); words = []; i = define(name, i + 1); continue; }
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
        if (inCase) { words = []; redirs = []; after = null; branch(); continue; }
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
    while (groups.length) { const g = groups.pop(); if (g.saved) this.flow.leave(g.saved); printed = Walker.both(printed, g.printed); }
    for (const fn of defined) if (!fn.called) { this.ctx = child(base); this.now = { clear: this.ctx, write: this.ctx }; this.callFunction(fn, [{ v: '' }], null); }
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
    const flow = this.flow;
    let list = typeof x === 'string' ? [x] : [x.v, x.p];
    const loop = ONE_MARK.exec(list[0] || '');
    if (loop && flow.choices.has(loop[1])) list = flow.choices.get(loop[1]);
    return list.filter((s) => s !== null && s !== undefined && s !== '').map((s) => flow.resolve(s));
  }

  write(targets, taint, ctx) {
    for (const t of targets) {
      const shown = typeof t === 'string' ? t : t.v;
      if (!shown || /^\/dev\//.test(shown) || shown === '-') continue;
      const order = ++this.flow.order;
      for (const key of new Set(this.readings(t))) if (!this.writeKey(key, shown, taint, ctx, order)) return;
    }
  }

  writeKey(key, shown, taint, ctx, order = ++this.flow.order) {
    const flow = this.flow;
    flow.spend(2);
    if (!flow.files.has(key) && flow.files.size >= MAX_FILES) {
      flow.skip('too-many-files', `more than ${MAX_FILES} downloaded files; the ones after that were not followed`);
      return false;
    }
    flow.files.set(key, {
      kind: taint.kind, label: this.show(shown), name: shown.split(NUL).length > 1 ? '' : flow.baseName(shown), ctx: ctx.write, clearedIn: [], order,
      words: taint.words || [], text: taint.text, from: taint.from, earlier: taint.earlier, local: !!taint.local,
    });
    return true;
  }

  // Text written out in the command itself. The file is not a download, but it can be a script that makes one.
  writeText(target, taint, append, ctx) {
    const had = this.tainted(target, ctx);
    if (append && had) { if (had.kind === 'text' && had.text.length + taint.text.length <= MAX_EXPANSION) had.text += taint.text; return; }
    this.clear([target], ctx);
    if (!this.tainted(target, ctx)) this.write([target], taint, ctx);
  }

  // What an archive that was downloaded unpacks into a folder.
  // `common` is a folder that the project's own files are likely to be in as well. Right after the unpacking
  // everything there counts. In a later command only what shares a name with the archive does.
  plant(dir, taint, ctx, loose = null, common = false) {
    const flow = this.flow;
    if (flow.trees.length >= MAX_TREES) {
      flow.skip('too-many-archives', `more than ${MAX_TREES} unpacked archives; the ones after that were not followed`);
      return;
    }
    flow.trees.push({
      dir, loose: loose === null ? flow.shared(dir) : loose, words: [...new Set([...(taint.words || []), ...wordsIn(taint.name || ''), ...(taint.name ? [stemOf(taint.name).slice(0, 80)] : [])])], kind: 'archive', label: taint.label || null, from: taint.from || taint.kind,
      name: taint.name, order: ++flow.order, ctx: ctx.write, clearedIn: [], clean: new Set(), earlier: taint.earlier,
      common: common || (PROJECT.has(flowBase(dir)) && dir.startsWith(`${flow.start}/`)),
    });
  }

  // The file now holds something else, or is gone.
  clear(targets, ctx) {
    if (!ctx.clear) return;
    for (const t of targets) for (const key of this.readings(t)) this.clearKey(key, ctx);
  }

  clearKey(key, ctx) {
    const flow = this.flow;
    const gone = (f, remove) => {
      if (contains(ctx.clear, f.ctx)) remove();
      else if (f.clearedIn.length < 20) f.clearedIn.push(ctx.clear);
    };
    const f = flow.files.get(key);
    if (f) gone(f, () => flow.files.delete(key));
    if (!flow.trees.length) return;
    flow.spend(flow.trees.length);
    for (const t of [...flow.trees]) {
      if (t.dir === key || t.dir.startsWith(`${key}/`)) gone(t, () => flow.trees.splice(flow.trees.indexOf(t), 1));
      else if (key.startsWith(`${t.dir}/`) && contains(ctx.clear, t.ctx) && t.clean.size < 200) t.clean.add(key);
    }
  }

  // The file a word names, when that file is a download.
  tainted(x, ctx) {
    if (!this.flow.files.size && !this.flow.trees.length) return null;
    for (const key of this.readings(x)) {
      const f = this.taintedKey(key, ctx);
      if (f) return f;
    }
    return null;
  }

  taintedKey(key, ctx) {
    const flow = this.flow;
    const live = (f) => !f.clearedIn.some((c) => contains(c, ctx.write));
    const f = flow.files.get(key);
    if (f && live(f)) return f;
    // `bash /tmp/x*.sh`
    if (/[*?]/.test(key) && key.length < 500 && key.split('*').length < 5) {
      flow.spend(flow.files.size);
      const re = new RegExp(`^${key.replace(/\*+/g, '*').split('').map((c) => (c === '*' ? '[^/]*' : c === '?' ? '[^/]' : c.replace(/[^\w/]/, '\\$&'))).join('')}$`);
      for (const [k, g] of flow.files) if (re.test(k) && live(g)) return g;
    }
    if (!flow.trees.length) return null;
    flow.spend(flow.trees.length);
    // The last one unpacked is the one whose files are there.
    for (let i = flow.trees.length - 1; i >= 0; i--) {
      const t = flow.trees[i];
      if (!key.startsWith(`${t.dir}/`) || !live(t)) continue;
      if (t.clean.size && [...t.clean].some((c) => key === c || key.startsWith(`${c}/`))) continue;
      if (!t.loose || this.owns(t, key.slice(t.dir.length + 1))) return t;
    }
    return null;
  }

  // In a folder other things live in, the path has to share a name with the archive.
  owns(tree, rel) {
    return rel.toLowerCase().split('/').slice(0, 12).some((seg) => tree.words.includes(seg.replace(/\*+$/, '')) || wordsIn(seg).some((w) => w.length > 2 && tree.words.includes(w)));
  }

  // A word that is, whole, the output of a download: `"$(curl …)"`, or a variable holding it.
  outputOf(x) {
    const m = ONE_MARK.exec(String(x && x.v).trim());
    return m ? this.flow.markTaint.get(m[1]) || null : null;
  }

  show(s) {
    return show(String(s).slice(0, 2000).split(NUL).map((part, i) => (i % 2 ? '…' : part)).join(''), 60);
  }

  report(taint, how = this.how) {
    const flow = this.flow;
    if (!taint || flow.findings.length >= MAX_FINDINGS) return;
    if (taint.kind === 'text') { this.runText(taint); return; }
    const kind = taint.kind === 'archive' ? taint.from : taint.kind;
    const once = (key, finding) => { if (!flow.reported.has(key)) { flow.reported.add(key); flow.findings.push({ severity: 'medium', raw: this.show(how), ...finding }); } };
    if (!taint.label && taint.kind !== 'archive') {
      const id = kind === 'decode' ? 'cmd-decode-to-shell' : 'cmd-remote-to-shell';
      once(id, { id, direct: true, message: kind === 'decode'
        ? `This decodes something and runs the result (\`${this.show(how)}\`). Decoding first hides what runs from anything that reads the command, including this check.`
        : `This downloads something and runs it immediately (\`${this.show(how)}\`). Whatever arrives at that moment gets executed, and nothing here has read it.` });
      return;
    }
    if (taint.said) return;
    taint.said = true;
    const checked = flow.verified >= (taint.order || Infinity)
      ? ' A checksum or signature check appears in between, which only helps if the expected value came from somewhere other than the same download.'
      : '';
    const what = taint.label ? `\`${taint.label}\`` : 'an archive';
    const did = taint.kind === 'archive' ? `${taint.earlier ? 'downloaded and unpacked' : 'downloads and unpacks'} ${what}`
      : taint.kind === 'script' ? `wrote \`${taint.label}\`, a script that downloads something and runs it`
        : kind === 'decode' ? `${taint.earlier ? 'decoded' : 'decodes'} something into ${what}` : `${taint.earlier ? 'downloaded' : 'downloads'} ${what}`;
    const inside = taint.kind === 'archive' ? 'something from inside it' : 'it';
    once(`${taint.label}${taint.order || ''}`, { id: 'cmd-download-then-run', message: (taint.earlier
      ? `An earlier command in this session ${did}, and this one runs ${inside} (\`${this.show(how)}\`).`
      : `This ${did} and a later part of the same command runs ${inside} (\`${this.show(how)}\`).`)
      + ` Whatever arrived in that ${taint.kind === 'archive' ? 'archive' : 'file'} gets executed, and nothing here has read it.${checked}` });
  }

  // Text that is right there in the command, given to something that runs it.
  runText(taint) {
    if (taint.ran || !this.now) return;
    taint.ran = true;
    let names = this.names;
    const bang = /^#!\s*\S*?(\w+)(?:\s+(?:-S\s+)?([\w.]+))?/.exec(taint.text);
    if (!names.some((n) => family(n)) && bang) names = [bang[1] === 'env' && bang[2] ? bang[2] : bang[1]];
    else if (!names.some((n) => family(n)) && /\.ps1$/i.test(names[0] || '')) names = ['pwsh'];
    this.programText(taint.text, names, null);
  }

  // Run text as whatever `names` reads it as.
  programText(text, names, input) {
    const kinds = names.map(family);
    if (kinds.includes('powershell') || names.some((n) => n === 'iex' || n === 'invoke-expression')) return this.program({ v: text }, this.now, this.how, input, 'powershell');
    if (kinds.some((k) => ['python', 'node', 'perl', 'ruby', 'php', 'deno', 'bun', 'other', 'uv'].includes(k))) { this.inline(text); return null; }
    return this.program({ v: text }, this.now, this.how, input, kinds.includes('cmd') ? 'cmd' : 'sh');
  }

  // A program in another language, read only for what it does with downloads.
  inline(text) {
    const flow = this.flow;
    const ctx = this.now;
    flow.spendText(Math.min(text.length, 100000));
    const found = inlineProgram(text);
    if (found.runs) this.report({ kind: 'fetch' });
    // A file it writes something else into is no longer the download, unless what it writes came from another one.
    const others = found.rewrites.length ? [...flow.files.values()].filter((f) => !found.rewrites.some((r) => flow.baseName(r) === f.name)) : [];
    // Nor one that it reads as well: `s=open('a.sh').read(); open('a.sh','w').write(s.replace(…))` is a patch.
    const times = (r) => text.split(r).length - 1;
    if (!others.some((f) => f.name && text.includes(f.name))) this.clear([...new Set(found.rewrites)].filter((r) => times(r) <= found.rewrites.filter((x) => x === r).length), ctx);
    this.write(found.files, { kind: 'fetch' }, ctx);
    // `os.system('curl … | sh')` is a shell command in quotes.
    for (const command of found.commands) this.program({ v: command }, ctx, this.how, null, 'sh');
    if (!found.files.length) for (const f of flow.files.values()) if (programRuns(text, f.name)) this.report(f);
  }

  // ---------------------------------------------------------------- one command

  // Standard input replaced by a file, a here-string, a heredoc or a process substitution.
  inputFrom(r, ctx) {
    const flow = this.flow;
    const x = this.value(r.target);
    if (r.op === '<<' || r.op === '<<-') {
      const m = new RegExp(`^${BODY_MARK}(\\d+)${BODY_MARK}`).exec(x.v);
      const doc = m && flow.bodies[m[1]];
      return doc ? { kind: 'text', text: doc.quoted ? doc.text : doc.text.replace(/\\([$`\\])/g, '$1') } : null;
    }
    if (r.op === '<<<') return this.outputOf(x) || { kind: 'text', text: x.v };
    return this.tainted(x, ctx) || this.outputOf(x);
  }

  command(words, redirs, stdin, ctx, forIn) {
    const flow = this.flow;
    this.commands++;
    const how = words.length ? words.slice(0, 12).map((w) => this.source(w)).join(' ') : '';
    const vals = [];
    for (const w of words) {
      const p = w.parts.length === 1 ? w.parts[0] : null;
      if (this.args && p && ((p.k === 'var' && (p.name === '@' || p.name === '*')) || (p.k === 'brace' && (p.text === '@' || p.text === '*')))) vals.push(...this.args.slice(0, 200));
      else vals.push(this.value(w, stdin));
    }
    this.now = ctx;
    this.how = how;

    // `for f in a.sh b.sh`: the same unknown for the whole body.
    if (forIn) {
      const name = this.literal(forIn);
      const items = vals.slice(1);
      if (/^[A-Za-z_]\w*$/.test(name)) {
        const value = items.length === 1 && !/[*?[{]/.test(items[0].v) ? items[0].v : flow.unknown();
        flow.assign(name, value);
        if (items.length && ONE_MARK.test(value)) flow.choices.set(ONE_MARK.exec(value)[1], items.slice(0, MAX_CHOICES).map((x) => x.v).filter((v) => v !== value));
      }
      return null;
    }

    let input = stdin;
    for (const r of redirs) {
      if (r.op[0] !== '<' || r.fd !== '0' || !r.target) continue;
      input = this.inputFrom(r, ctx);
      this.inherited = false;
    }

    // Assignments on their own set variables. In front of a command they are that command's business.
    let first = 0;
    const assignment = (w) => {
      const p = w && w.parts[0];
      const m = p && p.k === 'lit' ? /^([A-Za-z_]\w*)(\+?)=/.exec(p.v) : null;
      return m;
    };
    while (first < words.length && assignment(words[first])) first++;
    const declares = first < words.length && DECLARE.has(vals[first].v);
    if (first === words.length || declares) {
      for (let i = declares ? first + 1 : 0; i < words.length; i++) {
        const m = assignment(words[i]);
        if (!m || !vals[i]) continue;
        const value = vals[i].v.slice(m[0].length);
        flow.assign(m[1], m[2] ? flow.unknown() : value);
        this.named(value, `$${show(m[1], 60)}`);
      }
      return this.redirect(redirs, null, ctx);
    }
    // PowerShell writes `$x = …` with spaces.
    if (vals.length > 1 && vals[1].v === '=' && words[0].parts.length === 1 && words[0].parts[0].k === 'var') {
      flow.assign(words[0].parts[0].name, vals.length === 3 ? vals[2].v : flow.unknown());
      return null;
    }
    return this.redirect(redirs, this.stage(vals, input, ctx, how), ctx);
  }

  // From here on the output of a download that a variable holds goes by the variable's name.
  named(value, label) {
    const held = this.outputOf({ v: value });
    if (held && !held.label && held.kind !== 'text') this.flow.markTaint.set(ONE_MARK.exec(value.trim())[1], { ...held, label, order: ++this.flow.order });
  }

  // One command's words, with whatever stands in front of the command still there. Returns what it prints.
  stage(vals, input, ctx, how) {
    const flow = this.flow;
    this.now = ctx;
    this.how = how;
    const texts = vals.map((x) => x.v);
    const start = commandStart(texts);
    // `su -c "…"` and `script -c "…"` carry the command as an argument.
    const carrier = texts.slice(0, start).some((t) => /^(su|script|runuser)$/.test(t));
    if (carrier) {
      const at = texts.findIndex((t) => t === '-c' || t === '--command' || t === '-qc');
      if (at !== -1 && vals[at + 1]) return this.program(vals[at + 1], ctx, how, input);
    }
    let argv = vals.slice(start);
    const front = texts.slice(0, start);
    const xargs = front.findIndex((t) => binaryNames(t)[0] === 'xargs');
    if (xargs !== -1) {
      // `echo x.sh | xargs bash`: the words that were printed are the arguments. Words that were downloaded are
      // unknown ones.
      const given = this.piped || (input && input.kind !== 'text' ? [{ v: this.markFor({ kind: input.kind, words: input.words }), p: null }] : []);
      argv = this.fill(argv, given, this.placeholder(front.slice(xargs + 1)));
      if (input) input = null;
    }
    if (impliedShell(texts)) { this.names = ['sh']; this.report(input, how); return null; }
    if (!argv.length) return null;

    // `poetry run python x.py`, `npx tsx x.ts`: the command is further along.
    for (let guard = 0; guard < 4; guard++) {
      const n = binaryNames(argv[0].v)[0];
      if (n === 'wsl') {
        const at = this.afterFlags(argv, 1, ['-d', '--distribution', '-u', '--user', '--cd']);
        if (at >= argv.length) break;
        argv = argv.slice(at);
        continue;
      }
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
    this.names = names;

    const fn = flow.functions.get(this.lang === 'powershell' ? argv[0].v.toLowerCase() : argv[0].v);
    if (fn) return this.callFunction(fn, argv, input);

    const inside = containerCall(name, args);
    if (inside) return this.container(inside, argv, input, ctx, how);
    if (name === 'ssh') return this.overSsh(argv, input, ctx, how);
    if (name === 'find') return this.find(argv, ctx, how);

    const ran = this.execution(argv, names, input, ctx, how);

    let out = null;
    if (name === 'cd' || name === 'set-location' || name === 'pushd' || name === 'push-location' || name === 'sl' || name === 'chdir') this.changeFolder(name, args);
    else if (name === 'popd' || name === 'pop-location') { if (flow.dirStack.length) flow.cwd = flow.dirStack.pop(); } else if (name === 'read' || name === 'mapfile' || name === 'readarray' || name === 'unset') {
      const from = name !== 'unset' && input && input.kind !== 'text' ? { kind: input.kind, words: input.words } : null;
      for (const a of args) if (/^[A-Za-z_]\w*$/.test(a)) flow.assign(a, this.markFor(from));
    } else if (ran !== undefined) out = ran;
    else out = this.effects(name, argv, args, input, ctx);

    if (isVerification(name, args)) flow.verified = flow.order;
    return out;
  }

  // The word xargs replaces with its input, or null when the input goes at the end.
  placeholder(flags) {
    for (let i = 0; i < flags.length; i++) {
      const f = flags[i];
      if (f === '-I' || f === '-J') return flags[i + 1] || null;
      if (/^-I./.test(f)) return f.slice(2);
      if (f === '-i' || f === '--replace') return '{}';
      if (/^-i./.test(f)) return f.slice(2);
      if (f.startsWith('--replace=')) return f.slice(10);
    }
    return null;
  }

  fill(argv, given, slot) {
    if (!slot) {
      const at = argv.findIndex((x) => x.v === '{}');
      if (at === -1 || !given.length) return [...argv, ...given];
      return [...argv.slice(0, at), ...given, ...argv.slice(at + 1)];
    }
    if (!given.length) return argv;
    const all = given.map((x) => x.v).join(' ');
    return argv.flatMap((x) => {
      if (x.v === slot) return given;
      if (!x.v.includes(slot) || x.v.length >= 20000) return [x];
      const parts = x.v.split(slot).slice(0, 50);
      this.flow.expansion += x.v.length + all.length * parts.length;
      if (this.flow.expansion > MAX_EXPANSION) { this.flow.skip('expansion-too-large', 'the arguments in this command expand to more text than this check will follow'); return [x]; }
      return [{ v: parts.join(all), p: null }];
    });
  }

  // `find . -name x.sh -exec bash {} \;` with the downloads it would find.
  find(argv, ctx, how) {
    const flow = this.flow;
    const at = argv.findIndex((x) => /^-(exec|execdir|ok|okdir)$/.test(x.v));
    if (at === -1 || (!flow.files.size && !flow.trees.length)) return null;
    let end = argv.findIndex((x, i) => i > at && (x.v === ';' || x.v === '+' || x.v === '\\'));
    if (end === -1) end = argv.length;
    const roots = [];
    for (let i = 1; i < at && argv[i].v[0] !== '-' && argv[i].v !== '('; i++) roots.push(...this.readings(argv[i]));
    if (!roots.length) roots.push(flow.cwd);
    const named = argv.findIndex((x) => /^-i?name$/.test(x.v));
    const pattern = named !== -1 && argv[named + 1] ? argv[named + 1].v : '*';
    const hits = [];
    for (const root of roots.slice(0, 20)) {
      flow.spend(flow.files.size + flow.trees.length);
      for (const [key, f] of flow.files) {
        if (hits.length < 5 && key.startsWith(`${root}/`) && this.matches(key.slice(key.lastIndexOf('/') + 1), pattern) && this.taintedKey(key, ctx) === f) hits.push(f);
      }
      for (const t of flow.trees) if (hits.length < 5 && (t.dir === root || t.dir.startsWith(`${root}/`) || root.startsWith(`${t.dir}/`)) && (!t.loose || this.owns(t, pattern) || root !== t.dir)) hits.push(t);
    }
    for (const hit of hits) {
      const mark = this.markFor({ ...hit, file: true });
      this.stage(argv.slice(at + 1, end).map((x) => (x.v.includes('{}') ? { v: x.v.split('{}').join(mark), p: null } : x)), null, ctx, how);
      this.now = ctx;
    }
    return null;
  }

  matches(name, pattern) {
    if (pattern.length > 200 || pattern.split('*').length > 5) return false;
    return new RegExp(`^${pattern.split('').map((c) => (c === '*' ? '.*' : c === '?' ? '.' : c.replace(/\W/, '\\$&'))).join('')}$`, 'i').test(name);
  }

  // ---------------------------------------------------------------- somewhere with files of its own

  // Read something as running in a container or on another machine: other files, except what is mounted there.
  inside(name, mounts, workdir, read) {
    const flow = this.flow;
    const { root, cwd, home, oldCwd, pathDirs, start } = flow;
    const seen = mounts.map(([host, to]) => [flow.resolve(host), `/${to.replace(/\\/g, '/').split('/').filter(Boolean).join('/')}`]);
    if (seen.length) flow.containers.set(name, seen);
    const were = flow.mounts;
    flow.mounts = flow.containers.get(name) || [];
    flow.root = `/${ROOT}${String(name).split(NUL).join('_').replace(/[\\/]/g, '_').toLowerCase().slice(0, 100)}`;
    flow.home = `${flow.root}/root`;
    flow.cwd = flow.root;
    flow.start = flow.root;
    flow.pathDirs = [];
    if (workdir) flow.cwd = flow.resolve(workdir);
    const homeVar = flow.vars.get('HOME');
    flow.vars.set('HOME', flow.home);
    try { return read(); } finally {
      Object.assign(flow, { root, cwd, home, oldCwd, pathDirs, start, mounts: were });
      flow.vars.set('HOME', homeVar);
    }
  }

  container(call, argv, input, ctx, how) {
    const flow = this.flow;
    if (call.kind === 'load') {
      const from = call.archive ? this.tainted(call.archive, ctx) : input;
      if (from && from.kind !== 'text') flow.images.push({ ...from, kind: 'archive', from: from.from || from.kind, words: [...(from.words || []), ...wordsIn(call.name || '')], order: ++flow.order });
      return null;
    }
    if (call.kind === 'build') {
      const context = call.context || '.';
      // A build runs what the Dockerfile says. A repository is left alone, as `git clone` is.
      if (/^https?:\/\//i.test(context) && !/\.git(#.*)?$|^https?:\/\/(www\.)?(github|gitlab|bitbucket)\.\w+\/[^/]+\/[^/]+(#.*)?$/i.test(context)) this.report({ kind: 'fetch' }, how);
      else if (context === '-' || call.file === '-') { if (input && input.kind !== 'text') this.report(input, how); }
      if (context !== '-') this.report(this.tainted(call.file || `${context}/Dockerfile`, ctx), how);
      return null;
    }
    if (call.kind === 'copy') {
      // `c:/tmp/x` is a drive, unless neither end would name a container otherwise.
      const drive = [call.from, call.to].some((v) => /^[^/:\\]{2,}:/.test(v));
      const ends = [call.from, call.to].map((v) => {
        const m = (drive ? /^([^/:\\]{2,}):([\s\S]*)$/ : /^([^/:\\]+):([\s\S]*)$/).exec(v);
        return m ? this.inside(m[1].replace(/^.*\//, ''), [], null, () => flow.resolve(m[2] || '/')) : flow.resolve(v);
      });
      this.copyKeys(ends[0], ends[1], call.from, call.to, ctx);
      return null;
    }

    const rest = argv.slice(1 + call.at);
    const image = String(call.image || '').replace(/^.*\//, '').replace(/[:@].*$/, '').toLowerCase();
    if (call.image && flow.images.length) {
      const words = wordsIn(call.image);
      const loaded = flow.images.find((m) => m.words.some((w) => words.includes(w))) || (flow.images.length === 1 && call.image.includes(NUL) ? flow.images[0] : null);
      if (loaded) this.report(loaded, how);
    }
    let inner = call.entrypoint ? [{ v: call.entrypoint, p: null }, ...rest] : rest;
    if (!call.entrypoint && call.kind === 'run' && !call.compose) {
      // These images start an interpreter, or curl, when they are given nothing else to start.
      if (isInterpreter(image) && (!rest.length || rest[0].v[0] === '-')) inner = [{ v: image, p: null }, ...rest];
      else if (image === 'curl' && (!rest.length || binaryNames(rest[0].v)[0] !== 'curl')) inner = [{ v: 'curl', p: null }, ...rest];
    }
    if (!inner.length) return null;
    const name = call.container || `run ${++flow.fresh}`;
    return this.inside(name, call.mounts, call.workdir, () => this.stage(inner, input, ctx, how));
  }

  overSsh(argv, input, ctx, how) {
    const at = this.afterFlags(argv, 1, [...'bcDEeFIiJLlmOopQRSWw'].map((l) => `-${l}`));
    if (at >= argv.length) return null;
    // Its options can also come after the host.
    const rest = argv.slice(this.afterFlags(argv, at + 1, [...'bcDEeFIiJLlmOopQRSWw'].map((l) => `-${l}`)));
    // What another machine prints is as unread as what a web server sends.
    const out = { kind: 'fetch', words: [] };
    this.inside(this.machine(argv[at].v), [], null, () => {
      if (rest.length) this.program({ v: rest.map((x) => x.v).join(' ') }, ctx, how, input);
      else { this.names = ['sh']; this.report(input, how); }
    });
    return out;
  }

  machine(host) { return `ssh ${String(host).replace(/^.*@/, '')}`; }

  // Move what is known about one path to another, both already worked out.
  copyKeys(from, to, fromShown, toShown, ctx) {
    const flow = this.flow;
    const base = from.slice(from.lastIndexOf('/') + 1);
    const t = this.taintedKey(from, ctx);
    if (t) for (const [k, shown] of [[to, toShown], [`${to}/${base}`, `${toShown}/${base}`]]) this.writeKey(k, shown, t.kind === 'archive' ? { ...t, kind: t.from } : t, ctx);
    flow.spend(flow.files.size + flow.trees.length);
    for (const [key, f] of [...flow.files]) {
      if (key.startsWith(`${from}/`) && f !== t) for (const dest of [to, `${to}/${base}`]) this.writeKey(dest + key.slice(from.length), f.label, f, ctx);
    }
    for (const tree of [...flow.trees]) {
      if (tree.dir === from || tree.dir.startsWith(`${from}/`)) for (const dest of [to, `${to}/${base}`]) this.plant(dest + tree.dir.slice(from.length), tree, ctx, tree.loose && flow.shared(dest));
      else if (tree === t) for (const dest of [to, `${to}/${base}`]) this.plant(dest, tree, ctx);
    }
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
    const to = args.filter((a) => a === '-' || (a[0] !== '-' && !(name === 'cd' && this.lang === 'cmd' && /^\/d$/i.test(a))))[0];
    const was = flow.cwd;
    if (name.startsWith('push') && flow.dirStack.length < MAX_GROUPS) flow.dirStack.push(was);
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
      if (out && out.kind === 'text') this.writeText(x, out, r.op.includes('>>'), ctx);
      else if (out) this.write([x], out, ctx);
      else if (!r.op.includes('>>')) this.clear([x], ctx);
      printed = /^\/dev\/(stdout|fd\/1|tty)$/.test(x.v) ? out : null;
    }
    return printed;
  }

  // Program text handed over as an argument. Its commands act on the same files.
  program(x, ctx, how, input = null, lang = this.lang === 'powershell' ? 'sh' : this.lang, args = null) {
    const whole = this.outputOf(x);
    if (whole) { this.now = ctx; this.how = how; this.report(whole, how); return null; }
    const flow = this.flow;
    // Its text was inside quotes until now, so heredocs and comments in it have not been taken out yet.
    const text = lang === 'powershell' ? x.v : prepare(x.v, flow.bodies);
    const saved = this.ctx;
    const outerArgs = this.args;
    this.ctx = child(ctx.write);
    const zero = flow.vars.get('0');
    if (args) {
      this.args = args.slice(1);
      for (let i = 1; i <= Math.min(9, this.args.length); i++) flow.assign(String(i), this.args[i - 1].v);
      if (args[0]) flow.vars.set('0', args[0].v);
    }
    try { return this.nested(text, input, lang); } finally { this.ctx = saved; this.args = outerArgs; flow.vars.set('0', zero); }
  }

  execution(argv, names, input, ctx, how) {
    const flow = this.flow;
    const head = argv[0];
    if (!flow.files.size && !flow.trees.length && !flow.markTaint.size && !input && !names.some((n) => family(n) || isInterpreter(n) || EVAL_BUILTINS.has(n) || LOADERS.has(n))) return undefined;
    const downloaded = this.outputOf(head);
    // `$CMD`, where CMD is what a server sent.
    if (downloaded && downloaded.kind !== 'text') { this.report(downloaded, how); return undefined; }

    // Running the file itself. A bare name is never looked up in the current folder, only in PATH.
    const spelled = /[\\/]/.test(head.v) || head.p !== null || head.v.includes(NUL);
    if (spelled || this.lang === 'cmd') {
      // Windows finds x.exe when asked for ./x.
      const f = this.tainted(head, ctx) || (/\.\w+$/.test(head.v) ? null : this.tainted(`${head.v}.exe`, ctx) || (this.lang === 'cmd' ? this.tainted(`${head.v}.bat`, ctx) : null));
      if (f) { this.report(f, how); return undefined; }
    }
    if (!spelled && (flow.files.size || flow.trees.length)) {
      for (const dir of [...flow.pathDirs, ...BIN_DIRS]) {
        const key = dir[0] === '/' && flow.pathDirs.includes(dir) ? `${dir}/${head.v}` : flow.resolve(`${dir}/${head.v}`);
        const f = this.taintedKey(key, ctx) || (flow.fold ? this.taintedKey(`${key}.exe`, ctx) : null);
        if (f) { this.report(f, how); return undefined; }
      }
    }

    if (names.some((n) => n === 'source' || n === '.')) {
      // `source x.sh` does look in the current folder.
      const at = this.afterFlags(argv, 1, []);
      if (argv[at]) this.report(this.tainted(argv[at], ctx) || this.stored(argv[at]) || (/^\/dev\/(stdin|fd\/0)$/.test(argv[at].v) ? input : null), how);
      return undefined;
    }
    if (names.some((n) => n === 'eval' || n === 'iex' || n === 'invoke-expression')) {
      const lang = names.includes('eval') ? 'sh' : 'powershell';
      for (const x of argv.slice(1)) { const t = this.outputOf(x); if (t && t.kind !== 'text') this.report(t, how); }
      if (lang === 'powershell' && input) this.report(input, how);
      return argv.length > 1 ? this.program({ v: argv.slice(1).filter((x) => !/^-command$/i.test(x.v)).map((x) => x.v).join(' ') }, ctx, how, input, lang) || undefined : undefined;
    }
    if (names.some((n) => LOADERS.has(n))) {
      for (const x of argv.slice(1)) {
        this.report(this.tainted(x, ctx) || this.tainted(x.v.replace(/^[-/]\w+[:=]/, '').replace(/,.*$/s, ''), ctx), how);
        if (/^([-/]i:)?(https?|javascript|vbscript):/i.test(x.v) && /https?:/i.test(x.v)) this.report({ kind: 'fetch' }, how);
      }
      return undefined;
    }
    if (names.some((n) => n === 'parallel') && input && argv.length === 1) { this.names = ['sh']; this.report(input, how); return undefined; }

    const run = programOf(argv.map((x) => x.v));
    if (!run) {
      if (input && names.some(isInterpreter)) this.report(input, how);
      return undefined;
    }
    for (const i of [...run.also, ...run.maybe]) this.report(this.tainted(argv[i], ctx) || this.stored(argv[i]), how);
    if (run.mode === 'stdin') { this.report(input, how); return null; }
    // An unknown flag may have taken the only word there was, leaving standard input as the program.
    if (!run.sure && input && input.kind !== 'text') this.report(input, how);
    if (names.some((n) => family(n) === 'make') ) {
      const at = argv.findIndex((x) => x.v === '-C' || x.v === '--directory');
      const dir = at !== -1 && argv[at + 1] ? argv[at + 1].v : '.';
      if (run.mode === 'none') this.report(this.tainted(`${dir}/Makefile`, ctx), how);
    }
    const x = run.index === undefined ? null : argv[run.index];
    if (!x) return undefined;
    if (run.mode === 'file') {
      if (/^\/dev\/(stdin|fd\/0)$|^\/proc\/self\/fd\/0$/.test(x.v)) { this.report(input, how); return undefined; }
      if (names.some((n) => family(n) === 'opener') && !RUNNABLE.test(x.v)) return undefined;
      // `deno run https://…` fetches the program itself.
      if (names.some((n) => n === 'deno') && /^https?:/i.test(x.v)) this.report({ kind: 'fetch' }, how);
      this.report(this.tainted(x, ctx) || this.stored(x), how);
      if (names.some((n) => family(n) === 'powershell') && !/\.ps1$/i.test(x.v)) return this.program({ v: argv.slice(run.index).map((a) => a.v).join(' ') }, ctx, how, input, 'powershell') || undefined;
    } else if (run.mode === 'module') {
      if (/^[\w.]+$/.test(x.v)) this.report(this.tainted(`${x.v.replace(/\./g, '/')}.py`, ctx), how);
    } else if (run.mode === 'encoded') {
      const text = Buffer.from(x.v.slice(0, 200000), 'base64').toString('utf16le').split(NUL).join('');
      return this.program({ v: text }, ctx, how, input, 'powershell') || undefined;
    } else if (run.mode === 'program') {
      const kinds = names.map(family);
      const shell = ['shell', 'powershell', 'cmd'].find((k) => kinds.includes(k));
      if (shell) {
        const lang = shell === 'shell' ? 'sh' : shell;
        const text = run.rest ? { v: argv.slice(run.index).map((a) => a.v).join(' '), p: null } : x;
        return this.program(text, ctx, how, input, lang, shell === 'shell' ? argv.slice(run.index + 1) : null) || undefined;
      }
      if (this.outputOf(x)) this.report(this.outputOf(x), how);
      else this.inline(x.v);
    }
    return undefined;
  }

  // The output of a download, where a file name belongs. `bash <(curl …)` names a file with it in, and
  // `bash $(curl …)` only a file that a server chose.
  stored(x) {
    const t = this.outputOf(x);
    return t && (t.file || (t.label && t.kind !== 'text')) ? t : null;
  }

  // What a command writes and prints.
  effects(name, argv, args, input, ctx) {
    const sub = args[0];
    const fetched = fetchOutputs(name, sub, args, this.flow);
    if (fetched) {
      const taint = { kind: 'fetch', words: archiveWords(args) };
      this.write(fetched.files, taint, ctx);
      return fetched.stdout ? taint : null;
    }

    const packed = unpacking(name, args);
    if (packed) {
      const at = packed.archive;
      const from = at === null ? input : this.tainted(typeof at === 'object' ? at.v : argv[at + 1], ctx) || (typeof at === 'number' ? this.outputOf(argv[at + 1]) : null);
      if (!from || from.kind === 'text') return null;
      for (const dir of this.readings(packed.dir || '.')) {
        const taint = from.kind === 'archive' ? { ...from, kind: from.from } : from;
        if (packed.members.length) for (const m of packed.members.slice(0, 50)) { this.writeKey(`${dir}/${m}`, m, taint, ctx); this.writeKey(`${dir}/${flowBase(m)}`, flowBase(m), taint, ctx); } else this.plant(dir, taint, ctx);
      }
      return null;
    }

    const plain = () => argv.slice(1).filter((x) => x.v[0] !== '-' || x.v === '-');

    if (name === 'tee' || name === 'sponge' || name === 'tee-object' || name === 'out-file' || name === 'set-content' || name === 'add-content' || name === 'sc') {
      const files = plain();
      if (input && input.kind === 'text') for (const f of files) this.writeText(f, input, name === 'add-content' || args.some((a) => /^-[a-z]*a[a-z]*$|^--append$/i.test(a)), ctx);
      else if (input) this.write(files, input, ctx);
      else if (!args.some((a) => /^-[a-z]*a[a-z]*$|^--append$/i.test(a)) && name !== 'add-content') this.clear(files, ctx);
      return name.startsWith('tee') ? input : null;
    }
    if (name === 'rm' || name === 'del' || name === 'unlink' || name === 'shred' || name === 'remove-item' || name === 'ri' || name === 'erase') {
      const files = plain();
      this.clear(files, ctx);
      this.under(files, (key) => this.clearKey(key, ctx));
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
    if (name === 'trap' && argv[1] && argv[1].v[0] !== '-') return this.program(argv[1], ctx, this.how, null);
    if (name === 'tmux' && /^(new|new-session|neww|new-window|split-window|splitw)$/.test(args[0] || '')) {
      const at = this.afterFlags(argv, 2, ['-s', '-n', '-t', '-c', '-x', '-y', '-e', '-F']);
      if (at < argv.length) this.program({ v: argv.slice(at).map((x) => x.v).join(' ') }, ctx, this.how, null);
      return null;
    }
    if ((name === 'at' || name === 'batch') && input) { this.names = ['sh']; this.report(input); return null; }
    // The repository's own version of a file replaces the download.
    if (name === 'git' && /^(checkout|restore)$/.test(args[0] || '')) {
      if (!args.some((a) => /^(-[bBSt]|--track(=.*)?|--staged|--orphan|--detach)$/.test(a))) this.clear(argv.slice(2).filter((x) => x.v[0] !== '-' && !/(^|\/)\.{0,2}\/?$/.test(x.v)), ctx);
      return null;
    }
    if (name === 'echo' || name === 'printf' || name === 'write-output') {
      // Only when the download is the whole of what is printed. `echo "V=$V" > env.sh` with a version
      // number looked up from an API is not a downloaded script.
      const said = argv.slice(1).filter((x) => x.v[0] !== '-' && !/^%s(\\n)?$/.test(x.v));
      this.said = said.slice(0, 50);
      const whole = said.length === 1 ? this.outputOf(said[0]) : null;
      if (whole) return whole;
      const all = argv.slice(1).filter((x, i) => !(i === 0 && /^-[neE]+$/.test(x.v)));
      const formatted = name === 'printf' && all.length && /%/.test(all[0].v);
      if (formatted && !/^(%[sb](\\n)?\s*)+$/.test(all[0].v)) return null;
      let text = (formatted ? all.slice(1) : all).map((x) => x.v).join(formatted ? '\n' : ' ');
      if (name === 'printf' || (args[0] && /^-[nE]*e/.test(args[0]))) text = ansiString(text);
      this.flow.expansion += text.length;
      return this.flow.expansion > MAX_EXPANSION ? null : { kind: 'text', text: `${text}\n` };
    }

    // Everything else that reads a download and prints passes it on.
    let source = input;
    // `echo y | cat a.sh`: given a file, these do not look at what is piped in.
    if (source && /^(cat|tac|head|tail|bat|gc|get-content|type)$/.test(name) && !args.includes('-')) for (const x of argv.slice(1)) { const f = this.tainted(x, ctx); if (f) { source = f; break; } }
    if (!source && this.flow.files.size && READERS.has(name)) {
      for (const x of argv.slice(1)) { source = this.tainted(x, ctx) || (this.outputOf(x) && this.outputOf(x).file ? this.outputOf(x) : null); if (source) break; }
    }
    // Text only stays the same text through these.
    if (source && source.kind === 'text' && !/^(cat|sed|envsubst|head|tail|dos2unix|gc|get-content|type|bat|tac|pv)$/.test(name) && !isDecoderCall([name, ...args])) return null;
    // Commands in a loop or a group can read what is piped into it. Most of them do not.
    if (source && source === input && this.inherited && !READERS.has(name)) return null;
    if (isDecoderCall([name, ...args])) {
      const files = decodeOutputs(name, args);
      const kind = source && source.kind !== 'text' ? source : { kind: 'decode', local: !source && /^(gunzip|zcat|gzip|unxz|xz|xzcat|bunzip2|bzip2|bzcat|unzstd|zstd|zstdcat|lz4|brotli|gpg2?|age|sops)$/.test(name) };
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
    if ((name === 'scp' || name === 'rsync') && /^[^/:\\]{2,}:/.test(into.v)) {
      const [, host, path] = /^([^/:\\]+):([\s\S]*)$/.exec(into.v);
      const to = this.inside(this.machine(host), [], null, () => flow.resolve(path || '~'));
      for (const f of files) for (const key of this.readings(f)) this.copyKeys(key, to, f.v, into.v, ctx);
      return;
    }
    // `Rename-Item a\x.txt x.ps1` leaves it in the same folder.
    if ((name === 'ren' || name === 'rename-item') && !/[\\/]/.test(into.v) && files[0] && /[\\/]/.test(files[0].v)) into = { v: files[0].v.replace(/[^\\/]*$/, '') + into.v, p: null };
    const clearing = [];
    for (const f of files) {
      const t = this.tainted(f, ctx);
      const base = flow.baseName(f.v);
      const spots = [into.v, `${into.v}/${base}`];
      if (into.p !== null && into.p !== undefined) spots.push(into.p, `${into.p}/${base}`);
      // `into` may be a folder or the new name. The file is at one of the two, and the other does not
      // exist, so following both cannot match the wrong thing.
      if (t) {
        this.write(spots, t.kind === 'archive' ? { ...t, kind: t.from } : t, ctx);
        // Something out of an archive can be a folder with more in it.
        // `*.ttf` brings only those, and `*` adds to what the folder already had.
        if (t.kind === 'archive' && !(/\*\.\w+$/.test(base) && !/\.(sh|bash|zsh|ps1|psm1|bat|cmd|py|js|mjs|cjs|rb|pl|exe|run|bin)$/i.test(base))) for (const s of spots) for (const dir of this.readings(/\*/.test(base) ? into.v : s)) this.plant(dir, t, ctx, null, /\*/.test(base) || s === into.v || s === into.p);
        if (moves) clearing.push(...this.readings(f));
      } else {
        this.clear(spots, ctx);
        this.under([f], (key, dir) => {
          const inner = flow.files.get(key);
          if (!inner) return;
          this.write([`${into.v}${key.slice(dir.length)}`, `${into.v}/${base}${key.slice(dir.length)}`], inner, ctx);
          if (moves) clearing.push(key);
        });
        for (const dir of new Set(this.readings(f))) {
          for (const tree of [...flow.trees]) {
            if (tree.dir !== dir && !tree.dir.startsWith(`${dir}/`)) continue;
            for (const s of spots) for (const to of this.readings(s)) this.plant(to + tree.dir.slice(dir.length), tree, ctx);
          }
          if (moves && flow.trees.length) clearing.push(dir);
        }
      }
    }
    if (ctx.clear) for (const key of clearing) this.clearKey(key, ctx);
  }
}

const flowBase = (p) => p.slice(p.lastIndexOf('/') + 1);

// Command text with its heredoc bodies set aside, its comments gone and $IFS a space.
function prepare(text, bodies, depth = 0) {
  if (!/<<|#|\$\{?IFS/.test(text)) return text;
  const read = readHeredocs(text, bodies);
  const inner = depth < 5 ? read.substitutions.map((s) => prepare(s, bodies, depth + 1)).filter((s) => s.trim()) : [];
  return [expandIfs(stripComments(read.text)), ...inner].join('\n');
}

// `options`: `language` ('powershell' for that tool), and what the caller knows of where the command runs:
// `cwd`, `home`, `temp`, `windows`. `state` is what an earlier call returned in `state`.
function trackDownloads(text, options = {}) {
  const flow = new Flow(options);
  const powershell = options.language === 'powershell';
  let clean = String(text || '').split(NUL).join('').split(ROOT).join('').split(BODY_MARK).join('');
  if (options.language !== 'inline' && !powershell) clean = prepare(clean, flow.bodies);
  if (options.limit && clean.length > options.limit) {
    flow.skip('command-too-long', `it is ${clean.length} characters long and only the first ${options.limit} were read for a download that is run later`);
    clean = clean.slice(0, options.limit);
  }
  const walker = new Walker(flow);
  walker.ctx = flow.base;
  walker.now = { clear: flow.base, write: flow.base };
  walker.lang = powershell ? 'powershell' : 'sh';
  if (options.state) restore(flow, options.state);
  try {
    if (powershell) walker.runPowerShell(clean, null); else if (options.language === 'inline') walker.inline(clean); else walker.run(clean, null);
  } catch (err) {
    if (!(err instanceof OutOfWork)) throw err;
    flow.skip('too-much-work', 'the command names more files and folders than this check will follow, so the rest of it was not checked for a download that is run later');
  }
  const result = { risky: flow.findings, unchecked: [...flow.unchecked.values()] };
  if (options.keepState) result.state = remember(flow, options);
  return result;
}

// ---------------------------------------------------------------- from one command to the next

// Only paths whose meaning lasts are kept: ones written out in full, and ones under a variable the command
// never set, which has the same value next time. A `$(mktemp)` or a process number does not come back.
const MAX_KEPT = 200;
const ARCHIVE_NAME = /\.(tar|t[gxb]z2?|tzst|zip|7z|rar|gz|xz|bz2|zst|jar|whl|nupkg)$/i;
const PROGRAM_FILE = /\.(py|js|mjs|cjs|ts|rb|pl|php)$/i;
function lasting(flow) {
  const names = new Map();
  for (const [what, n] of flow.marks) { const m = /^var:([\w:]+):$/.exec(what); if (m && !/^[\d@*#?$!-]$/.test(m[1])) names.set(String(n), m[1]); }
  return (path) => {
    const parts = path.split(NUL);
    for (let i = 1; i < parts.length; i += 2) { if (!names.has(parts[i])) return null; parts[i] = `\u0001${names.get(parts[i])}\u0001`; }
    return parts.join('');
  };
}

function remember(flow, options) {
  const keep = lasting(flow);
  const files = [];
  for (const [key, f] of flow.files) {
    const path = keep(key);
    if (path === null || path.length > 2000) continue;
    // Unpacking or decrypting a file that was already here is ordinary once the command is over.
    if (f.kind === 'decode' && f.local) continue;
    let kind = f.kind;
    if (kind === 'text') {
      // Text is never kept. What is kept of a script is that it downloads something and runs it.
      if (f.text.length > 50000 || !/https?:|curl|wget|iwr|irm|invoke-|base64|:\/\//i.test(f.text)) continue;
      const lang = /\.ps1$/i.test(key) ? 'powershell' : PROGRAM_FILE.test(key) || /^#!.*\b(python[\d.]*|node|ruby|perl|php)\b/.test(f.text) ? 'inline' : 'sh';
      if (/\.(json|ya?ml|md|txt|html?|csv|toml)$/i.test(key) || !trackDownloads(f.text, { ...options, language: lang, state: null, keepState: false }).risky.length) continue;
      kind = 'script';
    }
    files.push({ path, kind, label: f.label, name: f.name.split(NUL).length > 1 ? '' : f.name, words: ARCHIVE_NAME.test(key) ? f.words.slice(0, 30) : [], order: f.order, said: !!f.said });
  }
  const trees = [];
  for (const t of flow.trees) {
    const dir = keep(t.dir);
    if (dir === null || dir.length > 2000) continue;
    trees.push({ dir, loose: t.loose || t.common, words: t.words.slice(0, 30), label: t.label, from: t.from, order: t.order, said: !!t.said, clean: [...t.clean].map(keep).filter(Boolean).slice(0, 50) });
  }
  const last = (list) => list.sort((a, b) => a.order - b.order).slice(-MAX_KEPT);
  return { files: last(files), trees: last(trees).slice(-MAX_TREES / 2) };
}

function restore(flow, state) {
  const back = (path) => String(path).split('\u0001').map((s, i) => (i % 2 ? flow.lookup(s) : s.split(NUL).join(''))).join('');
  const strings = (list) => (Array.isArray(list) ? list.filter((w) => typeof w === 'string').slice(0, 50) : []);
  const all = [...(state.files || []).map((f) => ['file', f]), ...(state.trees || []).map((t) => ['tree', t])].filter(([, x]) => x && typeof x === 'object').sort((a, b) => a[1].order - b[1].order);
  for (const [what, x] of all.slice(-MAX_KEPT * 2)) {
    if (typeof (what === 'file' ? x.path : x.dir) !== 'string') continue;
    const shared = { label: typeof x.label === 'string' ? show(x.label, 60) : null, words: strings(x.words), order: ++flow.order, ctx: flow.base, clearedIn: [], said: !!x.said, earlier: true };
    if (what === 'file') flow.files.set(back(x.path), { ...shared, kind: ['fetch', 'decode', 'script'].includes(x.kind) ? x.kind : 'fetch', name: typeof x.name === 'string' ? x.name : '' });
    else flow.trees.push({ ...shared, dir: back(x.dir), loose: !!x.loose, kind: 'archive', from: x.from === 'decode' ? 'decode' : 'fetch', clean: new Set(strings(x.clean).map(back)) });
  }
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

// A file that something other than a command has just written from beginning to end.
function forgetFile(state, path, options = {}) {
  const flow = new Flow(options);
  restore(flow, state);
  const walker = new Walker(flow);
  for (const key of walker.readings(path)) walker.clearKey(key, { clear: flow.base, write: flow.base });
  return remember(flow, options);
}

Object.assign(Walker.prototype, require('./powershellflow'));

module.exports = { trackDownloads, forgetFile, programOf, lex, wordsOf, mayWriteFiles };
