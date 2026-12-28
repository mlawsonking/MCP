// GENERATED FILE - do not edit here. Your change will be overwritten.
// Source of truth: agent-guards/engines/powershellflow.js
// Regenerate: node scripts/sync-shared.js
// The PowerShell half of shellflow.js: the same files, variables and findings, read from PowerShell text.
//
// These are methods of shellflow's Walker, kept apart because the language is. The words come from
// powershell.js. What a command does with a file is decided in shellflow.js for both languages; here is only
// what PowerShell has and bash has not: values in parentheses, .NET calls, script blocks, hash tables and
// parameters with names.
//
// It stays quiet about `iex $x` when nothing in the text says where $x came from. In bash that is reported,
// because there it is rare; in PowerShell it is how many ordinary modules work.

const { lex, callArguments, tableEntries } = require('./powershell');
const { binaryNames } = require('./shellwords');

// `param(...)` at the start of a function, and what follows it, which can be on the same line.
function splitParams(text) {
  const at = /^(?:\s|\[CmdletBinding\([^)]*\)\])*param\s*\(/i.exec(text);
  if (!at) return { params: '', rest: text };
  let depth = 1;
  let i = at[0].length;
  for (; i < text.length && depth; i++) { if (text[i] === '(') depth++; else if (text[i] === ')') depth--; }
  return { params: text.slice(at[0].length, i - 1).replace(/\[[^\]]*\]/g, ''), rest: text.slice(i) };
}

const CONTROL = new Set(['if', 'elseif', 'else', 'while', 'until', 'for', 'foreach', 'switch', 'try', 'catch', 'finally', 'do', 'trap', 'begin', 'process', 'end', 'param', 'return', 'throw', 'exit', 'in', 'filter', 'class', 'break', 'continue']);
// Cmdlets that run the script blocks they are given.
const RUNS_BLOCKS = new Set(['foreach-object', '%', 'foreach', 'where-object', '?', 'where', 'measure-command', 'invoke-command', 'icm', 'start-job', 'sajb', 'start-threadjob', 'powershell', 'pwsh', 'invoke-expression', 'iex', 'register-scheduledjob', 'trace-command']);
// Methods that hand back what they were called on, or were given, in another form.
const SAME = new Set(['tostring', 'trim', 'trimstart', 'trimend', 'replace', 'split', 'substring', 'toarray', 'result', 'getawaiter', 'getresult', 'readasstringasync', 'readasbytearrayasync', 'readtoend', 'readtoendasync', 'getresponse', 'getresponsestream', 'getstring', 'getbytes', 'normalize', 'join', 'open', 'openread', 'wait']);
const FETCHING = /^(downloadstring|downloaddata|downloadstringasync|downloaddataasync|downloadstringtaskasync|downloaddatataskasync|openread|getstringasync|getbytearrayasync|getasync|getstreamasync)$/;
const PATH_MEMBERS = new Set(['fullname', 'path', 'providerpath', 'localpath', 'value', 'content', 'rawcontent', 'result', 'psobject', 'source', 'definition', 'scriptblock']);

const NULS = String.fromCharCode(0);

module.exports = {
  // Read PowerShell statements in order. Returns what they print, if that is a download.
  runPowerShell(text, stdin) {
    const tokens = lex(text);
    const flow = this.flow;
    const base = this.ctx;
    let words = [];
    let redirs = [];
    let pipe = stdin || null;
    let object = null;            // the value on the pipe, for $_
    let printed = null;
    let list = null;
    let join = null;
    const defined = [];

    const flush = (piped) => {
      if (!words.length && !redirs.length) { if (!piped) { pipe = null; object = null; } return; }
      const ctx = { clear: join === '||' ? null : join === '&&' ? list : base, write: list || base };
      this.commands++;
      this.now = ctx;
      this.value1 = null;
      const start = words.length ? words[0].start : 0;
      this.how = words.length ? text.slice(start, Math.min(words[words.length - 1].end, start + 200)).replace(/\s+/g, ' ') : '';
      const out = this.psStatement(words, pipe, object, ctx, this.how, defined);
      const passed = this.value1;
      this.now = ctx;
      const kept = this.psRedirect(redirs, out, ctx);
      if (piped) { pipe = kept; object = passed; } else {
        pipe = null; object = null;
        if (kept) printed = printed && printed.kind !== 'text' ? printed : kept;
        this.printedValue = passed;
      }
      words = []; redirs = [];
    };

    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (flow.findings.length >= 10) return printed;
      if (tok.t === 'word') { words.push(tok); continue; }
      if (tok.t === 'redir') { redirs.push({ op: tok.op, fd: tok.fd, target: tokens[i + 1] && tokens[i + 1].t === 'word' ? tokens[++i] : null }); continue; }
      if (tok.t === 'assign') {
        this.now = { clear: join ? list : base, write: list || base };
        this.how = `$${tok.name} = ${tok.text.slice(0, 80)}`;
        this.psAssign(tok);
        continue;
      }
      if (tok.v === '|') { flush(true); continue; }
      if (tok.v === '&&' || tok.v === '||') {
        if (!list) list = { parent: base, depth: base.depth + 1 };
        flush(false);
        join = tok.v;
        continue;
      }
      flush(false);
      list = null; join = null;
    }
    flush(false);
    for (const fn of defined) if (!fn.called) { this.ctx = { parent: base, depth: base.depth + 1 }; this.now = { clear: this.ctx, write: this.ctx }; this.callFunction(fn, [{ v: '' }], null); }
    return printed;
  },

  psAssign(tok) {
    const flow = this.flow;
    if (/^@\{/.test(tok.text)) { flow.tables.set(tok.name, tableEntries(tok.text.slice(2).replace(/\}\s*$/, ''))); return; }
    const had = tok.append ? flow.vars.get(tok.name) : undefined;
    let value = this.psEval(tok.text);
    if (had !== undefined) {
      const held = this.outputOf({ v: had }) || this.outputOf({ v: value });
      value = held ? this.markFor({ ...held }) : had + value;
    }
    if (tok.name === '_') return;
    flow.assign(tok.name, value);
    this.named(value, `$${tok.name.slice(0, 60)}`);
  },

  // The value of an expression or the output of a command, as one string.
  psEval(source) {
    const flow = this.flow;
    const text = source.trim();
    if (!text) return '';
    const tokens = lex(text);
    const words = tokens.filter((t) => t.t === 'word');
    const plain = words.length === tokens.length;
    const head = words[0];
    if (!head || tokens[0] !== head) return this.psOutput(text);
    const lit = head.parts.length === 1 && head.parts[0].k === 'lit' && !head.quoted ? head.parts[0].v.toLowerCase() : null;
    const expression = head.quoted || head.parts[0].k !== 'lit' || /^[[\d-]/.test(head.parts[0].v);
    if (plain && expression) return this.psExpression(words);
    if (plain && lit) {
      const args = this.psArguments(words.slice(1));
      const at = (names, n) => {
        const v = this.psNamed(args, names);
        return v !== undefined ? v : (args.filter((a, i) => a.v[0] !== '-' && !(args[i - 1] && args[i - 1].v[0] === '-' && args[i - 1].takes)).map((a) => a.v)[n]);
      };
      if (lit === 'join-path') {
        const plainArgs = args.filter((a) => !/^-(path|childpath|additionalchildpath|resolve)$/i.test(a.v)).map((a) => a.v);
        return plainArgs.join('/');
      }
      if (['resolve-path', 'convert-path', 'rvpa', 'get-item', 'gi', 'mkdir', 'md', 'new-item', 'ni'].includes(lit)) {
        const name = this.psNamed(args, ['name']);
        const path = at(['path', 'literalpath'], 0);
        if (path !== undefined) return name !== undefined ? `${path}/${name}` : path;
      }
      if (lit === 'split-path') {
        const path = args.map((a) => a.v).find((v) => v[0] !== '-');
        if (path !== undefined) return args.some((a) => /^-leaf$/i.test(a.v)) ? flow.baseName(path) : flow.numberOf(path) ? flow.mark(`parent:${path}`) : path.replace(/[\\/]+[^\\/]*[\\/]*$/, '') || '.';
      }
      if (lit === 'get-location' || lit === 'gl' || lit === 'pwd') return flow.cwd;
    }
    return this.psOutput(text);
  },

  psOutput(text) {
    this.printedValue = null;
    const out = this.nested(text, null, 'powershell');
    if (out && out.kind === 'text') { this.flow.expansion += out.text.length; return out.text.replace(/\n$/, ''); }
    if (out) return this.markFor(out);
    const value = this.printedValue;
    this.printedValue = null;
    return typeof value === 'string' ? value : this.flow.unknown();
  },

  // `'a' + $b`, `"{0}\x" -f $dir`, `$x -replace …`, or one value alone.
  psExpression(words) {
    const flow = this.flow;
    const values = [];
    const ops = [];
    for (const w of words) {
      const op = w.parts.length === 1 && w.parts[0].k === 'lit' && !w.quoted ? w.parts[0].v.toLowerCase() : null;
      if (values.length === ops.length + 1 && op && /^(\+|-f|-replace|-creplace|-split|-join|-as|-eq|-ne|-match|-like|-and|-or|-is|-gt|-lt|-ge|-le|[*/%-]|\?\?)$/.test(op)) ops.push(op);
      else values.push(this.psValue(w));
    }
    if (values.length === 1 && !ops.length) return values[0];
    const held = values.map((v) => this.outputOf({ v })).find((t) => t && t.kind !== 'text');
    if (ops.length === values.length - 1 && ops.every((o) => o === '+')) {
      const all = values.join('');
      // A script block or a download joined to other text is still text to run, with the unknown in it.
      flow.expansion += all.length;
      return flow.expansion > 2000000 ? flow.unknown() : all;
    }
    if (ops[0] === '-f') {
      // Priced before it is built: a format of formats grows faster than anything else here.
      const longest = values.reduce((n, v) => Math.max(n, v.length), 0);
      if (!this.grow(values[0].length + (values[0].split('{').length - 1) * longest)) return flow.unknown();
      return values[0].replace(/\{(\d)(?::[^}]*)?\}/g, (m, n) => (values[1 + Number(n)] === undefined ? m : values[1 + Number(n)]));
    }
    return held && !/^-(eq|ne|match|like|is|gt|lt|ge|le|and|or)$/.test(ops[0] || '') ? this.markFor({ ...held }) : flow.unknown();
  },

  // One word's value. Parts that call a method act on what has been read so far.
  psValue(word) {
    const flow = this.flow;
    let v = '';
    for (const part of word.parts) {
      if (part.k === 'lit') v += part.v;
      else if (part.k === 'var') v += this.psVariable(part.name);
      else if (part.k === 'sub') v += this.psEval(part.text);
      else if (part.k === 'block') { const mark = flow.unknown(); flow.blocks.set(flow.numberOf(mark), part.text); v += mark; } else if (part.k === 'member') v = this.psMember(v, part.name.toLowerCase());
      else if (part.k === 'call') v = this.psCall(v, part);
      else v += flow.unknown();
      if (v.length > 10000 && !this.grow(v.length)) return flow.unknown();
    }
    return v;
  },

  // Whether text of this length may still be made. What a command builds is bounded over the whole of it.
  grow(length) {
    const flow = this.flow;
    flow.expansion += length;
    if (flow.expansion <= 2000000) return true;
    flow.skip('expansion-too-large', 'the variables in this command expand to more text than this check will follow');
    return false;
  },

  psVariable(name) {
    const flow = this.flow;
    if (name === '_' || name === 'psitem') return this.item === null || this.item === undefined ? flow.mark('var:_:') : this.item;
    if (name === 'pwd' || name === 'psscriptroot') return flow.cwd;
    if (name === 'home') return flow.home;
    if (name === 'null') return '';
    if (name === 'true' || name === 'false') return name;
    if (name === 'pid') return flow.mark('pid');
    if (name === 'args' || name === 'input') return this.args ? this.args.map((x) => x.v).join(' ') : flow.mark(`var:${name}:`);
    return flow.lookup(name);
  },

  psMember(v, name) {
    const flow = this.flow;
    const held = this.outputOf({ v });
    if (PATH_MEMBERS.has(name) || held) return /^(statuscode|statusdescription|headers|length|count|tag_name)$/.test(name) ? flow.unknown() : v;
    if (name === 'name') return flow.baseName(v);
    return flow.mark(`member:${v.slice(0, 2000)}:${name}`);
  },

  // `on.Name(…)` or `[Type]::Name(…)`.
  psCall(on, part) {
    const flow = this.flow;
    const ctx = this.now;
    const how = this.how;
    const name = part.name;
    const args = callArguments(part.text).map((a) => this.psEval(a));
    this.now = ctx;
    this.how = how;
    const held = this.outputOf({ v: on });
    const given = args.map((v) => this.outputOf({ v })).find((t) => t && t.kind !== 'text') || null;
    const type = /\[([\w.]+)\]::\w*$/.exec(on);
    const words = args[0] ? this.urlWords(args[0]) : [];

    if (FETCHING.test(name) && !(type && /file$/i.test(type[1]))) return this.markFor({ kind: 'fetch', words });
    if (/^downloadfile(async|taskasync)?$/.test(name)) { if (args[1]) this.write([args[1]], { kind: 'fetch', words }, ctx); return ''; }
    if (name === 'create' || name === 'newscriptblock' || name === 'addscript' || name === 'parseinput') {
      if (given) return args.find((v) => this.outputOf({ v }) === given);
      if (type && !/scriptblock$/i.test(type[1]) && name === 'create') return flow.unknown();
      const mark = flow.unknown();
      if (args[0] !== undefined) flow.blocks.set(flow.numberOf(mark), args[0]);
      return mark;
    }
    if (/^(invoke|invokereturnasis|begininvoke|invokescript|invokewithcontext|invokecommand)$/.test(name)) {
      const target = name === 'invokescript' || name === 'invokecommand' ? args[0] : on;
      if (target !== undefined) return this.psOutputOf(this.psRunValue(target, how, null));
      return flow.unknown();
    }
    if (name === 'start' || name === 'shellexecute' || name === 'run' || name === 'exec') {
      if (args.length && (type || name !== 'start')) this.psLaunch(args[0], args[1], ctx, how);
      return flow.unknown();
    }
    if (/^(load|loadfile|loadfrom|unsafeloadfrom)$/.test(name) && type) {
      this.report(given || (args[0] ? this.tainted(args[0], ctx) : null), how);
      return flow.unknown();
    }
    if (/^write(all(text|bytes|lines))(async)?$/.test(name) || /^appendall(text|lines)/.test(name)) {
      if (args[0]) {
        if (given) this.write([args[0]], given, ctx);
        else this.writeText({ v: args[0], p: null }, { kind: 'text', text: args[1] || '' }, name.startsWith('append'), ctx);
      }
      return '';
    }
    if (/^read(all(text|bytes|lines))(async)?$/.test(name)) { const f = args[0] ? this.tainted(args[0], ctx) : null; return f ? this.markFor(f) : flow.unknown(); }
    if (name === 'extracttodirectory') { const f = args[0] ? this.tainted(args[0], ctx) : null; if (f && args[1]) this.plant(flow.resolve(args[1]), f.kind === 'archive' ? { ...f, kind: f.from } : f, ctx); return ''; }
    if (name === 'copyto' || name === 'saveas') { if (held && args[0]) this.write([args[0]], held, ctx); return ''; }
    if (type && /^(copy|move)$/.test(name) && args.length > 1) { this.copy(name, [{ v: name, p: null }, { v: args[0], p: null }, { v: args[1], p: null }], args, ctx); return ''; }
    if (type && name === 'delete' && args[0]) { this.clear([args[0]], ctx); return ''; }
    if (name === 'combine' || (name === 'join' && type && /path$/i.test(type[1]))) return args.join('/');
    if (name === 'gettemppath') return '/tmp';
    if (name === 'getcurrentdirectory') return flow.cwd;
    if (name === 'gettempfilename' || name === 'getrandomfilename' || name === 'newguid') return flow.unknown();
    if (name === 'getenvironmentvariable' && args[0]) return this.psVariable(`env:${args[0].toLowerCase()}`);
    if (name === 'getfullpath' || name === 'getunresolvedproviderpathfrompspath') return args[0] || flow.unknown();
    if (name === 'getfilename') return args[0] ? flow.baseName(args[0]) : flow.unknown();
    if (name === 'frombase64string') return this.markFor(given && given.kind !== 'text' ? given : { kind: 'decode' });
    if (SAME.has(name) || type) {
      if (held && held.kind !== 'text') return on;
      if (given) return this.markFor({ ...given });
      if (name === 'tostring' || name === 'trim') return on;
    }
    if (/^(new)$/.test(name) && given) return this.markFor({ ...given });
    return held ? on : flow.unknown();
  },

  urlWords(url) { return this.wordsOfUrls([url]); },

  // A command's words as values, with hash tables spread out.
  psArguments(words) {
    const out = [];
    for (const w of words) {
      const p = w.parts.length === 1 ? w.parts[0] : null;
      if (p && p.k === 'splat') {
        for (const [name, text] of this.flow.tables.get(p.name) || []) out.push({ v: `-${name}`, p: null, takes: true }, { v: this.psEval(text), p: null });
        continue;
      }
      const v = this.psValue(w);
      const named = !w.quoted && p && p.k === 'lit' ? /^(-[A-Za-z]\w*):$/.exec(v) : null;
      out.push({ v: named ? named[1] : v, p: null, takes: /^-[a-z]/i.test(v) && !w.quoted });
    }
    return out;
  },

  psNamed(args, names) {
    for (let i = 0; i < args.length; i++) {
      const m = /^-([A-Za-z]+)(?::([\s\S]+))?$/.exec(args[i].v);
      if (m && names.some((n) => n.startsWith(m[1].toLowerCase()))) return m[2] || (args[i + 1] ? args[i + 1].v : undefined);
    }
    return undefined;
  },

  psRedirect(redirs, out, ctx) {
    let kept = out;
    for (const r of redirs) {
      if (!r.target || r.fd !== '1') continue;
      const to = this.psValue(r.target);
      if (to) {
        if (out && out.kind === 'text') this.writeText({ v: to, p: null }, out, r.op === '>>', ctx);
        else if (out) this.write([to], out, ctx);
        else if (r.op === '>') this.clear([to], ctx);
      }
      kept = null;
    }
    return kept;
  },

  // Run what a value holds: a script block, text, or the path of a script.
  psRunValue(v, how, input) {
    const flow = this.flow;
    const ctx = this.now;
    const n = flow.numberOf(v);
    if (n !== null && flow.blocks.has(n)) return this.psBlock(flow.blocks.get(n), input, null);
    const held = this.outputOf({ v });
    if (held) { this.report(held, how); return null; }
    this.report(this.tainted(v, ctx), how);
    return null;
  },

  psOutputOf(out) { return out && out.kind !== 'text' ? this.markFor(out) : out ? out.text : this.flow.unknown(); },

  // A block is read where it stands. It runs in a scope of its own, but may set what is outside it.
  psBlock(text, input, item, branch = false) {
    const outer = this.item;
    const ctx = this.ctx;
    if (item !== null && item !== undefined) this.item = item; else if (input) this.item = this.markFor(input);
    if (branch) this.ctx = { parent: ctx, depth: ctx.depth + 1 };
    if (this.nesting >= 8) return this.nested(text, input, 'powershell');
    this.nesting++;
    this.flow.spendText(text.length);
    const kept = this.keep();
    this.lang = 'powershell';
    try { return this.runPowerShell(text, input); } finally { Object.assign(this, kept); this.nesting--; this.item = outer; this.ctx = ctx; }
  },

  // Start-Process and its relatives: a program and one string or list of arguments.
  psLaunch(file, list, ctx, how) {
    const split = (list || '').split(NULS).map((s, i) => (i % 2 ? [`${NULS}${s}${NULS}`] : s.replace(/[,\n]+/g, ' ')));
    const text = split.map((s) => (Array.isArray(s) ? s[0] : s)).join('');
    const args = (text.match(/"[^"]*"|'[^']*'|[^\s"']+/g) || []).slice(0, 100).map((a) => ({ v: a.replace(/^(["'])(.*)\1$/, '$2'), p: null }));
    const own = this.tainted(file, ctx);
    if (own) { if (/\.(\w+)$/.test(file) ? !/\.(html?|pdf|txt|md|png|jpe?g|csv|json|log|xml|xlsx?|docx?|zip)$/i.test(file) : true) this.report(own, how); return null; }
    return this.stage([{ v: file, p: null }, ...args], null, ctx, how);
  },

  // One pipeline stage. `input` is a download on the pipe, `object` any other value on it.
  psStatement(words, input, object, ctx, how, defined) {
    const flow = this.flow;
    if (!words.length) return input;
    const head = words[0];
    const one = head.parts.length === 1 ? head.parts[0] : null;
    let bare = one && one.k === 'lit' && !head.quoted ? one.v.toLowerCase() : null;

    if (bare === 'function' || bare === 'filter') {
      const block = words.find((w) => w.parts[0].k === 'block');
      const name = words[1] && words[1].parts[0].k === 'lit' ? words[1].parts[0].v.toLowerCase().replace(/^(global|script):/, '') : null;
      if (block && name) {
        const { params: written, rest: body } = splitParams(block.parts[0].text);
        const params = words[1].parts[1] && words[1].parts[1].k === 'sub' ? words[1].parts[1].text : (words[2] && words[2].parts[0].k === 'sub' ? words[2].parts[0].text : written);
        const fn = { body, lang: 'powershell', called: false, active: false, params: [...params.replace(/=[^,]*/g, '').matchAll(/\$(\w+)/g)].map((m) => m[1].toLowerCase()).slice(0, 20) };
        flow.functions.set(name, fn);
        defined.push(fn);
      }
      return null;
    }
    if (bare === 'return' || bare === 'throw') return words.length > 1 ? this.psStatement(words.slice(1), input, object, ctx, how, defined) : null;
    if (bare === 'param' || bare === 'class') return null;
    if (bare === 'foreach' && !input && object === null && words[1] && words[1].parts[0].k === 'sub') {
      const m = /^\s*\$(\w+)\s+in\s+([\s\S]+)$/i.exec(words[1].parts[0].text);
      if (m) {
        const items = this.psEval(m[2]);
        const held = this.outputOf({ v: items });
        const each = flow.unknown();
        if (held) flow.markTaint.set(flow.numberOf(each), held);
        else flow.choices.set(flow.numberOf(each), items.split(',').slice(0, 20));
        flow.assign(m[1].toLowerCase(), each);
        this.now = ctx;
      }
    }
    if (bare && CONTROL.has(bare) && !(bare === 'foreach' && (input || object !== null))) {
      let out = null;
      for (const w of words) {
        for (const p of w.parts) {
          if (p.k === 'sub' && !(bare === 'foreach')) this.psEval(p.text);
          else if (p.k === 'block') { const r = this.psBlock(p.text, null, null, !['try', 'finally', 'begin', 'process', 'end'].includes(bare)); out = out || r; }
          this.now = ctx;
        }
      }
      return out;
    }

    // `& $x …` and `. $x …`
    let called = false;
    if (bare === '&' || bare === '.') { called = true; words = words.slice(1); if (!words.length) return null; bare = null; }
    const isExpression = !called && (words[0].quoted || words[0].parts[0].k !== 'lit' || /^\[/.test(words[0].parts[0].v));
    if (isExpression) {
      const only = words[0].parts;
      if (words.length === 1 && only.length === 1 && only[0].k === 'block') return null;
      const v = this.psExpression(words);
      this.now = ctx;
      this.value1 = v;
      const held = this.outputOf({ v });
      if (held) return held;
      return /\0/.test(v) && !this.hasTaint(v) ? null : { kind: 'text', text: v };
    }

    let argv = this.psArguments(words);
    this.now = ctx;
    this.how = how;
    if (called) {
      const n = flow.numberOf(argv[0].v);
      if (n !== null && flow.blocks.has(n)) return this.psBlock(flow.blocks.get(n), input, null);
    }
    const names = binaryNames(argv[0].v);
    const name = names[0] || '';
    const args = argv.slice(1);
    const blocks = args.map((a) => flow.blocks.get(flow.numberOf(a.v))).filter((b) => b !== undefined);
    const fn = flow.functions.get(argv[0].v.toLowerCase());
    if (fn) {
      const saved = [];
      let n = 0;
      for (let i = 0; i < args.length; i++) {
        const m = /^-(\w+)$/.exec(args[i].v);
        const p = m && args[i].takes ? fn.params.find((x) => x.startsWith(m[1].toLowerCase())) : fn.params[n++];
        if (m && args[i].takes) i++;
        if (p && args[i]) { saved.push(p); flow.assign(p, args[i].v); }
      }
      return this.callFunction(fn, argv, input);
    }

    if (RUNS_BLOCKS.has(name)) {
      const file = /^(invoke-command|icm|start-job|sajb|start-threadjob)$/.test(name) ? this.psNamed(args, ['filepath']) : undefined;
      if (file !== undefined) this.report(this.tainted(file, ctx), how);
      if (blocks.length) {
        let out = null;
        for (const b of blocks) { const r = this.psBlock(b, input, object); out = out || r; this.now = ctx; }
        return /^(where|\?)/.test(name) ? input : out;
      }
      if (/^(foreach|%|where|\?|measure)/.test(name)) { this.value1 = object; return input; }
    }
    if (name === 'invoke-expression' || name === 'iex') {
      if (!input && object !== null && args.length === 0) return this.stage([argv[0], { v: object, p: null }], null, ctx, how);
      return this.stage(argv, input, ctx, how);
    }
    if (name === 'start-process' || name === 'saps' || name === 'start') {
      const plain = args.filter((a, i) => !(a.takes || (args[i - 1] && args[i - 1].takes && !/^-(wait|passthru|nonewwindow|usenewenvironment)$/i.test(args[i - 1].v))));
      const file = this.psNamed(args, ['filepath', 'path']) || (plain[0] && plain[0].v);
      const list = this.psNamed(args, ['argumentlist', 'args']);
      return file ? this.psLaunch(file, list !== undefined ? list : plain.slice(1).map((a) => a.v).join(' '), ctx, how) : null;
    }
    if (name === 'invoke-item' || name === 'ii') { if (args[0]) this.psLaunch(args[args.length - 1].v, '', ctx, how); return null; }
    if (name === 'import-module' || name === 'ipmo' || name === 'add-type' || name === 'using') {
      for (const a of args) this.report(this.tainted(a, ctx) || (name === 'add-type' ? this.heldBy(a) : null), how);
      return null;
    }
    if (/^(set-content|sc|out-file|add-content|ac|tee-object|tee|new-item|ni)$/.test(name)) return this.psWrite(name, args, input, object, ctx);
    if (/^(set-variable|sv|new-variable|nv)$/.test(name)) {
      const plain = args.filter((a) => !a.takes).map((a) => a.v);
      const to = this.psNamed(args, ['name']) || plain[0];
      const value = this.psNamed(args, ['value']) || (this.psNamed(args, ['name']) ? undefined : plain[1]);
      if (to) flow.assign(to.toLowerCase(), value !== undefined ? value : this.markFor(input));
      return null;
    }
    if (/^(get-content|gc|cat|type)$/.test(name)) {
      for (const a of args) { const f = this.tainted(a, ctx); if (f) return f; }
      return null;
    }
    if (/^(get-childitem|gci|dir|ls)$/.test(name)) {
      const plain = args.filter((a, i) => !a.takes && !(args[i - 1] && args[i - 1].takes && !/^-(recurse|r|file|force|directory|s)$/i.test(args[i - 1].v)));
      const dir = this.psNamed(args, ['path', 'literalpath']) || (plain[0] ? plain[0].v : '.');
      const filter = this.psNamed(args, ['filter', 'include']);
      this.value1 = filter || !/[*?]|\.\w{1,4}$/.test(dir) ? `${dir}/${filter || '*'}` : dir;
      return null;
    }
    if (/^(get-item|gi|resolve-path|rvpa|join-path|split-path|get-command|gcm|select-object|select|sort-object|sort)$/.test(name) && !input) {
      this.value1 = /^(select|sort)/.test(name) ? object : /^(get-command|gcm)$/.test(name) ? null : (args.find((a) => !a.takes) || { v: null }).v;
      return null;
    }
    if (/^(write-output|echo|write)$/.test(name)) {
      const values = args.filter((a) => !a.takes);
      if (values.length === 1) { this.value1 = values[0].v; return this.outputOf(values[0]) || { kind: 'text', text: values[0].v }; }
      return { kind: 'text', text: values.map((a) => a.v).join('\n') };
    }
    if (/^(write-host|write-verbose|write-warning|write-error|out-null|write-information)$/.test(name)) return null;
    // `'x.ps1' | Remove-Item` and the like take their file from the pipe.
    if (object !== null && !input && /^(remove-item|ri|rm|del|copy-item|cp|copy|move-item|mv|move|expand-archive)$/.test(name) && !args.some((a) => !a.takes)) argv = [argv[0], { v: object, p: null }, ...args];
    const cmdlet = /^(remove-item|ri|rm|del|erase|copy-item|cpi|cp|copy|move-item|mi|mv|move|rename-item|ren|rni)$/.test(name);
    if (cmdlet) argv = this.psPaths(argv);
    return this.stage(argv, input, ctx, how);
  },

  // Whether a string has a download somewhere in it, as `"& { $(irm …) }"` does.
  hasTaint(v) {
    const parts = v.split(NULS);
    for (let i = 1; i < parts.length; i += 2) if (this.flow.markTaint.has(parts[i])) return true;
    return false;
  },

  heldBy(x) { const t = this.outputOf(x); return t && t.kind !== 'text' ? t : null; },

  // `-Path a, b -Destination c -Exclude d`: the files, and then the options that matter.
  psPaths(argv) {
    const out = [argv[0]];
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a.takes && /^-(exclude|include|filter|erroraction|ea|credential|tosession|fromsession)$/i.test(a.v)) { i++; continue; }
      if (a.takes && /^-(force|recurse|r|passthru|confirm|whatif|container)(:|$)/i.test(a.v)) continue;
      if (!a.takes && a.v.includes(',') && !(argv[i - 1].takes && /^-dest/i.test(argv[i - 1].v))) { out.push(...a.v.split(',').slice(0, 50).map((v) => ({ v, p: null }))); continue; }
      out.push(a.takes && /^-(path|literalpath|newname)$/i.test(a.v) ? null : a);
    }
    return out.filter(Boolean);
  },

  psWrite(name, args, input, object, ctx) {
    const plain = args.filter((a, i) => !a.takes && !(args[i - 1] && args[i - 1].takes && !/^-(force|append|nonewline|passthru|noclobber)$/i.test(args[i - 1].v)));
    const named = this.psNamed(args, ['filepath', 'path', 'literalpath']);
    const to = named !== undefined ? named : plain.length ? plain.shift().v : undefined;
    let value = this.psNamed(args, ['value', 'inputobject']);
    if (value === undefined && plain.length && !name.startsWith('new') && name !== 'ni') value = plain[0].v;
    if (to === undefined) return null;
    const targets = to.split(',').slice(0, 20).map((v) => ({ v, p: null }));
    const held = value !== undefined ? this.outputOf({ v: value }) : input;
    const append = /^(add-content|ac)$/.test(name) || args.some((a) => /^-append$/i.test(a.v));
    if (held && held.kind !== 'text') this.write(targets, held, ctx);
    else {
      const text = held ? held.text : value !== undefined ? value : object;
      if (/^(new-item|ni)$/.test(name)) this.value1 = to;
      if (text === null && /^(new-item|ni)$/.test(name)) return null;
      if (text === null || text === undefined) { if (!append) this.clear(targets, ctx); } else for (const t of targets) this.writeText(t, { kind: 'text', text }, append, ctx);
    }
    return name.startsWith('tee') ? input : null;
  },
};
