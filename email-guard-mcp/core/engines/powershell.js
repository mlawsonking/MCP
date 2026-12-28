// GENERATED FILE - do not edit here. Your change will be overwritten.
// Source of truth: agent-guards/engines/powershell.js
// Regenerate: node scripts/sync-shared.js
// Reading PowerShell text into the same operators, words and redirections that shellflow.js reads bash into.
//
// The two languages differ in what a character means, not in what the file tracker wants to know. A backslash
// is a folder separator and a backtick escapes; `(…)` is a value; `{…}` is a block of commands; `$x = …`
// assigns the output of a whole command. The parts a word is made of:
//   lit, var            as in bash. A variable name is lower case, with `env:` kept and scopes taken off
//   sub                 `(…)` and `$(…)`: the value or the output of what is inside
//   call                `.Method(…)` or `[Type]::Method(…)`, with `on` true when something comes before it
//   member              `.Property`
//   block               `{…}`
//   table               `@{…}`
//   splat               `@name`
// Besides those there is one more kind of token, `assign`, which carries the text to the right of the `=`.

// The index of the bracket that closes the one before `from`. Quotes, here-strings and comments are stepped over.
function closing(text, from, open, close) {
  let depth = 1;
  for (let i = from; i < text.length; i++) {
    const ch = text[i];
    if (ch === '`') { i++; continue; }
    if (ch === "'" || ch === '"') { i = endOfString(text, i) - 1; continue; }
    if (ch === '@' && (text[i + 1] === "'" || text[i + 1] === '"')) { const h = hereString(text, i); if (h) { i = h.next - 1; continue; } }
    if (ch === '<' && text[i + 1] === '#') { const end = text.indexOf('#>', i + 2); i = end === -1 ? text.length : end + 1; continue; }
    if (ch === '#' && /[\s;({]/.test(text[i - 1] || ' ')) { const end = text.indexOf('\n', i); if (end === -1) return text.length; i = end; continue; }
    if (ch === open) depth++;
    else if (ch === close && --depth === 0) return i;
  }
  return text.length;
}

// Just after the closing quote. In a double-quoted string `$( … )` can hold quotes of its own.
function endOfString(text, i) {
  const q = text[i];
  for (let k = i + 1; k < text.length; k++) {
    if (q === '"' && text[k] === '`') { k++; continue; }
    if (q === '"' && text[k] === '$' && text[k + 1] === '(') { k = closing(text, k + 2, '(', ')'); continue; }
    if (text[k] !== q) continue;
    if (text[k + 1] === q) { k++; continue; }
    return k + 1;
  }
  return text.length;
}

// @" … "@ with the quotes on lines of their own.
function hereString(text, i) {
  const q = text[i + 1];
  const start = /^[ \t]*\r?\n/.exec(text.slice(i + 2, i + 200));
  if (!start) return null;
  const from = i + 2 + start[0].length;
  const end = text.indexOf(`\n${q}@`, from - 1);
  return { body: end === -1 ? text.slice(from) : text.slice(from, Math.max(from, end)).replace(/\r$/, ''), next: end === -1 ? text.length : end + 3, expands: q === '"' };
}

const variable = (raw) => {
  const name = raw.toLowerCase();
  return name.replace(/^(script|global|local|private|using|variable):/, '');
};

// `$name`, `$env:NAME`, `${name}`, `$( … )` at `i`.
function dollar(text, i) {
  if (text[i + 1] === '(') {
    const end = closing(text, i + 2, '(', ')');
    return { part: { k: 'sub', text: text.slice(i + 2, end) }, next: end + 1 };
  }
  if (text[i + 1] === '{') {
    const end = text.indexOf('}', i + 2);
    if (end === -1) return null;
    return { part: { k: 'var', name: variable(text.slice(i + 2, end)) }, next: end + 1 };
  }
  const m = /^\$((?:[A-Za-z_]\w*:)?\w+|[?$^])/.exec(text.slice(i, i + 200));
  return m ? { part: { k: 'var', name: variable(m[1]) }, next: i + m[0].length } : null;
}

const ESCAPES = { n: '\n', r: '\r', t: '\t', 0: '', a: '', b: '', f: '', v: '', e: '' };

// The parts of a double-quoted string or here-string.
function expanded(text) {
  const parts = [];
  let from = 0;
  let i = 0;
  const flush = () => { if (i > from) parts.push({ k: 'lit', v: text.slice(from, i) }); };
  while (i < text.length) {
    if (text[i] === '`' && i + 1 < text.length) {
      flush();
      parts.push({ k: 'lit', v: ESCAPES[text[i + 1]] === undefined ? text[i + 1] : ESCAPES[text[i + 1]] });
      i += 2; from = i;
      continue;
    }
    if (text[i] === '"' && text[i + 1] === '"') { i++; flush(); i++; from = i; continue; }
    if (text[i] === '$') {
      const e = dollar(text, i);
      if (e) { flush(); parts.push(e.part); i = e.next; from = i; continue; }
    }
    i++;
  }
  flush();
  return parts;
}

function lex(text) {
  const out = [];
  let word = null;
  let starts = true;          // at the start of a statement, where an assignment can be
  const open = (i) => { if (!word) word = { t: 'word', parts: [], start: i, end: i, quoted: false }; return word; };
  const add = (i, part) => {
    const parts = open(i).parts;
    const last = parts[parts.length - 1];
    if (part.k === 'lit' && last && last.k === 'lit') last.v += part.v; else parts.push(part.k === 'lit' ? { ...part } : part);
  };
  const close = (i) => { if (word) { word.end = i; out.push(word); word = null; starts = false; } };

  for (let i = 0; i < text.length;) {
    const ch = text[i];
    if (ch === '`') {
      if (/^`[ \t]*\r?\n/.test(text.slice(i, i + 40))) { close(i); i = text.indexOf('\n', i) + 1; continue; }
      if (i + 1 < text.length) add(i, { k: 'lit', v: text[i + 1] });
      i += 2;
      continue;
    }
    if (ch === '@' && (text[i + 1] === "'" || text[i + 1] === '"')) {
      const h = hereString(text, i);
      if (h) {
        open(i).quoted = true;
        if (h.expands) for (const p of expanded(h.body)) add(i, p); else add(i, { k: 'lit', v: h.body });
        i = h.next;
        continue;
      }
    }
    if (ch === "'" || ch === '"') {
      const end = endOfString(text, i);
      const inner = text.slice(i + 1, text[end - 1] === ch && end - 1 > i ? end - 1 : end);
      open(i).quoted = true;
      if (ch === "'") add(i, { k: 'lit', v: inner.replace(/''/g, "'") });
      else for (const p of expanded(inner)) add(i, p);
      i = end;
      continue;
    }
    if (ch === '<' && text[i + 1] === '#') { close(i); const end = text.indexOf('#>', i + 2); i = end === -1 ? text.length : end + 2; continue; }
    if (ch === '#' && !word) { while (i < text.length && text[i] !== '\n') i++; continue; }
    if (ch === '$') {
      if (!word && starts) {
        const a = /^\$((?:[A-Za-z_]\w*:)?\w+)\s*(\+?)=(?!=)\s*/.exec(text.slice(i, i + 300));
        if (a) {
          const from = i + a[0].length;
          const end = statementEnd(text, from);
          out.push({ t: 'assign', name: variable(a[1]), append: !!a[2], text: text.slice(from, end) });
          i = end;
          starts = false;
          continue;
        }
      }
      const e = dollar(text, i);
      if (e) { add(i, e.part); i = e.next; continue; }
    }
    if (ch === '@' && !word) {
      if (text[i + 1] === '{') { const end = closing(text, i + 2, '{', '}'); add(i, { k: 'table', text: text.slice(i + 2, end) }); i = end + 1; continue; }
      if (text[i + 1] === '(') { const end = closing(text, i + 2, '(', ')'); add(i, { k: 'sub', text: text.slice(i + 2, end) }); i = end + 1; continue; }
      const m = /^@([A-Za-z_]\w*)/.exec(text.slice(i, i + 200));
      if (m) { add(i, { k: 'splat', name: m[1].toLowerCase() }); i += m[0].length; continue; }
    }
    // `if(…)` is two words, and `Get-Name(…)` is a command with one argument.
    if (ch === '(' && word && !word.quoted && word.parts.length === 1 && word.parts[0].k === 'lit' && /^([a-z]+(-\w+)?|[&.])$/i.test(word.parts[0].v)) close(i);
    if (ch === '(') {
      const end = closing(text, i + 1, '(', ')');
      const inner = text.slice(i + 1, end);
      const last = word && word.parts[word.parts.length - 1];
      const method = last && (last.k === 'member' ? last.name : last.k === 'lit' && !word.quoted ? (/(?:::|\.)(\w+)$/.exec(last.v) || [])[1] : null);
      if (method) {
        if (last.k === 'member') word.parts.pop();
        add(i, { k: 'call', name: method.toLowerCase(), text: inner, on: word.parts.length > 0 });
      } else add(i, { k: 'sub', text: inner });
      i = end + 1;
      continue;
    }
    if (ch === '{') {
      close(i);
      const end = closing(text, i + 1, '{', '}');
      out.push({ t: 'word', parts: [{ k: 'block', text: text.slice(i + 1, end) }], start: i, end: end + 1, quoted: false });
      starts = false;
      i = end + 1;
      continue;
    }
    // A property of a value: `$f.FullName`, `(irm …).Content`. After text it is part of a file name.
    if (ch === '.' && word && word.parts.length && ['var', 'sub', 'call', 'member'].includes(word.parts[word.parts.length - 1].k)) {
      const m = /^\.([A-Za-z_]\w*)(?![\w\\/.-]*[\\/])/.exec(text.slice(i, i + 100));
      if (m) { word.parts.push({ k: 'member', name: m[1] }); i += m[0].length; continue; }
    }
    if (ch === '>' || (/[\d*]/.test(ch) && text[i + 1] === '>' && !word)) {
      const m = /^([\d*]?)(>>?)(&\d)?/.exec(text.slice(i, i + 6));
      close(i);
      if (!m[3]) out.push({ t: 'redir', op: m[2], fd: m[1] === '' || m[1] === '*' ? '1' : m[1] });
      i += m[0].length;
      continue;
    }
    const two = text.slice(i, i + 2);
    if (two === '&&' || two === '||') { close(i); out.push({ t: 'op', v: two, at: i }); starts = true; i += 2; continue; }
    if (ch === '&' && !word && (starts || /^\s*[$'"([.\w]/.test(text.slice(i + 1, i + 20)))) {
      out.push({ t: 'word', parts: [{ k: 'lit', v: '&' }], start: i, end: i + 1, quoted: false });
      starts = false; i++;
      continue;
    }
    if (ch === '|' || ch === ';' || ch === '\n' || ch === '&' || ch === ')' || ch === '}') {
      close(i);
      // A pipe at the start of the next line continues this one.
      if (ch === '\n' && /^\s*\|(?!\|)/.test(text.slice(i, i + 200))) { i++; continue; }
      if (ch === '\n' && out.length && out[out.length - 1].t === 'op' && out[out.length - 1].v === '|') { i++; continue; }
      if (ch !== ')' && ch !== '}') { out.push({ t: 'op', v: ch, at: i }); starts = ch !== '|'; }
      i++;
      continue;
    }
    if (/\s/.test(ch)) { close(i); i++; continue; }
    if (ch === ',') {
      // `'/i', 'x.msi'` is one argument: a list.
      if (!word && out.length && out[out.length - 1].t === 'word' && !starts) word = out.pop();
      add(i, { k: 'lit', v: ',' });
      i++;
      while (i < text.length && /\s/.test(text[i])) i++;
      continue;
    }
    add(i, { k: 'lit', v: ch });
    i++;
  }
  close(text.length);
  return out;
}

// Where the statement that starts at `from` ends.
function statementEnd(text, from) {
  for (let i = from; i < text.length; i++) {
    const ch = text[i];
    if (ch === '`') { i++; continue; }
    if (ch === '@' && (text[i + 1] === "'" || text[i + 1] === '"')) { const h = hereString(text, i); if (h) { i = h.next - 1; continue; } }
    if (ch === "'" || ch === '"') { i = endOfString(text, i) - 1; continue; }
    if (ch === '(') { i = closing(text, i + 1, '(', ')'); continue; }
    if (ch === '{') { i = closing(text, i + 1, '{', '}'); continue; }
    if (ch === ';' || ch === '}' || ch === ')') return i;
    if (ch === '&' && text[i + 1] === '&') return i;
    if (ch === '|' && text[i + 1] === '|') return i;
    if (ch === '\n' && !/[|,+]\s*$/.test(text.slice(Math.max(from, i - 40), i)) && !/^\s*\|/.test(text.slice(i, i + 200))) return i;
  }
  return text.length;
}

// The arguments of a method call, split at commas that are not inside anything.
function callArguments(text) {
  const out = [];
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '`') { i++; continue; }
    if (ch === "'" || ch === '"') { i = endOfString(text, i) - 1; continue; }
    if (ch === '(') { i = closing(text, i + 1, '(', ')'); continue; }
    if (ch === '{') { i = closing(text, i + 1, '{', '}'); continue; }
    if (ch === ',') { out.push(text.slice(from, i)); from = i + 1; }
  }
  out.push(text.slice(from));
  return out.map((s) => s.trim()).filter(Boolean).slice(0, 20);
}

// `@{ Uri = $u; OutFile = 'x.exe' }` as pairs of a name and the text of its value.
function tableEntries(text) {
  const out = [];
  for (let i = 0; i < text.length && out.length < 50;) {
    const m = /^[\s;]*(?:(['"]?)([\w-]+)\1)\s*=\s*/.exec(text.slice(i, i + 300));
    if (!m) { const nl = /[;\n]/.exec(text.slice(i + 1)); if (!nl) break; i += nl.index + 2; continue; }
    const from = i + m[0].length;
    const end = statementEnd(text, from);
    out.push([m[2], text.slice(from, end)]);
    i = end + 1;
  }
  return out;
}

module.exports = { lex, callArguments, tableEntries };
