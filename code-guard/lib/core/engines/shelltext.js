// GENERATED FILE - do not edit here. Your change will be overwritten.
// Source of truth: agent-guards/engines/shelltext.js
// Regenerate: node scripts/sync-shared.js
// Taking a shell command's text apart before anything reads it as commands: heredoc bodies, comments, $IFS.
//
// Shared by the pipeline reader (shellcmd.js) and the file tracker (shellflow.js), which have to agree on
// where a command ends and a document begins.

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
//
// Given a `bodies` array, each `<<WORD` comes back as `<<` and a numbered mark, and the body it stands for is
// added to the array, for a reader that wants to know what a command was fed.
const BODY_MARK = String.fromCharCode(1);
function readHeredocs(command, bodies = null) {
  const text = bodies ? String(command || '').split(BODY_MARK).join('') : String(command || '');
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
      if (found.delimiter) {
        pending.push(found);
        if (bodies) {
          found.at = bodies.push({ text: '', quoted: found.quoted }) - 1;
          kept.push(text.slice(from, i + 2), `${BODY_MARK}${found.at}${BODY_MARK} `);
          from = found.end;
        }
      }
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
      if (bodies) bodies[doc.at].text = doc.stripTabs ? text.slice(start, stop).replace(/^\t+/gm, '') : text.slice(start, stop);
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

module.exports = { readHeredocs, stripComments, expandIfs, isEscapedQuote, BODY_MARK };
