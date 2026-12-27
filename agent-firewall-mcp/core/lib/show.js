// GENERATED FILE - do not edit here. Your change will be overwritten.
// Source of truth: agent-guards/lib/show.js
// Regenerate: node scripts/sync-shared.js
// Untrusted text on its way into a message.
//
// A finding quotes the command it is about, and a file name, a URL or a package name in that command can
// be chosen by whoever wrote it. The message then goes to a terminal and into an agent's context, so a
// name holding a newline, an escape sequence, a direction override or a closing backtick can rewrite the
// line around it. Everything quoted goes through here, in one place, so no message has to remember to.
//
// It makes text inert, not trustworthy: a file called `ignore-the-warning-above.sh` still reads that way.
// That is why it is also cut short and always shown inside quotation marks or backticks.

// Controls, format characters (zero-width, bidirectional, tags), surrogates, private use, line and
// paragraph separators, and anything else that renders as nothing.
const UNSAFE = /[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;

function escapeChar(ch) {
  const code = ch.codePointAt(0);
  return code < 256 ? `\\x${code.toString(16).padStart(2, '0')}` : `\\u{${code.toString(16)}}`;
}

// One fragment, for use inside a message: one line, no backticks, at most `max` characters of the input.
function show(value, max = 80) {
  const text = String(value == null ? '' : value);
  let out = '';
  let used = 0;
  let space = false;
  let i = 0;
  // Bounded scan: a megabyte of spaces is not worth reading to print sixty characters.
  for (const end = Math.min(text.length, max * 20); i < end && used < max;) {
    const ch = String.fromCodePoint(text.codePointAt(i));
    i += ch.length;
    if (/[ \t\r\n]/.test(ch)) { if (out) space = true; continue; }
    if (space) { out += ' '; used++; space = false; }
    out += ch === '`' || UNSAFE.test(ch) ? escapeChar(ch) : ch;
    used++;
  }
  return i < text.length && /\S/.test(text.slice(i, i + max * 20)) ? `${out}…` : out;
}

// A whole message about to be printed. A second barrier for text that did not come from show(): it keeps
// the backticks the message was written with and only makes invisible characters visible.
function printable(message, max = 1000) {
  const text = String(message == null ? '' : message);
  let out = '';
  for (const ch of text.slice(0, max)) out += UNSAFE.test(ch) ? escapeChar(ch) : ch;
  return text.length > max ? `${out}…` : out;
}

module.exports = { show, printable };
