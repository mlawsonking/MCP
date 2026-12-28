// GENERATED FILE - do not edit here. Your change will be overwritten.
// Source of truth: agent-guards/engines/shellwords.js
// Regenerate: node scripts/sync-shared.js
// The vocabulary both shell readers share: which words are interpreters, fetchers, decoders and
// prefixes, and how a command name can be spelled. It lives apart from the parsers so the pipeline
// reader (shellcmd.js) and the file tracker (shellflow.js) cannot disagree about what `curl` is.

const SHELLS = new Set(['sh', 'bash', 'zsh', 'ksh', 'dash', 'ash', 'fish', 'csh', 'tcsh']);
const INTERPRETERS = new Set([...SHELLS, 'iex', 'invoke-expression', 'python', 'python3', 'perl', 'ruby', 'node']);

// Interpreters that run what arrives on stdin, including the version-suffixed spellings that a
// fixed list always misses: python3.12, node20, php8.2.
const INTERPRETER_PATTERN = /^(sh|bash|zsh|ksh|dash|fish|csh|tcsh|ash|busybox|python|perl|ruby|node|deno|bun|php|lua|tclsh|wish|rscript|osascript|pwsh|powershell|iex|invoke-expression|wsl)[\d.]*$/;
function isInterpreter(name) {
  return INTERPRETERS.has(name) || INTERPRETER_PATTERN.test(name);
}
function isShell(name) {
  return SHELLS.has(String(name).replace(/[\d.]+$/, ''));
}

// `bash -c`, and the same flag bundled with others: `bash -lc`, `sh -exc`.
const SHELL_PROGRAM_FLAG = /^-[a-zA-Z]*c$/;

// Builtins that run whatever their argument turns out to be.
const EVAL_BUILTINS = new Set(['eval', 'source', '.', 'iex', 'invoke-expression']);

// Trim a set of characters from the end by walking back. `/[\s;&]+$/` looks equivalent and is
// quadratic on a long run of spaces in the middle of a line.
function trimEnd(text, chars) {
  let end = text.length;
  while (end > 0 && chars.includes(text[end - 1])) end--;
  return text.slice(0, end);
}

// A command name can be spelled `bash`, `b"a"sh`, `b\ash` or `/usr/bin/bash`. Quotes are already
// gone by the time a token arrives here. Path-stripping and backslash-unescaping disagree about
// `b\ash` (one reads the backslash as a directory separator, the other as an escape), so both
// readings are returned and a match on either counts. Guessing wrong in the other direction would
// mean missing a real one.
function binaryNames(token) {
  const raw = String(token);
  const clean = (s) => s.replace(/\.(exe|cmd|bat|ps1)$/i, '').toLowerCase();
  const asPath = clean(raw.replace(/^.*[\\/]/, ''));
  const asEscaped = clean(raw.replace(/\\(.)/g, '$1').replace(/^.*[\\/]/, ''));
  return [...new Set([asPath, asEscaped])].filter(Boolean);
}

// Words that stand in front of the command without being the command. `sudo bash`, `then curl …`
// inside an if, `( bash )`, `timeout 30 bash`, `xargs -0 bash -c`: in every one of them the thing
// that runs is further along the line, and reading the first word gets the wrong answer.
const GROUPING = new Set([
  'if', 'then', 'else', 'elif', 'fi', 'do', 'done', 'while', 'until', 'for', 'case', 'esac',
  'time', '!', '{', '}', '(', ')',
]);

// Each wrapper with the flags of its own that take a separate value. `sudo -u deploy bash` runs bash,
// and without this the user name was read as the command. `args` counts the plain arguments that come
// before the command (`chroot /mnt bash`).
const WRAPPERS = new Map(Object.entries({
  sudo: { values: 'ughpCrtUDRT' }, doas: { values: 'uC' }, env: { values: 'uC' }, nohup: {}, setsid: {},
  stdbuf: { values: 'ioe' }, nice: { values: 'n' }, ionice: { values: 'cnp' }, timeout: { values: 'ks' },
  command: {}, builtin: {}, exec: { values: 'a' }, xargs: { values: 'ILnPdaEs' }, script: {}, unbuffer: {},
  chroot: { args: 1 }, runuser: { values: 'ug' }, su: {}, strace: { values: 'eopsu' }, watch: { values: 'n' },
  'systemd-run': {}, caffeinate: { values: 't' }, winpty: {}, fakeroot: {}, unshare: {}, screen: { values: 'Schpstx' }, flock: { args: 1, values: 'wE' },
}));

// The long spellings, for all of them together: none means one thing to one wrapper and another to the next.
const LONG_VALUE_FLAGS = new Set([
  '--user', '--group', '--host', '--prompt', '--close-from', '--chdir', '--chroot', '--role', '--type', '--command-timeout', '--other-user',
  '--unset', '--signal', '--kill-after', '--adjustment', '--input', '--output', '--error', '--class', '--classdata', '--interval',
  '--max-args', '--max-procs', '--max-chars', '--delimiter', '--arg-file', '--process-slot-var', '--timeout', '--wait', '--conflict-exit-code',
  '--unit', '--property', '--uid', '--gid', '--slice', '--description', '--setenv', '--working-directory', '--shell',
]);

// `sudo -i`, `sudo -s`, `su` and `su - name` start a shell that reads what is piped into it, with no
// command name anywhere on the line. Returns the name to treat them as, or null.
function impliedShell(toks) {
  const start = commandStart(toks);
  const front = toks.slice(0, start).map((t) => binaryNames(t)[0]);
  if (front.includes('su') && !toks.some((t) => /^-[a-z]*c$|^--command\b/.test(t))) return 'sh';
  if (start >= toks.length && front.includes('sudo') && toks.some((t) => /^-[A-Za-z]*[is]$|^--(login|shell)$/.test(t))) return 'sh';
  return null;
}

// A redirection written in front of the command, `2>/dev/null bash`: how many tokens it takes.
function redirectionLength(tok) {
  const m = /^(?:\d*|&)(?:>>|>\||>&|<>|<&|<<<|>|<)(.*)$/s.exec(tok);
  if (!m || /^[<>]\(/.test(tok) || m[1][0] === '(') return 0;
  return m[1] === '' ? 2 : 1;
}

// Whether a wrapper's flag has its value in the next word. In a bundle the first flag that takes a value
// also takes the rest of the bundle: `-nu deploy`, but `-udeploy`.
function takesNext(tok, wrapper) {
  if (tok.startsWith('--')) return !tok.includes('=') && LONG_VALUE_FLAGS.has(tok);
  if (!wrapper.values || !/^-[A-Za-z]+$/.test(tok)) return false;
  for (let k = 1; k < tok.length; k++) if (wrapper.values.includes(tok[k])) return k === tok.length - 1;
  return false;
}

// How many tokens come before the command itself. `FOO=1 sudo -E timeout 30 bash` runs bash.
// Everything in front of it comes off first, or a leading assignment, keyword or wrapper hides the
// command from every check.
function commandStart(toks) {
  let i = 0;
  while (i < toks.length) {
    const head = binaryNames(toks[i])[0] || '';
    if (GROUPING.has(head) || head === 'export') { i++; continue; }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(toks[i])) { i++; continue; }
    const redirected = redirectionLength(toks[i]);
    if (redirected) { i += redirected; continue; }
    const wrapper = WRAPPERS.get(head);
    if (!wrapper) break;
    i++;
    // A wrapper's own flags, its numeric argument (`timeout 30`) and any environment it sets are
    // not the command either.
    while (i < toks.length) {
      const tok = toks[i];
      if (takesNext(tok, wrapper)) { i += 2; continue; }
      if (/^-/.test(tok) || /^\d+(\.\d+)?[smhd]?$/.test(tok) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) { i++; continue; }
      break;
    }
    i += wrapper.args || 0;
  }
  return Math.min(i, toks.length);
}

// `ssh host "cat setup.sh" | bash` is the same shape as `curl … | bash`: bytes from another machine,
// executed here, unread. A local file piped to a shell (`cat deploy.sh | bash`) is deliberately not
// on this list, because it cannot be told apart from running your own script.
// The boundary has to exclude a hyphen or `ssh-agent` reads as `ssh`, which made
// `eval "$(ssh-agent -s)"` look like a download.
// Names, not a regex over raw text: the fetcher side has to be read exactly the way the target side
// is, or `"curl" … | bash` and `C=curl; $C … | bash` slip past while `curl … | "bash"` is caught.
const FETCHER_NAMES = new Set([
  'curl', 'wget', 'iwr', 'invoke-webrequest', 'irm', 'invoke-restmethod', 'fetch', 'aria2c', 'httpie', 'http', 'ssh',
]);

// Decoding a blob and running the result is the same shape as downloading and running it, and the
// blob does not have to arrive over the network.
// A flag of null means the command only ever decompresses, so its presence is enough. Compression is
// decoding: `zcat payload.gz | bash` hides what runs exactly as well as base64 does, and it does not
// need the network to get the blob onto the machine.
const DECODERS = [
  { bin: 'base64', flag: /^--?[A-Za-z]*[dD][A-Za-z]*$|^--decode$/ },
  { bin: 'base32', flag: /^--?[A-Za-z]*[dD][A-Za-z]*$|^--decode$/ },
  { bin: 'xxd', flag: /^-r$/ },
  { bin: 'openssl', flag: /^-d$/ },
  { bin: 'uudecode', flag: null },
  { bin: 'basenc', flag: /^--?[A-Za-z]*[dD][A-Za-z]*$|^--decode$/ },
  { bin: 'gpg', flag: /^-[a-z]*d[a-z]*$|^--decrypt$/ },
  { bin: 'gpg2', flag: /^-[a-z]*d[a-z]*$|^--decrypt$/ },
  { bin: 'gzip', flag: /^-[a-z]*d[a-z]*$|^--decompress$|^--uncompress$/ },
  { bin: 'gunzip', flag: null },
  { bin: 'zcat', flag: null },
  { bin: 'xz', flag: /^-[a-z]*d[a-z]*$|^--decompress$/ },
  { bin: 'unxz', flag: null },
  { bin: 'xzcat', flag: null },
  { bin: 'lzcat', flag: null },
  { bin: 'bzip2', flag: /^-[a-z]*d[a-z]*$|^--decompress$/ },
  { bin: 'bunzip2', flag: null },
  { bin: 'bzcat', flag: null },
  { bin: 'zstd', flag: /^-[a-z]*d[a-z]*$|^--decompress$/ },
  { bin: 'unzstd', flag: null },
  { bin: 'zstdcat', flag: null },
  { bin: 'lz4', flag: /^-[a-z]*d[a-z]*$|^--decompress$/ },
  { bin: 'brotli', flag: /^-[a-z]*d[a-z]*$|^--decompress$/ },
  // Extraction only counts when the archive is written to stdout, which is what feeds a pipe.
  { bin: 'tar', flag: /^-[A-Za-z]*O[A-Za-z]*$|^--to-stdout$/ },
  { bin: 'unzip', flag: /^-[a-z]*p[a-z]*$/ },
  { bin: '7z', flag: /^-so$/ },
  { bin: '7za', flag: /^-so$/ },
];

// Takes the command's own words, with everything in front of it already removed.
function isDecoderCall(toks) {
  if (!toks.length) return false;
  const names = binaryNames(toks[0]);
  const d = DECODERS.find((x) => names.includes(x.bin));
  if (!d) return false;
  if (!d.flag) return true;
  return toks.slice(1).some((t) => d.flag.test(t));
}

module.exports = {
  binaryNames, commandStart, impliedShell, redirectionLength, isInterpreter, isShell, isDecoderCall, trimEnd,
  EVAL_BUILTINS, FETCHER_NAMES, DECODER_NAMES: DECODERS.map((d) => d.bin), SHELL_PROGRAM_FLAG,
};
