// A small grammar for "bytes from elsewhere, executed here", and a seeded generator over it.
//
// Each classic shape is one line in SHAPES. Around it go the things people and attackers write without
// changing what happens: redirections, shell options, wrappers, quoting, separators. Every combination
// executes what it fetched or decoded, so every combination has to be flagged. An exemption written for
// one ordinary command tends to open a hole in some spelling nobody tried; this tries them.

const URLS = ['https://x.test/i.sh', 'http://10.0.0.1/a', 'x.test/get', '"$URL"'];
const SOURCES = [
  (u) => `curl -fsSL ${u}`, (u) => `curl ${u}`, (u) => `curl -s -H "A: b" ${u}`, (u) => `wget -qO- ${u}`, (u) => `wget -O - ${u}`,
  (u) => `/usr/bin/curl -L ${u}`, (u) => `"curl" ${u}`, (u) => `c\\url ${u}`, (u) => `sudo curl ${u}`, (u) => `iwr ${u}`, (u) => `irm ${u}`,
  () => 'ssh host cat setup.sh', () => 'echo aGk= | base64 -d', () => 'base64 --decode blob', () => 'gunzip -c a.gz', () => 'xxd -r -p a.hex', () => 'openssl enc -d -a -in blob',
];
const SHELLS = ['bash', 'sh', 'zsh', 'dash', '/bin/bash', '/usr/bin/env bash', '"bash"', 'b"a"sh', 'ba\\sh', 'bash.exe'];
const LANGUAGES = ['python3', 'python', 'python3.12', 'node', 'perl', 'ruby', 'php'];
const SHELL_OPTIONS = ['', '', '-s', '-e', '-x', '-eu', '-euo pipefail', '-eo pipefail', '-euxo pipefail -s', '-O extglob', '+O extglob', '-o errexit', '-s -- --yes', '-s stable', '-s -- -c x',
  '--norc', '--rcfile /dev/null', '-', '/dev/stdin', '--login', '-l', '--posix -e', '-c sh', "-lc 'bash -s'", '-ec "$(cat)"', "-c 'cat | sh'"];
const LANGUAGE_OPTIONS = { python: ['', '-', '-u', '-u -', '-W ignore', '-X utf8', '-I -', '/dev/stdin'], node: ['', '-', '--no-warnings', '--max-old-space-size 8', '--input-type module', '-r ./x.js'],
  perl: ['', '-', '-w', '-I lib', '-I lib -', '-T'], ruby: ['', '-', '-w', '-I lib', '-W0'], php: ['', '-d a=b'] };
const WRAPPERS = ['', '', '', 'sudo', 'sudo -E', 'sudo -u deploy', 'sudo -n -H', 'sudo --user deploy', 'timeout --signal KILL 9', 'env A=1', 'A=1', 'nohup', 'exec', 'command', 'time', 'timeout 30', 'timeout -k 5 30', 'nice -n 5', 'stdbuf -oL', 'doas', 'setsid', 'sudo timeout 9 env A=1'];
const REDIRECTIONS = ['', '', '2>&1', '2>/dev/null', '2> /dev/null', '> /dev/null 2>&1', '>/dev/null', '>out.log', '>> out.log 2>> err.log', '&>/dev/null', '&> out.log', '>& out.log', '>| out', '2>&1 >log', '3<>f', '1>&2', '2>&-'];
const LEADING = ['', '', '', '2>/dev/null', '>log', '2>&1'];
const MIDDLE = ['', '', '', '', '| cat', '| tee copy.sh', '| tee copy.sh 2>/dev/null', "| sed 's/a/b/'", "| tr -d '\\r'", '| head -n 100', '| sudo tee /etc/x'];
const BEFORE = ['', '', 'cd /tmp && ', 'set -e; ', 'true || ', '# install it\n', "# don't worry\n", 'echo start\n', 'mkdir -p a && cd a\n', 'if true; then ', '( ', '{ ', 'N=1; ', 'sleep 1 & ', "cat > a <<'EOF'\nit's text\nEOF\n", 'git commit -m "$(cat <<\'EOF\'\nsay "hi" (it\'s ok)\nEOF\n)" && ', 'npm install express 2>&1; ', 'x=$((1<<2)); ', '((x=1<<2))\n', '(( x = 1<<2 )); ', "echo don\\'t; "];
const AFTER = { 'if true; then ': '; fi', '( ': ' )', '{ ': '; }' };
const TAILS = ['', '', '', ' | tail -5', ' && echo ok', '; echo done', ' || exit 1', ' &', '\nls', ' # as documented', ' | tee log 2>&1'];

function generator(seed) {
  let state = seed | 0;
  const random = () => { // mulberry32
    state = (state + 0x6D2B79F5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = (list) => list[Math.floor(random() * list.length)];
  const join = (...parts) => parts.filter(Boolean).join(' ');
  const source = () => pick(SOURCES)(pick(URLS));
  const shell = (options = pick(SHELL_OPTIONS)) => join(pick(LEADING), pick(WRAPPERS), pick(SHELLS), options, pick(REDIRECTIONS));
  const language = () => {
    const name = pick(LANGUAGES);
    return join(pick(WRAPPERS), name, pick(LANGUAGE_OPTIONS[name.replace(/[\d.]+$/, '')]), pick(REDIRECTIONS));
  };
  const simple = () => { let s; do s = source(); while (s.includes('|')); return s; };
  const file = () => pick(['x.sh', '/tmp/x.sh', './x.sh', '"a b.sh"', '$HOME/x.sh', '~/x.sh']);

  const SHAPES = {
    'piped to a shell': () => join(source(), pick(['', '2>/dev/null', '2>&1']), pick(MIDDLE), '|', shell()),
    'piped to a language': () => join(source(), pick(['', '2>/dev/null']), pick(MIDDLE), '|', language()),
    'piped to a login shell': () => join(source(), '|', pick(['sudo -i', 'sudo -s', 'sudo su -', 'su -', 'sudo -u deploy -i']), pick(REDIRECTIONS)),
    'process substitution': () => join(pick(WRAPPERS), pick(SHELLS), pick(['', '-e', '-x']), `<(${simple()})`, pick(REDIRECTIONS)),
    'sourced': () => join(pick(['source', '.']), `<(${simple()})`, pick(REDIRECTIONS)),
    'evaluated': () => join('eval', pick([`"$(${simple()})"`, `$(${simple()})`, `"\`${simple()}\`"`]), pick(REDIRECTIONS)),
    'a program from a substitution': () => join(pick(WRAPPERS), pick(SHELLS), '-c', pick([`"$(${simple()})"`, `"\`${simple()}\`"`]), pick(REDIRECTIONS)),
    'a here-string': () => join(pick(SHELLS), pick(['', '-s', '-e']), `<<< "$(${simple()})"`, pick(REDIRECTIONS)),
    'an unreadable producer': () => join(pick(['$X', '"$CMD" get', '$(pick_one) x']), '|', shell()),
    'downloaded, then run': () => {
      const f = file();
      const get = pick([`curl -fsSL ${pick(URLS)} -o ${f}`, `wget -qO ${f} ${pick(URLS)}`, `curl ${pick(URLS)} > ${f}`, `curl ${pick(URLS)} 2>/dev/null | tee ${f} >/dev/null`, `base64 -d blob > ${f}`]);
      const options = pick(['', '-e', '-x', '-eu', '-euo pipefail', '-eo pipefail', '-O extglob', '--norc', '--rcfile /dev/null']);
      return join(get, pick(['', '2>/dev/null', '2>&1'])) + pick([' && ', '; ', '\n', ` && chmod +x ${f} && `, ' || exit 1; ']) + join(pick(LEADING), pick(WRAPPERS), pick(SHELLS), options, f, pick(['', '--yes']), pick(REDIRECTIONS));
    },
  };
  const names = Object.keys(SHAPES);
  return () => {
    const shape = pick(names);
    const before = pick(BEFORE);
    return { shape, command: before + SHAPES[shape]() + (AFTER[before] || '') + pick(TAILS) };
  };
}

module.exports = { generator };
