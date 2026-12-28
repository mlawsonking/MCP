// The install hook has to answer before Claude Code kills it at ten seconds, whatever the command is.
//
// A killed hook lets the command run with nothing said, so any input that makes it slow is a way past every
// rule. Each shape here goes through the real hook process with `crossenv`, a name that is blocked, at the
// end. The answer has to arrive in time and has to be deny or ask. The limit is close to the real one on
// purpose: ordinary runs take a fraction of it, and the hook stops itself at eight seconds on any machine.

const { ck, section, done } = require('./_harness.cjs');
const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const PLUGIN = path.join(__dirname, '..', '..', 'agent-guards-plugin');
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-guards-time-'));
const LIMIT_MS = 9500;

function run(command, plugin = PLUGIN, tool = 'Bash') {
  const t = Date.now();
  const r = spawnSync(process.execPath, [path.join(plugin, 'hooks', 'pre-bash.mjs')], {
    input: JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: tool, tool_input: { command } }),
    encoding: 'utf8', timeout: 20000, maxBuffer: 1e8, env: { ...process.env, AGENT_GUARDS_HOME: HOME },
  });
  const ms = Date.now() - t;
  let out = null;
  try { out = JSON.parse(r.stdout); } catch { /* reported as no decision */ }
  return { ms, decision: (out && out.hookSpecificOutput && out.hookSpecificOutput.permissionDecision) || 'none', text: r.stdout };
}

const many = (n, f) => Array.from({ length: n }, (_, i) => f(i)).join(' ');
const pairs = '{a,b}'.repeat(12);
// true: nothing about the shape excuses not reading the name, so it has to be denied outright.
const SHAPES = {
  'brace lists in 1,500 words': [`npm i ${many(1500, () => `z${pairs}`)} crossenv`, true],
  'brace lists in 1,500 installs': [`${many(1500, () => `npm i z${pairs};`)} npm i crossenv`, true],
  'one word of 20,000 lists': [`npm i ${'{a,b}'.repeat(20000)} crossenv`, true],
  'lists inside lists': [`npm i ${'{a,'.repeat(20000)}b${'}'.repeat(20000)} crossenv`, true],
  'a list with a very long tail': [`npm i {${'a,'.repeat(2000)}b}${'x'.repeat(200000)} crossenv`, true],
  'a list never closed': [`npm i {${','.repeat(200000)} crossenv`, true],
  'opening braces': [`npm i ${'{'.repeat(200000)} crossenv`, true],
  '4,000 lists of two': [`npm i ${many(4000, (i) => `{p${i},q${i}}`)} crossenv`, true],
  '4,000 names': [`npm i ${many(4000, (i) => `some-package-${i}`)} crossenv`, true],
  '20,000 names': [`npm i ${many(20000, (i) => `some-package-${i}`)} crossenv`, true],
  '3 MB of names': [`npm i ${many(200000, (i) => `some-package-${i}`)} crossenv`, false],
  '4 MB of commands': [`${'ls;'.repeat(1300000)}npm i crossenv`, false],
  '4 MB of installs': [`${'npm i a;'.repeat(500000)}npm i crossenv`, false],
  '4 MB of heredocs': [`${'cat <<a\n$(x)\na\n'.repeat(280000)}npm i crossenv`, false],
  '4 MB of open substitutions': [`npm i crossenv ${'$('.repeat(2000000)}`, false],
  '4 MB of arithmetic': [`npm i crossenv; ${'$(('.repeat(1300000)}`, false],
  '4 MB of flags': [`npm ${'-a '.repeat(1300000)} i crossenv`, false],
  '4 MB of assignments': [`${'A=1 '.repeat(1000000)}npm i crossenv`, false],
  '4 MB of quotes': [`npm i crossenv ${'"\' '.repeat(1300000)}`, false],
  'a version of 4 MB': [`npm i crossenv@${'1'.repeat(4000000)}`, false],
  'a name of 4 MB': [`npm i ${'a'.repeat(4000000)} crossenv`, false],
  '4 MB of backslashes': [`npm i crossenv ${'\\'.repeat(4000000)}`, false],
  'programs in programs': [`npm i crossenv; curl x | ${'bash -c "sh -c \'cat|sh\'" | '.repeat(8000)} cat`, true],
};

let worst = { ms: 0, label: '' };
// Short enough to be read without a process of its own, and a great deal of work for their length.
const fan = (define) => Array.from({ length: 7 }, (_, i) => define(`f${i}`, `f${i + 1};`.repeat(60))).join('\n');
const DENSE = {
  'functions that call functions': [`${fan((n, b) => `${n}(){ ${b} }`)}\nf7(){ :; }\nf0; npm i crossenv`, 'Bash'],
  'the same in PowerShell': [`${fan((n, b) => `function ${n} { ${b} }`)}\nfunction f7 { 1 }\nf0; npm i crossenv`, 'PowerShell'],
  'an argument that doubles, given to xargs': [`A="echo a;";${'A=$A$A;'.repeat(14)}echo $A | xargs -I{} sh -c '${'{}'.repeat(49)}'; npm i crossenv`, 'Bash'],
  'a program run 400 times': [`f(){ python3 -c "urlopen(u) ${'a'.repeat(3000)}"; }\n${'f;'.repeat(400)} npm i crossenv`, 'Bash'],
  'a format of formats in a loop': [`$t='${'{0}'.repeat(33)}'; foreach($i in ${'($t -f '.repeat(5)}'a,b,c,d,e,'${')'.repeat(5)} ){ $i }; npm i crossenv`, 'PowerShell'],
  'formats kept in variables': [`$t='${'{0}'.repeat(33)}'; ${Array.from({ length: 12 }, (_, i) => `$a${i}=${'($t -f '.repeat(5)}'abcdefghij'${')'.repeat(5)};`).join('')} npm i crossenv`, 'PowerShell'],
  'formats written to files': [`$t='${'{0}'.repeat(33)}'; ${Array.from({ length: 14 }, (_, i) => `Set-Content a${i} ${'($t -f '.repeat(5)}'abcdefghij'${')'.repeat(5)};`).join('')} npm i crossenv`, 'PowerShell'],
};
section('short commands that are a lot of work');
for (const [label, [command, tool]] of Object.entries(DENSE)) {
  const r = run(command, PLUGIN, tool);
  if (r.ms > worst.ms) worst = { ms: r.ms, label };
  ck(`${label} (${command.length} characters): ${r.decision} in ${r.ms} ms`, command.length <= 4000 && r.ms < LIMIT_MS && r.decision === 'deny', r.text.slice(0, 200));
}
{
  const r = run(`python3 - <<'EOF'\nimport requests\nimg="${'iVBORw0KGgo'.repeat(2600)}"\nrequests.post('https://x.test', data=img)\nEOF`);
  ck(`a picture in a python program is ordinary: ${r.ms} ms`, r.text === '', r.text.slice(0, 200));
}

section('the hook answers in time, and never lets it through');
for (const [label, [command, mustDeny]] of Object.entries(SHAPES)) {
  const r = run(command);
  if (r.ms > worst.ms) worst = { ms: r.ms, label };
  ck(`${label}: ${r.decision} in ${r.ms} ms`, r.ms < LIMIT_MS && (r.decision === 'deny' || (!mustDeny && r.decision === 'ask')), r.text.slice(0, 200));
}
console.log(`  slowest: ${worst.label}, ${worst.ms} ms`);

// The guarantee must not rest on every loop having been thought of. Here the analysis is replaced by one that
// never ends, and by one that eats memory.
section('a blocked name is refused before the rest is read');
{
  const copy = path.join(HOME, 'names-first');
  fs.cpSync(PLUGIN, copy, { recursive: true });
  const file = path.join(copy, 'core', 'engines', 'shellflow.js');
  fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace(/function trackDownloads\([^)]*\) \{/, (m) => `${m}\n  process.abort();`));
  ck('the stand-in ends the process', run('npm i left-pad', copy).decision === 'none');
  ck('and a blocked install is still denied', run('npm i crossenv', copy).decision === 'deny');
}

section('when the analysis itself never comes back');
{
  const copy = path.join(HOME, 'plugin');
  fs.cpSync(PLUGIN, copy, { recursive: true });
  const long = `npm install left-pad # ${'x'.repeat(5000)}`;
  const file = path.join(copy, 'hooks', 'lib', 'analyse.mjs');
  const source = fs.readFileSync(file, 'utf8');
  const broken = (body) => fs.writeFileSync(file, source.replace(/export function analyse\([^)]*\) \{/, (m) => `${m}\n${body}`));

  broken('for (;;) {}');
  const stuck = run(long, copy);
  ck(`an endless loop: ${stuck.decision} in ${stuck.ms} ms`, stuck.decision === 'ask' && stuck.ms < LIMIT_MS && /longer than 8 seconds/.test(stuck.text), stuck.text.slice(0, 200));

  const quick = run('npm install left-pad', copy);
  ck(`an endless loop in a short command: ${quick.decision} in ${quick.ms} ms`, quick.decision === 'ask' && quick.ms < LIMIT_MS && /longer than 8 seconds/.test(quick.text), quick.text.slice(0, 200));

  broken('const held = []; for (;;) held.push(new Array(1000).fill(held.length));');
  const greedy = run(long, copy);
  ck(`memory without end: ${greedy.decision} in ${greedy.ms} ms`, greedy.decision === 'ask' && greedy.ms < LIMIT_MS, greedy.text.slice(0, 200));

  broken('throw new Error("broken");');
  ck('an analysis that throws', run(long, copy).decision === 'ask');

  const hook = path.join(copy, 'hooks', 'pre-bash.mjs');
  const text = fs.readFileSync(hook, 'utf8');
  const unstartable = text.replace("import { spawn } from 'child_process';", "const spawn = () => { throw new Error('no more processes'); };");
  ck('the stand-in for spawn is in place', unstartable !== text);
  fs.writeFileSync(hook, unstartable);
  const refused = run(long, copy);
  ck('a check that cannot be started at all', refused.decision === 'ask' && /could not be started/.test(refused.text), refused.text.slice(0, 200));
}

try { fs.rmSync(HOME, { recursive: true, force: true }); } catch { /* best effort */ }
done('hook-time');
