// Commands given to the PowerShell tool. Every line in RUNS has to be reported, and nothing in ORDINARY may be.

const { ck, section, done } = require('./_harness.cjs');
const { parse } = require('../engines/shellcmd');
const { RUNS, ORDINARY, MISSED } = require('./powershell-cases.cjs');

const ids = (command) => parse(command, { language: 'powershell' }).risky.map((r) => r.id);
const name = (command) => command.replace(/\n/g, ' ⏎ ').slice(0, 110);

section('downloaded or decoded, then run');
for (const command of RUNS) ck(name(command), ids(command).length > 0);

section('looks similar, and is ordinary');
for (const command of ORDINARY) ck(name(command), ids(command).length === 0, ids(command).join());

section('known misses');
for (const [label, command] of Object.entries(MISSED)) ck(`still missed: ${label}`, ids(command).length === 0, ids(command).join());

section('what it installs');
{
  const names = (command) => parse(command, { language: 'powershell' }).installs.flatMap((i) => i.packages.map((p) => p.name));
  ck('npm install', names('Set-Location C:\\x; npm install express').join() === 'express');
  ck('npm.cmd by its path', names('& "C:\\Program Files\\nodejs\\npm.cmd" install express').join() === 'express');
  ck('a line continued with a backtick', names('pip install `\n  requests').join() === 'requests');
  ck('an install inside a here-string is text', names("$t = @'\nnpm install expres\n'@").length === 0);
}

done('powershell');
