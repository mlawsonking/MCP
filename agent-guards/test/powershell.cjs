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
  for (const command of [
    'Write-Host "fix #12"; npm i express', "Write-Host 'C:\\'; npm i express", 'Write-Host "say `"hi`" it\'s"; npm i express', 'npm i express # why',
    'if ($true) { npm i express }', 'if($true){npm i express}', 'try { npm i express } catch {}', '& { npm i express }', '1..2 | % { npm i express }',
    'foreach ($i in 1) { npm i express }', 'Start-Job { npm i express }', '$null = npm i express', '$x = npm i express', '(npm i express)', 'npm i @("express")',
    'cmd /c npm i express', 'cmd /c "npm i express"', 'pwsh -c "npm i express"', 'powershell -NoProfile -Command "npm i express"', 'iex "npm i express"',
    'pwsh -WorkingDirectory C:\\a -Command "npm i express"', 'pwsh -wd ./web -c "npm i express"', "pwsh -WorkingDirectory 'C:\\my files' -NoProfile -c npm i express", 'pwsh -cwa "npm i express"',
    `$j = "$($x.Replace("'", ''))"; npm i express`, 'Write-Host "done $(npm i express)"', `${"iex 'ls'; ".repeat(300)}iex 'npm i express'`, 'param($x) npm i express',
    'iex "$(iex "$(iex "$(iex "$(npm i express)")")")"',
    'powershell npm i express', 'powershell "npm i express"', 'powershell -NoProfile npm i express',
    'powershell -c npm i express', '"npm i express" | iex', "iex @'\nnpm i express\n'@", 'npm i (Get-Date) express', 'npm --% i express', 'Start-Process -Wait npm "i express"',
    'bash -c "npm i express"', 'wsl npm i express', 'Start-Process npm -ArgumentList "install","express"', 'Start-Process npm -ArgumentList "install express" -Wait',
  ]) ck(name(command), names(command).join() === 'express', names(command).join());
  for (const command of ['git commit -m "npm i expres"', 'Write-Host "npm i expres"', "Set-Content a.md @'\nnpm i expres\n'@", '# npm i expres', 'pwsh -File a.ps1 -Cmd "npm i expres"', 'powershell -NoProfile -File a.ps1 -Cmd "npm i expres"', 'Write-Host "$($a.Replace("x", "npm i expres"))"', 'powershell .\\log.ps1 -Comment "npm i expres"',
    'Write-Host (Get-Date) npm i expres', 'Write-Host $(Get-Date) npm i expres', 'Write-Host --% ; npm i expres', '<# npm i expres #> Get-Date']) ck(`text: ${name(command)}`, names(command).length === 0, names(command).join());
  ck('an install inside a here-string is text', names("$t = @'\nnpm install expres\n'@").length === 0);
}

done('powershell');
