// The public MCP interface, frozen.
//
// Everything a client can see from the unified server and from the six published facades is recorded
// in test/fixtures/mcp-interface.json: tool names, order, descriptions, input schemas, annotations,
// and what comes back for missing, wrong-type and extra arguments. It is captured over a real stdio
// session with the SDK client, because the interesting changes do not come from this repo. zod and
// the MCP SDK decide how a declaration becomes JSON Schema and how a bad argument is reported, so a
// dependency upgrade can rewrite both without a line changing here.
//
//   node test/interface.mjs             verify
//   node test/interface.mjs --update    re-record, after deciding the change is meant
//
// Tool schemas are compared as exact JSON text, key order included. Every call runs with --offline,
// so nothing here depends on a third party. What a successful scan says belongs to the engine suites,
// so for a call that succeeds only the names of the response fields are recorded.

import fs from 'fs';
import os from 'os';
import path from 'path';
import { createRequire } from 'module';
import { fileURLToPath } from 'url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const require = createRequire(import.meta.url);
const { ck, section, done } = require('./_harness.cjs');
const registry = require('../tools/index.js');

const here = path.dirname(fileURLToPath(import.meta.url));
const CORE = path.resolve(here, '..');
const ROOT = path.resolve(CORE, '..');
const SNAPSHOT = path.join(here, 'fixtures', 'mcp-interface.json');
const update = process.argv.includes('--update');

const FACADES = {
  'package-guard-mcp': 'package-guard',
  'agent-firewall-mcp': 'agent-firewall',
  'payment-guard-mcp': 'payment-guard',
  'email-guard-mcp': 'email-guard',
  'code-guard-mcp': 'code-guard',
  'agent-tools-mcp': 'agent-tools',
};

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-interface-'));

// A facade resolves its dependencies from its own folder, and a clean runner has not installed any
// there. Its declared ranges are the core's (asserted below), so a copy with the core's node_modules
// linked in runs the same published files against the same libraries.
function stageFacade(folder) {
  const src = path.join(ROOT, folder);
  const dest = path.join(tmp, folder);
  fs.cpSync(src, dest, { recursive: true, filter: (p) => path.basename(p) !== 'node_modules' });
  fs.symlinkSync(path.join(CORE, 'node_modules'), path.join(dest, 'node_modules'), 'junction');
  return path.join(dest, 'index.mjs');
}

async function connect(entry, args = []) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [entry, ...args],
    cwd: path.dirname(entry),
    stderr: 'ignore',
    env: { ...process.env, AGENT_GUARDS_HOME: path.join(tmp, 'home'), AGENT_GUARDS_NO_FEED: '1' },
  });
  const client = new Client({ name: 'interface-snapshot', version: '1.0.0' }, { capabilities: {} });
  await client.connect(transport);
  // Take tools/list from the message itself. The client hands back a parsed copy, and a field it did
  // not know about, or an order it changed, would be lost before it could be compared.
  let raw;
  const deliver = transport.onmessage;
  transport.onmessage = (msg, extra) => { if (msg.result && msg.result.tools) raw = msg.result.tools; deliver(msg, extra); };
  const { tools } = await client.listTools();
  return { client, raw, parsedNames: tools.map((t) => t.name) };
}

const GOOD = {
  url: 'https://example.com/', address: '0x0000000000000000000000000000000000000001', ip: '8.8.8.8',
  domain: 'example.com', email: 'a@example.com', name: 'express', host: 'example.com', password: 'password123',
};
function good(key, spec) {
  if (spec.enum) return spec.enum[0];
  if (spec.type === 'number') return 3;
  if (spec.type === 'boolean') return true;
  if (spec.type === 'array') return ['express'];
  if (spec.type === 'record') return { h1: 'h1' };
  return GOOD[key] || 'test';
}
// Every value here is the wrong type for its argument, including one level down.
function bad(spec) {
  if (spec.enum) return ['not-a-choice', 7];
  if (spec.type === 'number') return ['3', true];
  if (spec.type === 'boolean') return ['true'];
  if (spec.type === 'array') return ['express', [1]];
  if (spec.type === 'record') return ['h1', { h1: 1 }, ['h1']];
  return [7, ['x'], { a: 1 }];
}

function callsFor(tool) {
  const input = Object.entries(tool.input || {});
  const required = Object.fromEntries(input.filter(([, s]) => !s.optional).map(([k, s]) => [k, good(k, s)]));
  const all = Object.fromEntries(input.map(([k, s]) => [k, good(k, s)]));
  const calls = [
    ['valid: required only', required],
    ['valid: every argument', all],
    ['extra argument', { ...required, not_an_argument: 'x' }],
    ['no arguments object', undefined],
  ];
  for (const [k, s] of input) {
    if (!s.optional) calls.push([`missing ${k}`, Object.fromEntries(Object.entries(all).filter(([n]) => n !== k))]);
    calls.push([`${k}: null`, { ...all, [k]: null }]);
    for (const v of bad(s)) calls.push([`${k}: ${JSON.stringify(v)}`, { ...all, [k]: v }]);
  }
  return calls;
}

function fieldNames(text) {
  try { const o = JSON.parse(text); return Object.keys(o); } catch { return null; }
}

async function record(client, tool) {
  const out = {};
  for (const [label, args] of callsFor(tool)) {
    let r;
    try { r = await client.callTool({ name: tool.name, arguments: args }); }
    catch (e) { out[label] = { threw: e.code, message: e.message }; continue; }
    const text = r.content.map((c) => `${c.type}:${c.text}`).join('\n');
    const fields = r.isError ? null : fieldNames(r.content[0].text);
    out[label] = r.isError ? { isError: true, text } : { fields };
  }
  return out;
}

const got = { core: {}, facades: {} };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
let coreOnline; let coreOffline; let oversized; let manyBad; let someBad;

try {
  // The core, in both modes: --offline changes the descriptions.
  const bin = path.join(CORE, 'bin', 'agent-guards.mjs');
  coreOnline = await connect(bin);
  await coreOnline.client.close();
  coreOffline = await connect(bin, ['--offline']);
  got.core.serverName = coreOffline.client.getServerVersion().name;
  got.core.capabilities = coreOffline.client.getServerCapabilities();
  got.core.tools = coreOnline.raw;
  got.core.offlineDescriptions = Object.fromEntries(coreOffline.raw.map((t) => [t.name, t.description]));
  got.core.calls = {};
  for (const tool of registry.ALL) got.core.calls[tool.name] = await record(coreOffline.client, tool);
  try {
    const r = await coreOffline.client.callTool({ name: 'no_such_tool', arguments: {} });
    got.core.unknownTool = { isError: r.isError, text: r.content[0].text };
  } catch (e) { got.core.unknownTool = { threw: e.code, message: e.message }; }
  // Arguments that are not an object at all are refused by the protocol layer, before any tool.
  got.core.nonObjectArguments = {};
  for (const args of ['text', 7, ['text'], null]) {
    let r;
    try { r = await coreOffline.client.callTool({ name: 'scan_secrets', arguments: args }); r = { isError: r.isError, text: r.content[0].text }; }
    catch (e) { r = { threw: e.code, message: e.message }; }
    got.core.nonObjectArguments[JSON.stringify(args)] = r;
  }
  oversized = await coreOffline.client.callTool({ name: 'audit_deps', arguments: { packages: new Array(200000).fill(1) } });
  manyBad = await coreOffline.client.callTool({ name: 'audit_deps', arguments: { packages: new Array(99000).fill(1) } });
  someBad = await coreOffline.client.callTool({ name: 'audit_deps', arguments: { packages: new Array(50).fill(1) } });
  await coreOffline.client.close();

  section('the six facades answer exactly as the unified server does');
  const corePkg = require('../package.json');
  for (const [folder, product] of Object.entries(FACADES)) {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, folder, 'package.json'), 'utf8'));
    const ranges = Object.entries(pkg.dependencies).filter(([n, v]) => corePkg.dependencies[n] !== v);
    ck(`${folder}: declares the same dependency ranges as the core`, ranges.length === 0, ranges.join(' '));

    const entry = stageFacade(folder);
    const online = await connect(entry);
    await online.client.close();
    const offline = await connect(entry, ['--offline']);
    const names = online.raw.map((t) => t.name);
    got.facades[folder] = {
      serverName: offline.client.getServerVersion().name,
      capabilities: offline.client.getServerCapabilities(),
      tools: names,
    };
    const pick = (list) => names.map((n) => list.find((t) => t.name === n));
    ck(`${folder}: tools/list matches the core byte for byte`, same(online.raw, pick(coreOnline.raw)));
    ck(`${folder}: tools/list --offline matches the core byte for byte`, same(offline.raw, pick(coreOffline.raw)));
    const differ = [];
    for (const tool of registry.toolsFor(product)) {
      if (!same(await record(offline.client, tool), got.core.calls[tool.name])) differ.push(tool.name);
    }
    ck(`${folder}: valid and invalid calls answer as the core does`, differ.length === 0, differ.join());
    await offline.client.close();
  }
} finally {
  // Unlink the junctions first, so clearing the temp folder can never reach the real node_modules.
  for (const folder of Object.keys(FACADES)) {
    const link = path.join(tmp, folder, 'node_modules');
    try { if (fs.lstatSync(link).isSymbolicLink()) fs.unlinkSync(link); } catch { /* never staged */ }
  }
  try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* the OS can have it */ }
}

if (update) {
  fs.mkdirSync(path.dirname(SNAPSHOT), { recursive: true });
  fs.writeFileSync(SNAPSHOT, `${JSON.stringify(got, null, 1)}\n`);
  console.log(`recorded ${got.core.tools.length} tools`);
}

const want = JSON.parse(fs.readFileSync(SNAPSHOT, 'utf8'));

section('the unified server matches the recorded interface');
ck('server name and capabilities', got.core.serverName === want.core.serverName && same(got.core.capabilities, want.core.capabilities));
ck('tool names and order', same(got.core.tools.map((t) => t.name), want.core.tools.map((t) => t.name)));
ck('an unknown tool is refused the same way', same(got.core.unknownTool, want.core.unknownTool), JSON.stringify(got.core.unknownTool));
ck('arguments that are not an object are refused the same way', same(got.core.nonObjectArguments, want.core.nonObjectArguments), JSON.stringify(got.core.nonObjectArguments));
for (const w of want.core.tools) {
  const g = got.core.tools.find((t) => t.name === w.name);
  if (!g) { ck(`${w.name}: still listed`, false); continue; }
  const keys = [...new Set([...Object.keys(w), ...Object.keys(g)])].filter((k) => !same(w[k], g[k]));
  ck(`${w.name}: description, schema and annotations unchanged`, same(w, g), keys.map((k) => `${k}: ${JSON.stringify(g[k])}`).join(' ') || 'key order');
  ck(`${w.name}: --offline description unchanged`, got.core.offlineDescriptions[w.name] === want.core.offlineDescriptions[w.name]);
  const gc = got.core.calls[w.name] || {};
  const wc = want.core.calls[w.name];
  const changed = [...new Set([...Object.keys(wc), ...Object.keys(gc)])].filter((l) => !same(wc[l], gc[l]));
  ck(`${w.name}: ${Object.keys(wc).length} valid and invalid calls answer the same`, changed.length === 0,
    changed.map((l) => `${l} -> ${JSON.stringify(gc[l])}`).join(' | ').slice(0, 600));
}

section('each facade exposes the recorded tools');
for (const folder of Object.keys(want.facades)) ck(`${folder}: name, capabilities and tools`, same(got.facades[folder], want.facades[folder]));

section('what the snapshot is there to protect');
// Not in the snapshot, because before the zod 4 upgrade this answered with one error per element.
ck('an oversized argument is refused without an error for every element', oversized.isError === true && oversized.content[0].text.length < 300, `${oversized.content[0].text.length} characters`);
ck('and says why, in exactly these words', oversized.content[0].text === 'MCP error -32602: Invalid arguments for tool audit_deps: arguments contain more than the maximum of 100000 elements', oversized.content[0].text.slice(0, 200));
// Under that ceiling the error is as it always was, up to 10,000 characters.
ck('99,000 wrong-type items do not come back as megabytes', manyBad.isError === true && manyBad.content[0].text.length < 10100
  && /^MCP error -32602: Input validation error/.test(manyBad.content[0].text) && /\n\.\.\. cut here: the full error is \d{7} characters\.$/.test(manyBad.content[0].text), `${manyBad.content[0].text.length} characters, ends ${JSON.stringify(manyBad.content[0].text.slice(-80))}`);
ck('50 wrong-type items are all still reported', someBad.isError === true && (someBad.content[0].text.match(/Expected string, received number/g) || []).length === 50 && !/cut here/.test(someBad.content[0].text), `${someBad.content[0].text.length} characters`);
{
  const calls = Object.entries(want.core.calls);
  const isRefusal = (r) => r && (r.isError || r.threw !== undefined);
  // A tool that quietly accepted a wrong type would still "match its snapshot" once re-recorded, so
  // the property itself is asserted here and --update cannot turn it off.
  const accepted = calls.flatMap(([n, c]) => Object.entries(c)
    .filter(([l, r]) => (/^missing /.test(l) || /: (null|[\d"[{t])/.test(l)) && !/^(valid|extra)/.test(l) && !isRefusal(r)).map(([l]) => `${n} ${l}`));
  ck('no missing or wrong-type argument is accepted', accepted.length === 0, accepted.join(' | '));
  const extra = calls.filter(([, c]) => !same(c['extra argument'], c['valid: required only'])).map(([n]) => n);
  ck('an extra argument is ignored rather than refused', extra.length === 0, extra.join());
}

done('agent-guards interface');
