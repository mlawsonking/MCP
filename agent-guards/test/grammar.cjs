// Every classic way of running something that was just fetched or decoded, crossed with redirections, shell
// options, wrappers, quoting and separators (_grammar.cjs). All of it executes, so all of it must be flagged.
//
// Seeded, so a failure reproduces: node test/grammar.cjs [seed] [commands].

const { ck, section, done } = require('./_harness.cjs');
const { parse } = require('../engines/shellcmd');
const { generator } = require('./_grammar.cjs');

const SEED = Number(process.argv[2]) || 20261226;
const COUNT = Number(process.argv[3]) || 20000;

section(`fetched or decoded, then executed (seed ${SEED}, ${COUNT} commands)`);
const next = generator(SEED);
const tally = {};
for (let i = 0; i < COUNT; i++) {
  const { shape, command } = next();
  const t = (tally[shape] = tally[shape] || { seen: 0, missed: [], left: 0 });
  t.seen++;
  const r = parse(command);
  if (!r.risky.length) t.missed.push(command);
  if (r.unchecked.length) t.left++;
}
for (const [shape, t] of Object.entries(tally)) {
  ck(`${shape}: ${t.seen} of ${t.seen}`, t.seen > COUNT / 50 && t.missed.length === 0,
    `${t.missed.length} missed, shortest: ${JSON.stringify(t.missed.sort((a, b) => a.length - b.length).slice(0, 3))}`);
  ck(`${shape}: nothing left unchecked`, t.left === 0, String(t.left));
}
ck('every shape was generated', Object.keys(tally).length === 10, Object.keys(tally).join());
done('grammar');
