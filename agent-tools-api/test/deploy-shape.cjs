// Runs the endpoints the way Vercel starts them: with require() of ES modules switched off.
//
// Current Node allows it, Vercel's functions do not by default, and most of the parsing packages here
// are ES modules. So a plain require() of one passes every other suite and breaks only once deployed.
// Run: node test/deploy-shape.cjs
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const FLAG = '--no-experimental-require-module';
const api = path.join(__dirname, '..', 'api');
let pass = 0; let fail = 0;
const check = (name, r) => {
  const ok = r.status === 0;
  ok ? pass++ : fail++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `  :: ${(r.stderr || r.stdout || String(r.error)).trim().slice(0, 400)}`}`);
};
const node = (...args) => spawnSync(process.execPath, [FLAG, ...args], { encoding: 'utf8', timeout: 180000 });

// If the flag stopped doing anything, everything below would pass for no reason.
const control = node('-e', `require(${JSON.stringify(require.resolve('css-what', { paths: [api] }))})`);
check('the flag really refuses an ES module', { status: control.status !== 0 && /ERR_REQUIRE_ESM/.test(control.stderr) ? 0 : 1, stderr: 'require() of css-what worked' });

for (const f of fs.readdirSync(api).filter((n) => n.endsWith('.js'))) {
  check(`api/${f} loads`, node('-e', `if (typeof require(${JSON.stringify(path.join(api, f))}) !== 'function') process.exit(1)`));
}
check('every golden output', node(path.join(__dirname, 'golden.cjs')));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
