// read and meta end to end on committed fixtures, with no network. Run: node test/local-read.cjs
const { serveFixture, call } = require('./_stub-net.cjs');
const read = require('../api/read.js');
const meta = require('../api/meta.js');

const URL_ = 'https://fixtures.example.com/docs/article.html';
serveFixture(URL_, 'article.html');

(async () => {
  let pass = 0, fail = 0;
  const check = (name, cond, info) => { cond ? pass++ : fail++; console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}  :: ${info}`); };
  let { code, json: j } = await call(read, { url: URL_ });
  check('read', j.ok && j.words > 100 && j.title === 'The Harbour Ledger', `${code} "${j.title}" ${j.words} words`);
  check('read drops the navigation', !/\[News\]/.test(j.markdown) && /## What is counted/.test(j.markdown), `${j.chars} chars`);
  ({ code, json: j } = await call(meta, { url: URL_ }));
  check('meta', j.ok && j.title && /^https:\/\//.test(j.image || ''), `${code} "${j.title}" site=${j.siteName} img=${j.image}`);
  ({ code, json: j } = await call(read, { url: 'http://internal.example.com/' }));
  check('read refuses a name that points inside', j.ok === false, `${code} ${j.error}`);
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail === 0 ? 0 : 1);
})();
