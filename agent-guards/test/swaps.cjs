// Every swap of two neighbouring characters, in every name on both bundled lists.
//
// `lodahs` and `axois` went unnoticed for as long as the rules had tests, because the tests were a few
// examples someone thought of. There are about 78,000 swaps, so this tries all of them. A swap may only
// go unflagged for one of the reasons counted below, each of which is a stated rule.

const os = require('os');
const fs = require('fs');
const path = require('path');

const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-guards-swaps-'));
process.env.AGENT_GUARDS_HOME = HOME;

const { ck, section, done } = require('./_harness.cjs');
const { inspect, popular, isAdjacentSwap, MIN_LENGTH } = require('../engines/pkgname');

const swapAt = (s, i) => s.slice(0, i) + s[i + 1] + s[i] + s.slice(i + 2);
const ids = (name, eco = 'npm') => inspect(name, eco, { useCache: false }).findings;

for (const eco of ['npm', 'pypi']) {
  section(`every neighbouring swap, ${eco}`);
  const list = popular(eco);
  const n = { names: 0, short: 0, caught: 0, popular: 0, scope: 0, unscoped: 0 };
  const missed = [];
  const weak = [];
  for (const name of list.set) {
    // Rule: names under five characters are left out of every similarity check.
    if (name.length < MIN_LENGTH) { n.short++; continue; }
    n.names++;
    for (let i = 0; i + 1 < name.length; i++) {
      if (name[i] === name[i + 1]) continue; // the same name
      const swapped = swapAt(name, i);
      const findings = ids(swapped, eco);
      if (findings.length) {
        n.caught++;
        if (!findings.some((f) => f.severity === 'medium' || f.severity === 'critical')) weak.push(swapped);
        continue;
      }
      const result = inspect(swapped, eco, { useCache: false });
      const skipped = JSON.stringify(result.checks_skipped || result.coverage || result);
      // Rule: a name that is itself on the list is that package.
      if (list.set.has(eco === 'pypi' ? swapped.replace(/[-_.]+/g, '-').toLowerCase() : swapped)) n.popular++;
      // Rule: only a scope's owner can publish under it, so a known scope is exempt.
      else if (eco === 'npm' && /is a scope that popular packages are published under/.test(skipped)) n.scope++;
      // Rule: scoped and unscoped names are never compared. These are `b@abel/core`, which is not a name
      // npm accepts.
      else if (eco === 'npm' && name[0] === '@' && swapped[0] !== '@') n.unscoped++;
      else missed.push(`${name} -> ${swapped}`);
    }
  }
  console.log(`  ${n.names} names of ${MIN_LENGTH}+ characters (${n.short} shorter ones exempt): ${n.caught} swaps caught, `
    + `${n.scope} under a known scope, ${n.unscoped} no longer a scoped name, ${n.popular} themselves popular, ${missed.length} missed`);
  ck('none is missed without a stated reason', missed.length === 0, missed.slice(0, 10).join(', '));
  ck('every one caught carries a severity', weak.length === 0);
  ck('the run was not empty', n.names > 2000 && n.caught > 25000, JSON.stringify(n));
}

section('what a swap does and does not change');
{
  const [f] = ids('lodahs');
  ck('lodahs names lodash', f && f.resembles === 'lodash' && f.id === 'pkg-name-near');
  ck('it warns and does not block', f && f.severity === 'medium');
  ck('the message says what happened', f && /neighbouring characters swapped/.test(f.message), f && f.message);
  ck('axois names axios', (ids('axois')[0] || {}).resembles === 'axios');
  ck('a swapped scope is reached', (ids('@bable/core')[0] || {}).resembles === '@babel/core');
  ck('PyPI spelling is folded first', (ids('Python_Dateutli', 'pypi')[0] || {}).resembles === 'python-dateutil');
  ck('a moved hyphen is a punctuation change', ids('cros-senv').some((x) => x.id === 'pkg-name-separator'));
  ck('a swap plus another edit in a long name is still not near', ids('typsecriptt').length === 0, JSON.stringify(ids('typsecriptt')));
  ck('two swaps are not near', ids('loadhs').length === 0);
  ck('a lookalike character still blocks', ids('1odash').some((x) => x.id === 'pkg-name-confusable' && x.severity === 'critical'));

  ck('isAdjacentSwap: a swap', isAdjacentSwap('lodahs', 'lodash'));
  ck('isAdjacentSwap: at either end', isAdjacentSwap('olad', 'load') && isAdjacentSwap('ba', 'ab') && isAdjacentSwap('abdc', 'abcd'));
  ck('isAdjacentSwap: not the same name, a substitution or a distant swap', !isAdjacentSwap('ab', 'ab') && !isAdjacentSwap('abc', 'abd') && !isAdjacentSwap('cba', 'abc') && !isAdjacentSwap('ab', 'abc'));
}

try { fs.rmSync(HOME, { recursive: true, force: true }); } catch { /* best effort */ }
done('swaps');
