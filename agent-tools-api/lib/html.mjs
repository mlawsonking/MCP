// HTML parsing and CSS selection for extract, structured and meta.
//
// These endpoints used cheerio until December 2026. Its latest release (1.2.0) still depends on
// css-what 6, domutils 3 and parse5 7, which have denial-of-service advisories that matter here
// because both the page and the selectors come from strangers. Forcing the fixed versions in with npm
// overrides installs cleanly and audits clean, and then every selector throws: cheerio's selector
// layer calls functions the fixed majors removed. So this uses the fixed libraries directly, inside
// their own supported ranges, and keeps what callers of the API can see: the same parser settings,
// the same attribute rules, and the jQuery positional selectors (:first, :eq, :lt ...) that cheerio
// accepted and css-select does not. test/golden.cjs holds it to cheerio's recorded output.
//
// This is an ES module because all of these packages are. The handlers are CommonJS and reach it with
// import(), not require(): Vercel turns off require() of ES modules by default, so a require() here
// would pass on a laptop and fail once deployed. test/deploy-shape.cjs checks that.

import { parse as parseDocument } from 'parse5';
import { adapter as treeAdapter } from 'parse5-htmlparser2-tree-adapter';
import { parse as parseSelector, isTraversal, SelectorType } from 'css-what';
import { compile, prepareContext } from 'css-select';
import * as DomUtils from 'domutils';
import { isTag } from 'domhandler';

// scriptingEnabled matches cheerio: <noscript> content is text, as it is in a browser running scripts.
export const load = (html) => parseDocument(html, { treeAdapter, scriptingEnabled: true });

export const text = (node) => DomUtils.textContent(node);

const BOOLEAN = /^(?:autofocus|autoplay|async|checked|controls|defer|disabled|hidden|loop|multiple|open|readonly|required|scoped|selected)$/i;

// An attribute as cheerio's .attr() reports it: a boolean attribute reads as its own name, an <option>
// without a value reads as its text, and an unvalued checkbox or radio reads as "on".
export function attr(el, name) {
  if (!el || !isTag(el)) return undefined;
  if (Object.hasOwn(el.attribs, name)) return BOOLEAN.test(name) ? name : el.attribs[name];
  if (name !== 'value') return undefined;
  if (el.name === 'option') return text(el.children);
  if (el.name === 'input' && (el.attribs.type === 'radio' || el.attribs.type === 'checkbox')) return 'on';
  return undefined;
}

const adapter = { ...DomUtils, isTag };

// Thrown when a selector is still running at its deadline. The selector and the page both come from a
// stranger, and some pairs (a :has() over a page nested a hundred thousand deep) take minutes.
export class TooSlow extends Error {
  constructor() { super('the selectors took too long on this page'); }
}
export function checkTime(deadline) { if (Date.now() > deadline) throw new TooSlow(); }
const timed = (matches, { deadline }) => (el) => { checkTime(deadline); return matches(el); };

// Every match at or below `from`. css-select 7 has its own search, which now skips what is inside
// <template>. This walks into it, because the endpoints always have.
function search(selectors, from, options) {
  const matches = timed(compile(selectors, { ...options }), options);
  return DomUtils.find(matches, prepareContext(Array.isArray(from) ? [...from] : from, adapter), true, Infinity);
}

// Every element matching the selector, in document order. Throws on a selector that does not parse.
export function select(selector, document, { deadline = Infinity } = {}) {
  const roots = document.children.filter(isTag);
  const start = /^\s*[+~]/.test(selector) ? [document] : roots;
  const options = { context: [document], root: document, xmlMode: false, deadline };
  const [plain, positional] = split(parseSelector(selector));
  const results = positional.map((tokens) => selectPositional(start, tokens, options, true));
  if (plain.length) results.push(search(plain, start, options));
  if (results.length === 1) return results[0];
  return DomUtils.uniqueSort(results.flat());
}

// ---------------------------------------------------------------------------------------------------
// Positional selectors. They depend on the set matched so far rather than on one element, so they
// cannot be compiled into a test for a single element and css-select leaves them out.
//
// Ported from cheerio-select 2.1.0, reduced to what select() needs, under its licence:
//
//   Copyright (c) Felix Böhm. All rights reserved.
//   Redistribution and use in source and binary forms, with or without modification, are permitted
//   provided that the following conditions are met: Redistributions of source code must retain the
//   above copyright notice, this list of conditions and the following disclaimer. Redistributions in
//   binary form must reproduce the above copyright notice, this list of conditions and the following
//   disclaimer in the documentation and/or other materials provided with the distribution.
//   THIS IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
//   WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
//   FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
//   LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
//   (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
//   PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
//   CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
//   THE USE OF THIS, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
// ---------------------------------------------------------------------------------------------------

const POSITIONAL = new Set(['first', 'last', 'eq', 'nth', 'gt', 'lt', 'even', 'odd']);
const UNIVERSAL = { type: SelectorType.Universal, namespace: null };
const SCOPE = { type: SelectorType.Pseudo, name: 'scope', data: null };

function isPositional(token) {
  if (token.type !== SelectorType.Pseudo) return false;
  return POSITIONAL.has(token.name)
    || (token.name === 'not' && Array.isArray(token.data) && token.data.some((s) => s.some(isPositional)));
}

function split(selectors) {
  const plain = []; const positional = [];
  for (const s of selectors) (s.some(isPositional) ? positional : plain).push(s);
  return [plain, positional];
}

function pick({ name, data }, elems, options) {
  const n = typeof data === 'string' ? parseInt(data, 10) : NaN;
  switch (name) {
    case 'first': return elems.slice(0, 1);
    case 'last': return elems.slice(-1);
    case 'nth':
    case 'eq': return Number.isFinite(n) && Math.abs(n) < elems.length ? [elems.at(n)] : [];
    case 'gt': return Number.isFinite(n) ? elems.slice(n + 1) : [];
    case 'lt': return Number.isFinite(n) ? (n >= 0 ? elems.slice(0, n) : elems) : [];
    case 'even': return elems.filter((_, i) => i % 2 === 0);
    case 'odd': return elems.filter((_, i) => i % 2 === 1);
    default: { // :not() holding a positional selector
      const out = new Set(filterBy(data, elems, options));
      return elems.filter((e) => !out.has(e));
    }
  }
}

const test = (elems, tokens, options) => elems.filter(timed(compile([tokens], { ...options }), options));

function filterBy(selectors, elems, options) {
  const [plain, positional] = split(selectors);
  const found = new Set(plain.length ? elems.filter(timed(compile(plain, { ...options }), options)) : []);
  for (const tokens of positional) {
    const hits = tokens.some(isTraversal)
      ? selectPositional(options.root, [...tokens, SCOPE], { ...options, context: elems, relativeSelector: false }, true)
      : selectPositional(elems, tokens, options, false);
    for (const e of hits) found.add(e);
  }
  return elems.filter((e) => found.has(e));
}

// The elements and every one that follows them under the same parent. prepareContext can do this, but it
// lists a sibling once for each element before it: 200 million entries for a list of 20,000, which
// took over a gigabyte and then failed.
function withNextSiblings(elems) {
  const all = new Set(elems);
  const walked = new Set(); // everything after one of these is in `all` already
  for (const e of elems) {
    for (let n = e; n && !walked.has(n); n = DomUtils.nextElementSibling(n)) { walked.add(n); all.add(n); }
  }
  return [...all];
}

// `from` is the document (search its children) or a set of elements. `below` is false once a
// selector has only to narrow the set it was given rather than look below it.
function selectPositional(from, tokens, options, below) {
  const at = tokens.findIndex(isPositional);
  const before = tokens.slice(0, at);
  let rest = tokens.slice(at + 1);

  let elems;
  if (!before.length) elems = (Array.isArray(from) ? from : DomUtils.getChildren(from)).filter(isTag);
  else if (below || before.some(isTraversal)) elems = search([before], from, options);
  else elems = test(from, before, options);

  let result = pick(tokens[at], elems, options);
  if (!result.length || !rest.length) return result;

  const descends = rest.some(isTraversal);
  let next = options;
  if (descends) {
    if (isTraversal(rest[0])) {
      if (rest[0].type === SelectorType.Sibling || rest[0].type === SelectorType.Adjacent) {
        result = prepareContext(withNextSiblings(result), adapter);
      }
      rest = [UNIVERSAL, ...rest]; // css-select refuses a selector that opens with a combinator
    }
    // Matches have to hang off the set selected so far, not off anything above it.
    const within = new Set(result);
    next = { ...options, relativeSelector: false, rootFunc: (el) => within.has(el) };
  } else if (options.rootFunc) {
    next = { ...options, rootFunc: () => true };
  }

  if (rest.some(isPositional)) return selectPositional(result, rest, next, false);
  return descends ? search([rest], result, next) : test(result, rest, next);
}
