// Makes very deeply nested pages shallow enough to convert. Used on the thread in reader.cjs.
//
// jsdom and Readability walk up or down the whole nest again for nearly every element in it, so their
// time grows with the square of the depth: 1,000 nested <div>s take seconds and 2,000 took 25. Real
// pages get that deep by leaving a <div> or <font> open in a loop. Those elements only group or style
// things, so an outer one can be split around the deep element inside it, which moves that element up
// a level:
//
//     <div>a <div>b</div> c</div>    becomes    <div>a </div><div>b</div><div> c</div>
//
// Nothing is dropped or reordered and every line break stays, so the text is the same. (Browsers do
// something rougher: Chrome stops nesting at 512 levels.) Elements that mean something to the result,
// such as links, lists and hidden blocks, are never split. If a page is still too deep because of
// those, it is refused, because a cut-down answer would look like a whole one.

const { parse, serialize } = require('parse5');

const LEAVE = 512; // pages no deeper than this are not touched
const TARGET = 200; // how deep a page is once it has been made shallower
const TOO_DEEP = 1100; // if it could not be made shallower: much past this and the time limit cuts it off
const ABSURD = 10000; // not a page anybody wrote

const PLAIN = new Set(['div', 'span', 'font', 'center', 'big', 'small', 'u']);

const INLINE = new Set(['a', 'abbr', 'b', 'big', 'br', 'cite', 'code', 'em', 'font', 'i', 'img', 'q', 's', 'small', 'span', 'strong', 'sub', 'sup', 'u']);

const childrenOf = (n) => (n.content ? [n.content] : n.childNodes || []);

// How many levels there are below each element.
function heights(document) {
  const height = new Map();
  const todo = [document]; // a list of our own, because pages nest deeper than the call stack goes
  while (todo.length) {
    const n = todo[todo.length - 1];
    if (!height.has(n)) { height.set(n, 0); for (const c of childrenOf(n)) todo.push(c); continue; }
    todo.pop();
    let h = 0;
    for (const c of childrenOf(n)) h = Math.max(h, 1 + height.get(c));
    height.set(n, h);
  }
  return height;
}

const inline = (n) => !n.tagName || (INLINE.has(n.tagName) && n.childNodes.every(inline));

// Returns the page to convert: the same string unless it is too deep. Throws TooDeep.
// `hints` are the patterns by which Readability takes a class or id as a reason to drop a block. A
// block matching one is never split, or what was inside it would no longer be dropped with it.
class TooDeep extends Error {}
function unnest(html, hints) {
  const document = parse(html, { scriptingEnabled: false }); // as jsdom does when scripts are off
  const height = heights(document);
  const depth = height.get(document);
  if (depth <= LEAVE) return html;
  const refuse = () => { throw new TooDeep('the page is nested too deeply to convert'); };
  if (depth > ABSURD) refuse();

  const splits = (n) => PLAIN.has(n.tagName) && n.attrs.every(({ name, value }) => {
    if (name === 'class' || name === 'id') return !hints.some((h) => h.test(value));
    if (name === 'style') return !/display|visibility/i.test(value);
    return !/^(?:hidden|role|rel|itemprop|aria-.*)$/.test(name);
  });

  let deepest = 0;
  const todo = [[document, 0]];
  while (todo.length) {
    const [parent, level] = todo.pop();
    const deep = (n) => level + 1 + height.get(n) > TARGET;
    if (!childrenOf(parent).some(deep)) { deepest = Math.max(deepest, level + height.get(parent)); continue; }
    if (parent.content) { todo.push([parent.content, level + 1]); continue; }
    const out = [];
    const left = [...parent.childNodes].reverse(); // a stack: the next node is at the end
    while (left.length) {
      const n = left.pop();
      if (!deep(n) || !splits(n)) { out.push(n); n.parentNode = parent; continue; }
      const parts = [];
      const runs = [];
      let run = null;
      for (const c of n.childNodes) {
        if (level + 2 + height.get(c) > TARGET) { parts.push(c); run = null; continue; } // too deep if left inside
        if (!run) { run = { ...n, childNodes: [] }; parts.push(run); runs.push(run); }
        run.childNodes.push(c); c.parentNode = run;
        height.set(run, Math.max(height.get(run) || 0, 1 + height.get(c)));
      }
      // A line of its own that is only a link reads as navigation to Readability if it is a <div>, and
      // is dropped, though it was kept as part of the bigger block. As a <p> it stays.
      if (!INLINE.has(n.tagName)) for (const r of runs) if (r.childNodes.every(inline)) r.tagName = r.nodeName = 'p';
      while (parts.length) left.push(parts.pop());
    }
    parent.childNodes = out;
    for (const n of out) todo.push([n, level + 1]);
  }
  if (deepest > TOO_DEEP) refuse();
  return serialize(document, { scriptingEnabled: false });
}

module.exports = { unnest, TooDeep };
