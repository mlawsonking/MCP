// A shallower copy of a very deeply nested page, which converts faster. Used on the thread in reader.cjs.
//
// jsdom and Readability walk up or down the whole nest again for nearly every element in it, so their
// time grows with the square of the depth: 2,000 nested <div>s took 18 seconds. Real pages get that deep
// by leaving a <div> or <font> open in a loop. Those elements only group or style things, so an outer
// one can be split around the deep element inside it, which moves that element up a level:
//
//     <div>a <div>b</div> c</div>    becomes    <div>a </div><div>b</div><div> c</div>
//
// The copy itself has all the text, in order and with the same line breaks. But Readability can choose
// differently on it: split an article's own <div> and it may keep one half. So reader.cjs uses what
// comes of the copy only when that has every character of the page, and otherwise converts the page as
// it is, however long that takes.

const { parse, serialize } = require('parse5');

const LEAVE = 512; // pages no deeper than this are converted as they are
const TARGET = 200; // how deep the copy is
const DEEPEST = 6000; // a page this deep cannot be converted as it is: 5,000 levels took 20 seconds
const ABSURD = 10000; // not a page anybody wrote, and not worth a copy
// The levels of all the copy's elements added up, which is what its conversion time goes by: about one
// second for each 90,000. Trying it comes on top of the time the page itself gets, so a copy that
// would take longer than some 5 seconds is left out. 20,000 paragraphs next to a deep nest are 80,000.
const MOST_WORK = 400000;

const SPLIT = new Set(['div', 'span', 'font', 'center', 'big', 'small', 'u']);
const INLINE = new Set(['a', 'abbr', 'b', 'big', 'br', 'cite', 'code', 'em', 'font', 'i', 'img', 'q', 's', 'small', 'span', 'strong', 'sub', 'sup', 'u']);
const UNSEEN = new Set(['head', 'script', 'style', 'noscript']);
const MEDIA = new Set(['img', 'iframe', 'embed', 'object', 'video', 'audio']);

const childrenOf = (n) => (n.content ? [n.content] : n.childNodes || []);
const squash = (s) => s.replace(/\s+/g, '');

// For each node, how many levels there are below it and whether it is only text and inline elements.
function measure(document) {
  const height = new Map();
  const inline = new Map();
  const todo = [document]; // a list of our own, because pages nest deeper than the call stack goes
  while (todo.length) {
    const n = todo[todo.length - 1];
    if (!height.has(n)) { height.set(n, 0); for (const c of childrenOf(n)) todo.push(c); continue; }
    todo.pop();
    let h = 0; let flat = !n.tagName || INLINE.has(n.tagName);
    for (const c of childrenOf(n)) { h = Math.max(h, 1 + height.get(c)); flat = flat && inline.get(c); }
    height.set(n, h);
    inline.set(n, flat);
  }
  return { height, inline };
}

// What a full conversion has to contain: the text without its spaces, and how many pictures and players.
function contents(document) {
  const text = [];
  let media = 0;
  const todo = [document];
  while (todo.length) {
    const n = todo.pop();
    if (n.nodeName === '#text') text.push(n.value);
    if (UNSEEN.has(n.tagName) || !n.childNodes) continue;
    if (MEDIA.has(n.tagName)) media++;
    for (let i = n.childNodes.length - 1; i >= 0; i--) todo.push(n.childNodes[i]);
  }
  return { text: squash(text.join('')), media };
}

// Returns null for a page that is not very deep. Otherwise { copy, complete, hopeless }: the shallower
// page, or null if it cannot be made one; a test for whether an article Readability found in it is the
// whole page; and whether converting the page as it is would only run out of time.
// `hints` are the patterns by which Readability takes a class or id as a reason to drop a block. A
// block matching one is never split, or what was inside it would no longer be dropped with it.
function unnest(html, hints) {
  const document = parse(html, { scriptingEnabled: false }); // as jsdom does when scripts are off
  const { height, inline } = measure(document);
  const depth = height.get(document);
  if (depth <= LEAVE) return null;
  const hopeless = depth > DEEPEST;
  if (depth > ABSURD) return { copy: null, hopeless };
  const { text, media } = contents(document);

  const splits = (n) => SPLIT.has(n.tagName) && n.attrs.every(({ name, value }) => {
    if (name === 'class' || name === 'id') return !hints.some((h) => h.test(value));
    if (name === 'style') return !/display|visibility/i.test(value);
    return !/^(?:hidden|role|rel|itemprop|aria-.*)$/.test(name);
  });

  // `n` in pieces: each child that is too deep on its own, and the rest in copies of `n` around them.
  const pieces = (n, tooDeep) => {
    const parts = [];
    let run = null;
    for (const c of n.childNodes) {
      if (tooDeep(c)) { parts.push(c); run = null; continue; }
      if (!run) { run = { ...n, childNodes: [] }; parts.push(run); height.set(run, 0); inline.set(run, INLINE.has(n.tagName)); }
      run.childNodes.push(c); c.parentNode = run;
      height.set(run, Math.max(height.get(run), 1 + height.get(c)));
      if (!inline.get(c)) inline.set(run, false);
    }
    // A line of its own that is only a link reads as navigation to Readability if it is a <div>, and
    // is dropped, though it was kept as part of the bigger block. As a <p> it stays.
    for (const p of parts) {
      if (!tooDeep(p) && !INLINE.has(p.tagName) && p.childNodes && p.childNodes.every((c) => inline.get(c))) p.tagName = p.nodeName = 'p';
    }
    return parts;
  };

  // Splits what can be among `nodes`, whose parent is at `level`. With `only` it leaves blocks alone.
  const flatten = (nodes, level, only) => {
    const deep = (n) => level + 1 + height.get(n) > TARGET;
    const inside = (n) => level + 2 + height.get(n) > TARGET; // too deep if it stays in a piece
    const out = [];
    const left = [...nodes].reverse(); // a stack: the next node is at the end
    while (left.length) {
      const n = left.pop();
      const block = !INLINE.has(n.tagName);
      if (!deep(n) || !splits(n) || (only && block)) { out.push(n); continue; }
      if (block) {
        // Around a block there is a line break anyway. Around an inline element there is not, so those
        // are split first, inside this block, until what is deep in it is a block too.
        n.childNodes = flatten(n.childNodes, level + 1, true);
        if (n.childNodes.some((c) => inside(c) && INLINE.has(c.tagName))) { out.push(n); continue; }
      }
      const parts = pieces(n, inside);
      while (parts.length) left.push(parts.pop());
    }
    return out;
  };

  let deepest = 0;
  let work = 0;
  const todo = [[document, 0]];
  while (todo.length) {
    const [parent, level] = todo.pop();
    deepest = Math.max(deepest, level);
    if (parent.tagName) work += level;
    if (parent.content) { todo.push([parent.content, level + 1]); continue; }
    if (!parent.childNodes) continue;
    parent.childNodes = flatten(parent.childNodes, level, false);
    for (const n of parent.childNodes) { n.parentNode = parent; todo.push([n, level + 1]); }
  }
  return {
    // A page that is hopeless as it is has only this one try, so there the copy may take all the time.
    copy: deepest > LEAVE || (work > MOST_WORK && !hopeless) ? null : serialize(document, { scriptingEnabled: false }),
    hopeless,
    complete: (article) => squash(article.textContent) === text
      && (article.content.match(new RegExp(`<(?:${[...MEDIA].join('|')})\\b`, 'g')) || []).length === media,
  };
}

module.exports = { unnest };
