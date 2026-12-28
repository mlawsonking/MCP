// GENERATED FILE - do not edit here. Your change will be overwritten.
// Source of truth: agent-guards/engines/scriptflow.js
// Regenerate: node scripts/sync-shared.js
// What a short inline program (`python -c`, `node -e`, a heredoc fed to python) does with a download.
//
// This is not an interpreter for those languages. It answers two questions about text that is right there in
// the command: does it execute something it fetched, and which files does it write a download into. It
// follows names from one assignment to the next and nothing cleverer, so a program that wants to hide can.

const FETCHES = /(?<![\w.$])(?:get|getstore)\s*\(?\s*['"]https?:|require\s*\(\s*['"](?:node:)?https?['"]\s*\)\s*\.\s*(?:get|request)|\b(urlopen|urlretrieve|requests\s*\.\s*(get|post|request)|httpx\s*\.\s*(get|post|stream)|http\s*\.\s*get|https\s*\.\s*get|fetch|axios(\s*\.\s*get)?|got|Net::HTTP|URI\s*\.\s*open|URI\s*\(|open-uri|LWP|HTTP::Tiny|file_get_contents\s*\(\s*['"]https?:|curl_exec|wget\s*\.\s*download|WebClient)/;
const RUNS_TEXT = /(?:^|[^\w.])(exec|eval|execfile|compile|instance_eval|class_eval|new\s+Function|Function|vm\s*\.\s*run\w*|runInThisContext|runInNewContext)\s*[ (]|\.\s*runIn(?:This|New)Context\s*\(/;
// Calls that start a program. `.load(` and `.exec(` belong to a hundred libraries, so after a dot they count only
// on the modules that do this, or on a name the program gave one of them.
const PROCESS_CALLS = 'system|popen|Popen|run|call|check_call|check_output|getoutput|spawn|spawnSync|exec|execSync|execFile|execFileSync|execv\\w*|startfile|run_path|run_module|import_module';
const BARE = new RegExp(`(?<![\\w$.])(?:system|popen|Popen|check_call|check_output|getoutput|spawn|spawnSync|exec|execSync|execFile|execFileSync|execv\\w*|run_path|run_module|import_module|require|load|source|passthru|shell_exec|proc_open)\\s*[ (]`, 'g');
const BARE_SUBPROCESS = /(?<![\w$.])(?:run|call)\s*\(/g;
const PROCESS_MODULES = ['subprocess', 'os', 'sp', 'child_process', 'cp', 'commands', 'runpy', 'pty', 'importlib', 'Kernel', 'Open3'];
function startsIn(src) {
  const names = [...PROCESS_MODULES];
  for (const m of src.matchAll(/(?<![\w$])([\w$]{1,60})\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*['"](?:node:)?child_process['"]/g)) names.push(m[1]);
  for (const m of src.matchAll(/(?<![\w$])(?:subprocess|os|runpy)\s+as\s+(\w{1,60})|\*\s+as\s+([\w$]{1,60})\s+from\s+['"](?:node:)?child_process/g)) names.push(m[1] || m[2]);
  const owned = new RegExp(`(?:(?<![\\w$.])(?:${names.slice(0, 40).map((n) => n.replace(/\$/g, '\\$&')).join('|')})|child_process['"]\\s*\\))\\s*\\.\\s*(?:${PROCESS_CALLS})\\s*[ (]`, 'g');
  // A program can have a `run` of its own.
  return /\bsubprocess\b/.test(src) && !/\bdef\s+(?:run|call)\s*\(|\bfrom\s+(?!subprocess\b)[\w.]+\s+import\s[^\n;]*\b(?:run|call)\b/.test(src) ? [owned, BARE, BARE_SUBPROCESS] : [owned, BARE];
}
const STRING = /^\s*[rbuf]{0,2}(['"`])((?:(?!\1)[^\\]|\\.)*)\1/;
const SHELL_LIST = /^\s*(?:\[\s*)?(['"])(?:\/\S*\/)?(?:ba|z|da)?sh\1\s*,\s*\[?\s*(['"])-\w*c\2\s*,\s*/;
const MAX_PROGRAM = 100000;

const word = (name) => new RegExp(`(?<![\\w$])${name.replace(/[$]/g, '\\$&')}(?![\\w$])`);

// Statements, near enough: newlines and semicolons outside brackets and quotes.
function statements(text) {
  const out = [];
  let depth = 0;
  let quote = null;
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\\') { i++; continue; }
    if (quote) { if (ch === quote) quote = null; continue; }
    if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue; }
    if (ch === '(' || ch === '[') depth++;
    else if ((ch === ')' || ch === ']') && depth) depth--;
    else if (ch === '\n' || ch === ';' || (depth === 0 && (ch === '{' || ch === '}'))) {
      if (ch === '\n' && depth) continue;
      out.push(text.slice(from, i));
      from = i + 1;
    }
  }
  out.push(text.slice(from));
  return out.map((s) => s.trim()).filter((s) => s && !/^(#(?!!)|\/\/)/.test(s)).slice(0, 400);
}

const literal = (expr) => { const m = /^\s*[rbuf]{0,2}(['"])((?:(?!\1)[^\\\n]|\\.)*)\1\s*$/.exec(expr || ''); return m ? m[2] : null; };

// { runs: executes what it fetched, files: [literal paths it wrote a download to], starts: [those it then ran] }
function inlineProgram(text) {
  const result = { runs: false, files: [], starts: [], commands: [], rewrites: [] };
  // A run of hundreds of letters is data, an image or a key. Nothing below needs it, and it is what makes
  // looking for names slow.
  const src = String(text || '').slice(0, MAX_PROGRAM).replace(/[\w$+/=]{300,}/g, 'x');
  const startCalls = startsIn(src);
  for (const re of startCalls) {
    for (const m of src.matchAll(re)) {
      if (result.commands.length >= 20) break;
      const args = src.slice(m.index + m[0].length, m.index + m[0].length + 5000);
      const list = SHELL_LIST.exec(args);
      const given = STRING.exec(list ? args.slice(list[0].length) : args);
      if (given && /\s/.test(given[2])) result.commands.push(given[2].replace(/\\(['"`\\])/g, '$1').replace(/\\n/g, '\n'));
    }
  }
  // `const h = require('https')` gives the module a name of its own.
  const modules = [...src.matchAll(/(?<![\w$])([\w$]+)\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*['"](?:node:)?(?:https?|axios|node-fetch|got|undici)['"]\s*\)/g)].slice(0, 20).map((m) => word(m[1]));
  const fetches = (expr) => FETCHES.test(expr) || modules.some((re) => re.test(expr) && !/\b(require|import)\s*\(/.test(expr));
  for (const m of src.matchAll(/(?<![\w$])(?:open\s*\(\s*(['"])([^'"\n]{1,500})\1\s*,\s*['"]w|writeFileSync\s*\(\s*(['"])([^'"\n]{1,500})\3)/g)) if (result.rewrites.length < 50) result.rewrites.push(m[2] || m[4]);
  if (!FETCHES.test(src) && !modules.length) return result;

  const held = new Set();        // names that hold a download
  const strings = new Map();     // names that hold a fixed string
  const files = new Map();       // path, or the name holding it -> literal path or null
  const holds = (expr) => fetches(expr) || [...held].some((n) => word(n).test(expr));
  const path = (expr) => {
    const e = String(expr || '').trim();
    const lit = literal(e);
    if (lit !== null) return { key: lit, path: lit };
    return /^[A-Za-z_$][\w$.]*$/.test(e) ? { key: e, path: strings.has(e) ? strings.get(e) : null } : null;
  };
  const wrote = (expr) => { const p = path(expr); if (p) { files.set(p.key, p.path); if (p.path) files.set(p.path, p.path); } };

  // `.then(t => eval(t))` and `for chunk in r` name the download in a parameter.
  const all = statements(src);
  for (let pass = 0; pass < 2; pass++) {
    for (const s of all) {
      const assigned = /^(?:(?:const|let|var|my|our|local|await|async|with|global)\s+)*([$@]?[A-Za-z_][\w$]*)(?:\s*,\s*[$\w]+)*\s*(?::[^=]+)?=(?![=>])\s*([\s\S]+)$/.exec(s);
      if (assigned) {
        const lit = literal(assigned[2]);
        if (lit !== null) strings.set(assigned[1], lit);
        else if (!/^\s*(open|File\.open|fs\.createWriteStream)\s*\(/.test(assigned[2]) && holds(assigned[2]) && !/urlretrieve/.test(assigned[2])) held.add(assigned[1]);
      }
      for (const m of s.matchAll(/(?<![\w$])([\w$]+)\s*\+=\s*([\w$.]+)/g)) if (holds(m[2])) held.add(m[1]);
      for (const m of s.matchAll(/(?<![\w$])([\w$]+)\s*\.\s*(?:push|append)\s*\(\s*([\w$.]+)/g)) if (holds(m[2])) held.add(m[1]);
      const as = /^(?:async\s+)?with\s+([\s\S]+?)\s+as\s+(\w+)/.exec(s);
      if (as && holds(as[1])) held.add(as[2]);
      if (holds(s)) for (const m of s.matchAll(/(?:\(\s*([\w$]+)\s*\)|\b([\w$]+)|\|\s*(\w+)\s*\||function\s*\(\s*(\w+)\s*\))\s*(?:=>|\{)?/g)) {
        const name = m[1] || m[3] || m[4] || (s.slice(m.index).startsWith(`${m[2]} =>`) || s.slice(m.index).startsWith(`${m[2]}=>`) ? m[2] : null);
        if (name && (/=>|function|\|/.test(m[0]) || s.slice(m.index + m[0].length - 2).startsWith('=>'))) held.add(name);
      }
      const loop = /^(?:async\s+)?for\s+(\w+)\s+in\s+([\s\S]+)$/.exec(s);
      if (loop && holds(loop[2])) held.add(loop[1]);

      const saved = /\b(?:urlretrieve|wget\s*\.\s*download|curl_\w+)\s*\(([\s\S]*)\)/.exec(s);
      if (saved) { const parts = saved[1].split(','); if (parts.length > 1) wrote(parts[1].replace(/^\s*(filename|out)\s*=/, '').replace(/\)\s*$/, '')); }
      // open('f','wb').write(data), Path('f').write_bytes(data), fs.writeFileSync('f', data), File.write('f', data)
      const opened = /\b(?:open|Path|file_put_contents|writeFile|writeFileSync|createWriteStream|File\.write|File\.open|IO\.write)\s*\(\s*((['"])(?:(?!\2).)*\2|[\w$.]+)/.exec(s);
      if (opened && /write|Write|put_contents|copyfileobj|pipe/.test(s) && holds(s)) wrote(opened[1]);
      const handle = /(?:with\s+)?open\s*\(\s*((['"])(?:(?!\2).)*\2|[\w$.]+)\s*,\s*(['"])[wax]b?\+?\3\s*\)\s*as\s+(\w+)\s*:?\s*([\s\S]*)$/.exec(s) || null;
      if (handle) strings.set(`handle:${handle[4]}`, handle[1]);
      const hw = /^\s*(\w+)\s*\.\s*write\s*\(([\s\S]*)\)/.exec(s) || /copyfileobj\s*\(\s*[^,]+,\s*(\w+)()/.exec(s) || (handle && /(\w+)\s*\.\s*write\s*\(([\s\S]*)\)/.exec(handle[5]));
      if (hw && strings.has(`handle:${hw[1]}`) && (/copyfileobj/.test(s) || holds(hw[2]))) wrote(strings.get(`handle:${hw[1]}`));
      const kept = /^(\w+)\s*=\s*open\s*\(\s*((['"])(?:(?!\3).)*\3|[\w$.]+)\s*,\s*(['"])[wax]b?\+?\4/.exec(s);
      if (kept) strings.set(`handle:${kept[1]}`, kept[2]);
    }
  }

  for (const s of all) {
    const code = RUNS_TEXT.exec(s);
    if (code && holds(s.slice(code.index + code[0].length))) { result.runs = true; break; }
    // subprocess.run(['bash', '-c', script]) and input=script
    // `.then(eval)`
    if (/\.\s*then\s*\(\s*(eval|Function)\s*\)/.test(s) && holds(s)) { result.runs = true; break; }
    const start = startCalls.map((re) => { re.lastIndex = 0; const m = re.exec(s); re.lastIndex = 0; return m; }).filter(Boolean).sort((a, b) => a.index - b.index)[0];
    if (!start) continue;
    const args = s.slice(start.index + start[0].length);
    if (!/^\s*(require|load|source|import_module)\b/.test(start[0]) && [...held].some((n) => word(n).test(args)) && /\b(sh|bash|zsh|python[\d.]*|node|perl|ruby|cmd|powershell|pwsh)\b|shell\s*=\s*True|^\s*[\w$.]+\s*(?:[),]|$)/.test(args)) { result.runs = true; break; }
    for (const [key, p] of files) {
      const named = p && args.includes(p);
      if (named || (/^[A-Za-z_$][\w$.]*$/.test(key) && !p && word(key).test(args)) || [...strings].some(([n, v]) => v === p && p && word(n).test(args))) result.starts.push(p || key);
    }
  }
  if (result.starts.length) result.runs = true;
  result.files = [...new Set([...files.values()].filter(Boolean))];
  return result;
}

module.exports = { inlineProgram, FETCHES };
