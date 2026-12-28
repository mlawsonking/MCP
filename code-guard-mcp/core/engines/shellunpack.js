// GENERATED FILE - do not edit here. Your change will be overwritten.
// Source of truth: agent-guards/engines/shellunpack.js
// Regenerate: node scripts/sync-shared.js
// Two kinds of command that move files somewhere else to be run: one that unpacks an archive, and one that
// starts something in a container. This only reads their arguments; shellflow.js decides what follows.

const ARCHIVE = /\.(tar(\.\w+)?|t[gxb]z2?|tzst|zip|7z|rar|whl|nupkg|vsix|jar|gem|crate|gz|xz|bz2|zst)$/i;

// { archive: index into args or null for standard input, dir: string or null, members: [names], strip: bool }
// or null when this does not unpack anything to disk.
function unpacking(name, args) {
  if (name === 'tar' || name === 'bsdtar' || name === 'gtar') return untar(args);
  if (name === 'unzip') return unzip(args);
  if (name === '7z' || name === '7za' || name === '7zr' || name === '7zz') {
    if (args[0] !== 'x' && args[0] !== 'e') return null;
    if (args.some((a) => /^-so$/i.test(a))) return null;
    const dir = args.find((a) => /^-o./.test(a));
    const at = args.findIndex((a, i) => i > 0 && a[0] !== '-');
    return at === -1 ? null : { archive: at, dir: dir ? dir.slice(2) : null, members: [], strip: false };
  }
  if (name === 'unrar') return /^[xe]$/.test(args[0] || '') && args[1] ? { archive: 1, dir: args[2] || null, members: [], strip: false } : null;
  if (name === 'unar' || name === 'dtrx' || name === 'ouch') {
    const flag = args.findIndex((a) => a === '-o' || a === '-output-directory' || a === '--dir' || a === '-d');
    const at = args.findIndex((a, i) => a[0] !== '-' && !/^(d|decompress)$/.test(a) && i !== flag + 1);
    return at === -1 ? null : { archive: at, dir: flag === -1 ? null : args[flag + 1], members: [], strip: false };
  }
  if (name === 'jar') return /^-?x\w*f|^--extract/.test(args[0] || '') && args[1] ? { archive: 1, dir: null, members: [], strip: false } : null;
  if (name === 'ditto') {
    const plain = args.map((a, i) => i).filter((i) => args[i][0] !== '-');
    return args.some((a) => /^-\w*x/.test(a)) && plain.length === 2 ? { archive: plain[0], dir: args[plain[1]], members: [], strip: false } : null;
  }
  if (name === 'expand-archive') {
    let archive = null;
    let dir = null;
    const plain = [];
    for (let i = 0; i < args.length; i++) {
      const m = /^-([a-z]+)$/i.exec(args[i]);
      if (!m) { plain.push(i); continue; }
      const p = m[1].toLowerCase();
      if ('path'.startsWith(p) || 'literalpath'.startsWith(p)) archive = ++i;
      else if ('destinationpath'.startsWith(p)) dir = args[++i];
    }
    if (archive === null && plain.length) archive = plain.shift();
    if (dir === null && plain.length) dir = args[plain.shift()];
    // With no destination it makes a folder named after the archive.
    if (archive === null || args[archive] === undefined) return null;
    return { archive, dir: dir || String(args[archive]).replace(/^.*[\\/]/, '').replace(/\.zip$/i, ''), members: [], strip: false };
  }
  if (/^python[\d.]*$/.test(name) && args[0] === '-m' && /^(zipfile|tarfile)$/.test(args[1] || '')) {
    const at = args.findIndex((a) => a === '-e' || a === '--extract');
    return at === -1 || !args[at + 1] ? null : { archive: at + 1, dir: args[at + 2] || null, members: [], strip: false };
  }
  return null;
}

function untar(args) {
  let extract = false;
  let archive = null;
  let dir = null;
  let strip = false;
  const plain = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith('--')) {
      if (a === '--extract' || a === '--get') extract = true;
      else if (a === '--to-stdout' || a === '--list' || a === '--create') return null;
      else if (a === '--file') archive = ++i;
      else if (a.startsWith('--file=')) archive = { v: a.slice(7) };
      else if (a === '--directory' || a === '--cd') dir = args[++i];
      else if (a.startsWith('--directory=')) dir = a.slice(12);
      else if (a.startsWith('--strip')) { strip = true; if (!a.includes('=')) i++; }
      else if (a === '--exclude' || a === '--transform' || a === '--use-compress-program' || a === '--wildcards-match-slash') i++;
      continue;
    }
    // The first word needs no dash: `tar xzf a.tgz`.
    if (a[0] === '-' && a.length > 1 ? true : i === 0 && /^[a-zA-Z]+$/.test(a)) {
      const letters = a.replace(/^-/, '');
      const bare = a[0] !== '-';
      for (let c = 0; c < letters.length; c++) {
        const l = letters[c];
        if (l === 'x') extract = true;
        else if (l === 'c' || l === 't' || l === 'O' || l === 'r' || l === 'u') return null;
        else if ('fCTXIb'.includes(l)) {
          // Without a dash the values follow in order; with one, the rest of the word is the value.
          const rest = !bare && c + 1 < letters.length ? letters.slice(c + 1) : null;
          const at = rest === null ? ++i : null;
          if (l === 'f') archive = at === null ? { v: rest } : at;
          else if (l === 'C') dir = rest === null ? args[at] : rest;
          if (rest !== null) break;
        }
      }
      continue;
    }
    plain.push(i);
  }
  if (!extract) return null;
  const from = archive === null ? null : typeof archive === 'object' ? archive : args[archive] === undefined || args[archive] === '-' || args[archive] === '/dev/stdin' ? null : archive;
  return { archive: from, dir, members: plain.map((i) => args[i]).filter((m) => !/[*?[]/.test(m)), strip };
}

function unzip(args) {
  let dir = null;
  const plain = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-d') { dir = args[++i]; continue; }
    if (a === '-x') break;
    if (/^-d./.test(a)) { dir = a.slice(2); continue; }
    if (a[0] === '-' && a.length > 1) { if (/[pltvzZ]/.test(a)) return null; continue; }
    plain.push(i);
  }
  if (!plain.length) return null;
  return { archive: plain[0], dir, members: plain.slice(1).map((i) => args[i]).filter((m) => !/[*?[]/.test(m)), strip: false };
}

// ---------------------------------------------------------------- containers

const ENGINES = new Set(['docker', 'podman', 'nerdctl', 'finch', 'docker-compose', 'podman-compose']);
const RUN_VALUES = new Set(['-e', '--env', '--env-file', '--name', '-p', '--publish', '--network', '--net', '-u', '--user', '-h', '--hostname', '-l', '--label', '-m', '--memory',
  '--memory-swap', '--cpus', '--cpu-shares', '--cpuset-cpus', '--platform', '--restart', '--add-host', '--cap-add', '--cap-drop', '--device', '--gpus', '--security-opt', '--shm-size',
  '--tmpfs', '--ulimit', '--pull', '--pid', '--ipc', '--uts', '--userns', '--log-driver', '--log-opt', '--dns', '--entrypoint', '--volumes-from', '--cidfile', '--runtime', '--stop-signal',
  '--stop-timeout', '--sysctl', '--health-cmd', '--health-interval', '--ip', '--link', '--expose', '--group-add', '--cgroup-parent', '--isolation', '--annotation', '--mount', '-v', '--volume',
  '-w', '--workdir', '--detach-keys', '--index', '-a', '--attach', '--authfile', '--arch', '--os', '--pod', '--secret', '--umask', '--tz']);

// What a container command does:
//   { kind: 'run' | 'exec', image, container, mounts: [[host, inside]], workdir, entrypoint, at }   `at` is the index in
//       args of the first word of the command that runs inside, or args.length
//   { kind: 'build', context, file }   { kind: 'load', archive, name }   { kind: 'copy', from, to }
// null when it is none of these.
function containerCall(name, args) {
  if (name === 'kubectl' || name === 'oc' || name === 'k3s' || name === 'microk8s') return kubernetes(args);
  if (!ENGINES.has(name)) return null;
  let i = 0;
  const flags = () => { while (i < args.length && args[i][0] === '-') i += ['-H', '--host', '-c', '--context', '--config', '-l', '--log-level', '-f', '--file', '-p', '--project-name', '--profile', '--env-file', '-n', '--namespace'].includes(args[i]) ? 2 : 1; };
  flags();
  let compose = /compose$/.test(name);
  if (args[i] === 'compose') { compose = true; i++; flags(); }
  if (['container', 'image', 'buildx', 'builder'].includes(args[i])) { i++; flags(); }
  const sub = args[i++];

  if (sub === 'run' || sub === 'exec' || sub === 'create') {
    const call = { kind: sub === 'exec' ? 'exec' : 'run', image: null, container: null, mounts: [], workdir: null, entrypoint: null, at: args.length, compose };
    for (; i < args.length; i++) {
      const a = args[i];
      if (a[0] !== '-') break;
      const eq = a.startsWith('--') ? a.indexOf('=') : -1;
      let flag = eq === -1 ? a : a.slice(0, eq);
      let value = eq === -1 ? undefined : a.slice(eq + 1);
      // `-v/a:/b` and `-itv /a:/b`.
      const bundle = /^-([a-zA-Z]+)([^a-zA-Z].*)?$/.exec(a);
      if (eq === -1 && !a.startsWith('--') && bundle && a.length > 2) {
        const k = [...a.slice(1)].findIndex((l) => RUN_VALUES.has(`-${l}`));
        if (k !== -1) { flag = `-${a[k + 1]}`; if (a.length > k + 2) value = a.slice(k + 2); }
      }
      if (RUN_VALUES.has(flag) && value === undefined) value = args[++i];
      if (value === undefined) continue;
      if (flag === '-v' || flag === '--volume') { const m = volume(value); if (m) call.mounts.push(m); }
      else if (flag === '--mount') { const m = mount(value); if (m) call.mounts.push(m); }
      else if (flag === '-w' || flag === '--workdir') call.workdir = value;
      else if (flag === '--entrypoint') call.entrypoint = value;
      else if (flag === '--name') call.container = value;
    }
    if (i >= args.length) return null;
    if (call.kind === 'exec') call.container = args[i]; else call.image = args[i];
    call.at = i + 1;
    return call;
  }
  if (sub === 'build') {
    let file = null;
    let context = null;
    for (; i < args.length; i++) {
      const a = args[i];
      if (a === '-f' || a === '--file') { file = args[++i]; continue; }
      if (a.startsWith('--file=')) { file = a.slice(7); continue; }
      if (a === '-') { context = '-'; continue; }
      if (a[0] === '-') {
        if (!a.includes('=') && /^(-t|--tag|--build-arg|--target|--platform|--label|--network|--cache-from|--cache-to|-o|--output|--progress|--secret|--ssh|--iidfile|--builder|--add-host|--build-context|--metadata-file|--shm-size|-m|--memory|--ulimit|--isolation|--pull-policy)$/.test(a)) i++;
        continue;
      }
      context = a;
    }
    return { kind: 'build', context, file };
  }
  if (sub === 'load') {
    let archive = null;
    for (; i < args.length; i++) {
      if (args[i] === '-i' || args[i] === '--input') archive = args[i + 1];
      else if (args[i].startsWith('--input=')) archive = args[i].slice(8);
    }
    return { kind: 'load', archive, name: null };
  }
  if (sub === 'import') {
    const plain = args.slice(i).filter((a, k, all) => a[0] !== '-' && !/^(-c|--change|-m|--message|--platform)$/.test(all[k - 1] || '') || a === '-');
    return plain.length ? { kind: 'load', archive: plain[0] === '-' ? null : plain[0], name: plain[1] || null } : null;
  }
  if (sub === 'cp' || sub === 'copy') {
    const plain = args.slice(i).filter((a) => a[0] !== '-' || a === '-');
    return plain.length === 2 ? { kind: 'copy', from: plain[0], to: plain[1] } : null;
  }
  return null;
}

function kubernetes(args) {
  const values = ['-n', '--namespace', '-c', '--container', '--context', '--kubeconfig', '--cluster', '--user', '--image', '-l', '--selector', '--restart', '--overrides', '--env', '--port'];
  let i = 0;
  while (i < args.length && (args[i][0] === '-' || args[i] === 'kubectl')) i += values.includes(args[i]) ? 2 : 1;
  const sub = args[i++];
  if (sub === 'exec' || sub === 'run') {
    let container = null;
    let image = null;
    for (; i < args.length; i++) {
      if (args[i] === '--') { i++; break; }
      if (args[i].startsWith('--image=')) { image = args[i].slice(8); continue; }
      if (args[i] === '--image') image = args[i + 1];
      if (args[i][0] === '-') { if (values.includes(args[i])) i++; continue; }
      if (container !== null) break;
      container = args[i];
    }
    return container === null ? null : { kind: sub, image, container, mounts: [], workdir: null, entrypoint: null, at: i, compose: false };
  }
  if (sub === 'cp') {
    const plain = args.slice(i).filter((a, k, all) => a[0] !== '-' && !values.includes(all[k - 1]));
    return plain.length === 2 ? { kind: 'copy', from: plain[0], to: plain[1] } : null;
  }
  return null;
}

// `/host:/inside:ro`, and `C:\host:/inside`.
function volume(v) {
  const m = /^((?:[A-Za-z]:(?=[\\/]))?[^:]+):((?:[A-Za-z]:(?=[\\/]))?[^:]+)(?::[\w,]+)?$/.exec(v);
  return m && /[\\/.$~\0]/.test(m[1]) ? [m[1], m[2]] : null;
}
function mount(v) {
  const o = Object.create(null);
  for (const part of String(v).split(',')) { const eq = part.indexOf('='); if (eq !== -1) o[part.slice(0, eq).toLowerCase()] = part.slice(eq + 1); }
  const from = o.source || o.src;
  const to = o.target || o.destination || o.dst;
  return from && to && o.type !== 'volume' && o.type !== 'tmpfs' ? [from, to] : null;
}

module.exports = { unpacking, containerCall, ARCHIVE };
