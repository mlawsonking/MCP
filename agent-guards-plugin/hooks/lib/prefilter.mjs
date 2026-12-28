// Whether a command is worth handing to the parser.
//
// The hook runs in front of every shell command, and loading the parser is most of its cost, so the
// ordinary `ls`, `git status`, `cd` and `npm run build` have to stop here.
//
// It must still wake on everything the engine can find, or a rule that passes its tests never runs for
// anyone using the plugin. That has happened twice: `bash <(curl …)` has no pipe and no package manager
// in it, and neither has `curl -o x.sh … && bash x.sh`. A check that did not run is not a check that
// passed. So agent-guards/test/plugin.mjs puts every command the engine tests and the corpus call a
// catch through this, and every fetcher and decoder the engine knows by name; add a rule there and this
// has to keep up.

// The name of a program, however it is reached: `/usr/bin/npm`, `npm.cmd`, `{npm,install,x}`, `<# x #>npm`.
const named = (names, before = '') => new RegExp(`(?:^|[\\s;&|(){},=>/\\\\\`${before}])(?:${names})(?:\\.(?:exe|cmd|bat|ps1))?(?=[\\s;&|(){},<>\`]|$)`, 'i');

const WORTH_PARSING = [
  named('npm|pnpm|yarn|bunx?|npx|pip[\\d.]*|pipx|uv|poetry|python[\\d.]*'),
  /\|/,
  /\b(iex|invoke-expression)\b/i,
  /[<>]\(/,                                // process substitution: bash <(curl …), curl … > >(bash)
  /<<</,                                   // here-string: bash <<< "$(curl …)"
  /(^|[\s;&(){}])(eval|source|\.)\s/,      // eval "$(curl …)", source <(curl …)
  /\s[-/]e(c|nc|nco\w*)?\s+[\w+/=]{16}/i,   // powershell -EncodedCommand …
  /\$\(|`/,                                // any command substitution in an execution position
];

// A download or a decode. On its own it runs nothing, but the next command can run what it wrote, so the file has
// to be remembered. The URL test is what catches a tool that is not listed.
const BRINGS_BYTES = [
  /:\/\//,
  /\bdownload(file|string|data)|\bwebclient\b|\burlretrieve\b|frombase64string/i,  // $c.DownloadFile('x.test/a', 'a.exe')
  named('curl|wget2?|fetch|aria2c|axel|lwp-download|lwp-request|get|lynx|links|elinks|w3m|httpie|https?|xh|iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer|bitsadmin|certutil'
    + '|scp|sftp|rsync|ssh|ftp|tftp|nc|ncat|netcat|socat|aws|gsutil|gcloud|az|gh|rclone|s3cmd|mc'
    + '|base64|base32|basenc|xxd|openssl|uudecode|gpg2?|gzip|gunzip|zcat|xz|unxz|xzcat|lzcat|bzip2|bunzip2|bzcat|zstd|unzstd|zstdcat|lz4|brotli|tar|unzip|7za?|expand-archive|mshta|docker|podman|nerdctl|kubectl'),
];

export function worthParsing(command) {
  // Quotes and backslashes inside a word vanish before the shell looks the word up, and $IFS is a space,
  // so the same questions are asked of the text without them: `cu""rl`, `"npm" install`, `\. $X`.
  const bare = command.replace(/\$\{IFS\}|\$IFS\b/g, ' ').replace(/["'\\]/g, '');
  for (const text of bare === command ? [command] : [command, bare]) {
    if (WORTH_PARSING.some((re) => re.test(text))) return true;
    if (BRINGS_BYTES.some((re) => re.test(text))) return true;
  }
  return false;
}
