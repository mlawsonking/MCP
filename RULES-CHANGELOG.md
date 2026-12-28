# Rules changelog

Every detection ruleset carries a version string, and every scan response returns the `rules_version`
that produced it. Pin to a version if you need a verdict to stay stable; read this file before you
upgrade.

Three rulesets are versioned separately because they ship in different places:

- **shared** (`agent-guards/engines/{injection,secrets,url}.js`) — prompt-injection patterns,
  obfuscation signals, secret and PII rules, URL structure analysis. Used by Agent Firewall, Email
  Guard, Code Guard and Payment Guard, and by the hosted APIs.
- **code** (`agent-guards/engines/code.js`) — the static code rules. Used by Code Guard.
- **name** (`agent-guards/engines/{pkgname,shellcmd}.js`) — package-name and command-shape rules.
  These run only in the Claude Code plugin's hooks, the `guard` CLI and the GitHub Action, all of
  which ship from this repository, so this ruleset can move without redeploying anything.

Two data sources are not versioned by us because they are fetched live and change upstream. Responses
report what was actually loaded instead:

- OFAC sanctioned addresses, and the ethereum-lists and ScamSniffer blocklists (Payment Guard). The
  response carries `coverage.lists_loaded` and `list_size`.
- The disposable-domain list (Email Guard, Agent Web Tools).

## name 2026.12.27

A download is followed further, and in more places. The `cmd-` rules warn and never block. The package-name rules
that block an install in Bash now also block it in the PowerShell tool.

| Rule | Change | Severity |
| --- | --- | --- |
| `cmd-download-then-run` | follows archives, containers, `ssh`, heredocs, functions, globs, loops, `find -exec` and the files that `python -c` or `node -e` writes | medium |
| `cmd-download-then-run` | in the Claude Code plugin, also when the run is in a later command of the same session | medium |
| `cmd-remote-to-shell`, `cmd-decode-to-shell` | also fire for `curl … \| bash -c "$0"`, `curl … \| xargs -I% sh -c %`, `while read` loops that `eval`, grouped commands, and a program fetched and executed inside a heredoc, a container or `python -c` | medium |
| all `cmd-` and `pkg-` rules | read commands given to the PowerShell tool | as before |
| `cmd-download-then-run` | no longer fires after `wget --spider` or `curl --head`, which save nothing, or on a value compared inside `[[ … ]]` | medium |

**The online package check**, which is not part of a ruleset, now treats a GitHub advisory for embedded malicious code
(CWE-506) that covers every version as malware. `crossenv` is one, and was reported as `caution`. In the `guard`
command, only a clean online answer now lifts a block on the name. `audit_dependencies` still sees advisory ids only,
so there such a package is `caution`.

**Archives.** What is unpacked into a folder of its own counts as downloaded. In a folder other things live in,
such as the project or `/tmp`, only a path that shares a name with the archive does. Building the unpacked
source with `make` counts as running it.

**Not reported.** `git clone` followed by running the clone, package managers installing a downloaded package,
and `docker compose up` with a downloaded file.

**For callers of the engine.** `parse()` takes `language`, `cwd`, `home`, `temp`, `windows`, `state` and
`keepState`. Without them it behaves as before: one command at a time, and nothing is kept.

## name 2026.12.26

Two gaps the corpus had recorded as misses, one new rule, and fewer false alarms. Verdicts change in
both directions, so read this before upgrading if you have pinned one.

| Rule | Change | Severity |
| --- | --- | --- |
| `cmd-download-then-run` | new: a file written by a download or a decode is run by a later command in the same input | medium |
| `pkg-name-near` | also fires on two neighbouring characters swapped, at any length from five up | medium |
| `cmd-dynamic-exec` | no longer fires on `source` or `.` of a named file whose folder is in a variable, unless something earlier in the same input could have written that file | medium |
| `cmd-remote-to-shell`, `cmd-decode-to-shell`, `cmd-unresolved-exec` | no longer fire when the interpreter was given a script file and the pipe is only its input; do fire through `sudo -u name`, `sudo -i`, `su -` and `bash -lc`, and for `irm` and `Invoke-RestMethod` | medium |

**Download, then run.** `curl -o x.sh … && bash x.sh` is followed through curl, wget,
Invoke-WebRequest, redirection, tee, mv, cp, cd, variables and in-place decompression. Reading, hashing,
extracting and `bash -n` are not running. A file that was checked against a checksum or signature in
between is still reported, with a message that says so, because the text does not show where the expected
value came from. The state lasts for one command: a download in one Bash tool call and the run in the
next are not connected.

**Swapped letters.** `lodahs` and `axois` are now reported. Every neighbouring swap of every name of five
or more characters on both bundled lists is caught, 64,553 of them, except under an npm scope that
popular packages already publish from. A swap does not count as one edit when added to another edit, so
long names are not matched more loosely than before.

**What an exemption needs.** A pipe into an interpreter is left alone only when a script is certainly named:
redirections are taken out first, and an option this does not know may own the word after it, so it keeps
the finding. A program given with `-c` is left alone only when it does not hand the pipe to a shell of its
own, as `bash -c sh` and `bash -c "$(cat)"` do. A seeded test crosses every classic shape with redirections, shell options, wrappers and
separators, and all of it has to be flagged.

**Reading the command.** Text in a heredoc is data wherever the heredoc is, including inside
`"$(cat <<'EOF' … )"`, the form agents use for commit messages. With an unquoted delimiter the shell still
runs the substitutions in the text, so those are read. `npm -g install`, `sudo -E npm install`,
`/usr/bin/npm`, `npm.cmd` and `npm i {a,b}` are read as the installs they are, and an expansion in a version
no longer hides the name before it.

**Messages.** Control, invisible and direction-changing characters, and backticks, are escaped in anything a
message quotes from a command or a package name.

Measured on the development set, before and after: ordinary commands flagged 14 of 2,752 and 2 of 2,752;
npm names 37 of 2,597 and PyPI names 69 of 1,728, both unchanged. Of 238,310 names listed as malicious
and not on the popular lists, the name rules flag 1,717, up from 1,639. Most of the rest do not imitate a
popular name, so that is not a detection rate.

Several scans were quadratic in the length of the command, and a 20,000-character pipeline took nine
seconds. Package names are read wherever they are in a command. Risky shapes past 200,000 characters, not
counting comments and heredoc text, are read as far as time allows. Whatever is left out is returned in
`unchecked`. Brace lists add at most 3,000 words to a command line; past that the words are read as written.
The plugin's hook says what was left out, and asks the user to decide when such a command installs anything.
It reads commands over 4,000 characters in a separate process, and answers after eight seconds whether or not
that process has finished, because a hook killed at ten seconds lets the command run unchecked.

## name 2026.07.31

First release. Seven rule IDs across two engines, answering "does this look like a name chosen to be
mistaken for a real one" and "is this command about to run something it just downloaded". Neither
engine touches the network, because they run inside a PreToolUse hook that sits in front of every
shell command an agent issues.

| Rule | Fires on | Severity |
| --- | --- | --- |
| `pkg-name-nonascii` | any character outside ASCII in a package name | critical |
| `pkg-name-separator` | the name matches a popular one once `-`, `_` and `.` are removed | critical |
| `pkg-name-confusable` | one substitution away from a popular name, and the pair is a visual lookalike | critical |
| `pkg-name-near` | one or two edits from a popular name, any edit | medium |
| `pkg-name-affix` | a popular name with `js`, `.js`, `node-` or `python-` attached | medium |
| `pkg-cached-verdict` | an earlier online check of this exact name returned danger or caution | inherits |
| `cmd-remote-to-shell` | a download piped straight into a shell | medium |

The comparison list is `agent-guards/data/popular-*.json`: the 3,000 most downloaded packages on npm
and on PyPI, dated inside the file. It is a snapshot, so a package that became popular after that
date is not on it.

Known false-positive rate, measured against 1,500 real npm packages sampled from ranks 3,001 to
12,500: 28 flagged, 2 of which would block (`date-format`, which collides with `dateformat`, and
`isurl`, which collides with `is-url`). Both are real packages differing from another real package
only by punctuation, which is the same shape as the `crossenv` attack. No rule that reads only the
name can separate them.

Two things this ruleset deliberately does not do: npm scopes are exempt from the similarity rules
when the scope is one that popular packages publish under, because only the scope's owner can
publish into it; and PyPI names are compared in PEP 503 form, because pip treats `discord.py`,
`discord-py` and `discord_py` as the same project.

## shared 2026.07.31

Two corrections, both about the ruleset describing itself wrongly rather than about what it detects.

`openai` no longer matches Anthropic keys. The pattern was `sk-(proj-)?…`, which `sk-ant-…` satisfies,
so an Anthropic key produced two findings and the redacted copy came back labelled `[REDACTED:OpenAI
API Key]`. It is now `sk-(?!ant-)(proj-)?…`. Nothing that matched before stops matching except an
Anthropic key, which the `anthropic` rule was already catching correctly.

The `hardcoded-*` catalog entry in the code scanner, which `/api/rules` serves, said "12 patterns"
and "All 15". The secret ruleset has held 22 patterns and 3 personal-data patterns since
`shared 2026.07.30.1`. The entry now counts them from the ruleset instead of stating them, so it
cannot fall behind again.

## shared 2026.07.30.1

Ten new secret patterns. No existing rule changed, so anything that matched before still matches.
A second release on the same date gets a `.1` rather than tomorrow's date.

New rules, by family:

- **Azure** — `azure-storage-key` (the `AccountKey=` value in a storage connection string),
  `azure-sas-token` (the `sig=` parameter), `azure-ad-secret` (Entra client secrets, which carry a
  distinctive `8Q~`/`7Q~` shape).
- **Google Cloud** — `gcp-sa-key-id` (the `private_key_id` in a service-account JSON) and
  `gcp-oauth-refresh` (`1//` refresh tokens). The PEM body inside a service-account file was already
  covered by `private-key`.
- **Connection strings** — `db-connection-uri` redacts just the password out of
  `postgres://user:pass@host` and the same shape for mysql, mongodb, redis, amqp, mssql and ftp, so
  the host and user stay readable. `connection-string-password` covers the ADO.NET/ODBC
  `Password=...;` form.
- **Other formats** — `sendgrid`, `gitlab-pat`, `huggingface`.

Secret rules go from 12 to 22. `RULESET_INFO.secrets.rules` and `/api/rules` counts move with them.

The rules now live in `agent-guards/engines/secrets.js` rather than `shared/lib/safety.js`. Behaviour
is identical; `shared/lib/safety.js` re-exports the core under the same names.

## shared 2026.07.30

First versioned release.

- 11 prompt-injection and jailbreak patterns, each with a stable ID.
- 5 obfuscation signals: `zero-width-chars`, `bidi-override`, `unicode-tag-smuggling`, `hidden-html`,
  `html-comment-instruction`.
- 12 secret patterns and 3 PII patterns, each with a stable ID.
- `scanInjection`, `scanSecrets` and `analyzeUrl` now return `rules_version`.

**Redaction fix (behaviour change).** `scanSecrets` was redacting the wrong half of a match. It took
`m[1] || m[0]`, so `api_key = "hunter2"` removed the words `api_key` and left the value in the
`redacted` output, and a PEM block removed the literal `RSA ` while every line of the key body
survived. It also did a document-wide `split/join` on the matched text, so redacting `RSA ` corrupted
unrelated text elsewhere in the document.

Each rule now declares which capture group holds the secret, the private-key rule matches the whole
armoured block, and redaction splices exact character spans back-to-front with overlapping spans
merged. The `redacted` string and `preview` values change. Findings, verdicts and response shape do
not.

Anyone who relied on `redacted` being safe to log or forward should re-run anything they kept.

## code 2026.07.30

First versioned release. No rule behaviour changed.

- 31 code rules across 12 categories, each with a stable ID, covering JS/TS, Python and
  language-agnostic patterns.
- `GET /api/rules` returns 32 entries: the 31 code rules plus one grouped `hardcoded-*` entry standing
  in for the shared secret ruleset.
- `scanCode` and `scanDiff` now return `rules_version`.

## How to bump

1. Change the rule in `shared/lib/safety.js` or `code-guard/lib/codescan.js`.
2. Bump `RULES_VERSION` / `CODE_RULES_VERSION` in that same file.
3. Add an entry here saying what changed and what a caller might now see differently.
4. `node scripts/sync-shared.js` if you touched a shared file, then run the suites.
