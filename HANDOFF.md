# Handoff

Last updated 2026-12-27. This file is public, like the rest of the repository. Keep secrets, personal
details and private plans out of it.

## State

- Pull request 1, the December hardening, is merged. Three draft pull requests against `main` follow it:
  3, `js-sha3-0.16` (replaces Dependabot's pull request 2, which cannot pass alone); 4, `guards-gaps-2026-12` (this
  file, the detection work and the version bumps); 5, `api-limits-2026-12` (`agent-tools-api` only). CI passed on
  all three, and they merge cleanly in that order.
- npm still has `agent-guards` 0.4.0 and the six servers at 1.4.0. The branch prepares 0.5.0 and 1.5.0. Nothing
  is published.
- The Claude Code plugin goes to 1.6.0. It installs from `main`, so merging is its release.
- The hosted APIs are deployed by hand with `vercel` from each product folder. Merging does not deploy them, and
  the live `agent-tools-api` is older than pull request 1.
- `rules.yml` rebuilds, signs and commits the rules bundle to `main` every day at 04:20 UTC.

## Layout

- `agent-guards/` is the core and the only place engines are edited. `scripts/sync-shared.js` copies it into the
  products, the six `*-mcp` facades and the plugin. Edit the source, run the script, commit both.
- `engines/shellcmd.js` reads commands and finds installs, in Bash and PowerShell. `shellflow.js` follows a
  downloaded file to where it runs, `powershellflow.js` does that for PowerShell, `scriptflow.js` reads programs
  given inline (Python, Node, Perl and so on), `shellwords.js` holds shared vocabulary, `pkgname.js` checks names.
- `agent-guards-plugin/hooks/` is the plugin. `lib/prefilter.mjs` decides which commands are read at all. A new
  engine rule does nothing for plugin users until the prefilter wakes for it. `lib/analyse.mjs` decides on package
  names first, then the rest. `lib/session.mjs` keeps what was downloaded between calls, in
  `~/.agent-guards/sessions/`.
- `scripts/session-report.js` replays a set of commands and sessions through the real hook. `--plugin` points it at
  another version.
- `agent-tools-api/lib/html.mjs` (parse5 and css-select) replaced cheerio. `lib/reader.cjs` runs jsdom in a worker.
  On `api-limits-2026-12`: `lib/threads.cjs` (threads, queue, memory), `lib/extractor.cjs`, `lib/unnest.cjs`.

## Build and test

Node 24. CI is `.github/workflows/test.yml`, and each step runs locally as written there. The main ones:

    cd agent-guards && npm ci && node test/run.cjs
    node scripts/sync-shared.js --check
    node scripts/corpus-report.js
    node scripts/benign-report.js --check agent-guards/corpus/benign/baseline.json
    node scripts/session-report.js --check agent-guards/corpus/sessions/baseline.json
    node scripts/audit-deps.js

After any change under `agent-guards-plugin/`, bump its version in `plugin.json` and `marketplace.json`, then run
`node scripts/check-plugin-version.js --update`.

## Rules and decisions

- Never weaken a test or a corpus case to get green. A known miss is recorded as `miss`.
- No new rules for reworded prompt injection. It is a documented limit: 0 of 30 on the hidden set.
- `corpus/holdout-2026-12` and `corpus/holdout-2026-12b` are spent. Their misses are listed and were not fixed
  afterwards. Before the next round of rule work, make a new hidden set and commit its
  hashes first.
- Swapped letters and download-then-run warn and do not block. A wrong block costs more.
- A download whose checksum was verified still warns, because the text cannot show where the checksum came from.
- An install command that cannot be read in eight seconds asks the user. A hook killed at ten seconds would let
  it through.
- An exemption that would have removed 19 name false alarms was rejected: it lost 41 known malicious names.
- Package names are decided before the download tracker runs. A crash there loses a warning, never a block.
- Anything that builds text while reading a command is priced first (`expansion` in `shellflow.js`, `grow` in
  `powershellflow.js`). A short command can otherwise grow until Node dies, and a dead hook lets the command run.
- Not reported on purpose: `git clone` then run, a package manager installing a downloaded package, and
  `docker compose up` with a downloaded file.
- zod is on 4.x because the advisory covers all of 3.x. `test/interface.mjs` holds the MCP interface to its
  earlier bytes.
- cheerio was replaced because no release of it allows the fixed parsers.
- `/api/read` uses its shallower copy of a deep page only when no text is missing from it. Readability is pinned to
  0.6.0; run `test/readability.cjs` before upgrading.
- The queues of `/api/read` and `/api/extract` are bounded by waiting time and text size, not by a count: a count
  refused ordinary bursts. Keep the 16 MB new-object limit on the threads. Without it, one thread running out of
  memory can end the process.
- `agent-tools-api` is pinned to Node 24, or Vercel would pick 26.

## Known gaps

- Containers, 15 of 23 on the hidden set: `docker load` and `docker import`, remote build contexts, a Dockerfile on
  standard input, files shared through a named volume, `kubectl cp` with a pod's full name, `lxc exec`.
- Also missed there: PHP's `copy()`, `schtasks /tr`, `cd project-main` after unpacking `main.zip`, Perl backticks,
  Python `compile()` of a download, a heredoc on descriptor 3, `xargs -0 -n1 sh -c`.
- Missed in review: `tar xz -C dist` and then `./dist/install.sh` in a later call, `dpkg -i`,
  `ls *.sh | xargs -n1 bash`, `docker build -`.
- A PowerShell install whose name comes from a variable (`$p="crossenv"; npm i $p`) is not checked.
- False alarms: `wget --method=HEAD URL` and then a local file of the same name, `git stash` after a download, and
  one generated GitHub workflow that `cmd-dynamic-exec` flags (6 of 171 hidden sessions).
- A live Claude Code session has not been tried with the PowerShell matcher or the session file.
- `audit_dependencies` gets only advisory ids from OSV, so malware filed under a `GHSA-` id, like `crossenv`, is
  `caution` there and not `danger`.
- `check_vulnerabilities` and `audit_dependencies` without a version call a package malicious when any single version
  ever had a `MAL-` advisory. `axios` is one. `verify_package` asks about the latest version and does not.
- `/api/read` can time out above about 3,000 nested levels, or with 600 unclosed `<font>` tags with differing
  attributes. Above 6,000 levels it can refuse, above 10,000 it always does.
- Readability can drop text written directly in nested `<div>`s, with no sign of it. One page in an early comparison
  was 11% shorter and was never identified.
- Pages cut at 5 MB (`/api/read`) or 3 MB (`/api/extract`) are not marked as cut.
- `/api/extract`: 80 KB of reopened `<font>` tags can need over 1 GB and get a 500. Pages over 400,000 characters run
  one at a time.
- `/api/read` has one thread. Eight 0.5 MB articles at once took 6 to 21 seconds, and a request waits 20 at most.
- On Node 18, npm installs an `@hono/node-server` with a moderate advisory (GHSA-rmxm-3fg6-px4f). It has no Node
  18 fix and affects a file-serving feature these stdio servers do not use.

## Owner steps

The exact commands are in [RELEASE.md](RELEASE.md).

1. Merge in this order: `js-sha3-0.16`, `guards-gaps-2026-12`, `api-limits-2026-12`. Close pull request 2.
2. Turn on private vulnerability reporting in the repository settings. `SECURITY.md` depends on it.
3. Publish to npm from a clean `main`, `agent-guards` first, then the six servers, then the registry records.
4. Deploy `agent-tools-api` to a preview, try `/api/read` and `/api/extract`, then promote it.
5. In a live Claude Code session, try one "ask" prompt, one download in one command and its run in the next, and one
   PowerShell install.

## Where settings live

- `RULES_SIGNING_KEY`: GitHub Actions secret. The public half is in `agent-guards/lib/feed.js`.
- `POSTHOG_KEY`: Vercel environment variable, optional.
