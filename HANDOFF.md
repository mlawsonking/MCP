# Handoff

Last updated 2026-12-27. This file is public, like the rest of the repository. Keep secrets, personal
details and private plans out of it.

## State

- Branch `production-hardening-2026-12` holds the December 2026 hardening work, in one draft pull request.
- npm packages are unchanged at `agent-guards` 0.4.0 and the facades at 1.4.0. The fixes reach npm users only
  after a publish.
- The Claude Code plugin goes to 1.5.0. It installs from `main`, so merging is its release.
- The hosted APIs are deployed by hand with `vercel --prod` from each product folder. Merging does not
  deploy them.
- `rules.yml` rebuilds, signs and commits the rules bundle to `main` every day at 04:20 UTC.

## Layout

- `agent-guards/` is the core and the only place engines are edited. `scripts/sync-shared.js` copies it into the
  products, the six `*-mcp` facades and the plugin. Edit the source, run the script, commit both.
- `engines/shellcmd.js` reads commands, `shellflow.js` follows a downloaded file to where it runs,
  `shellwords.js` holds shared vocabulary, `pkgname.js` checks names.
- `agent-guards-plugin/hooks/` is the plugin. `lib/prefilter.mjs` decides which commands are read at all. A new
  engine rule does nothing for plugin users until the prefilter wakes for it.
- `agent-tools-api/lib/html.mjs` (parse5 and css-select) replaced cheerio. `lib/reader.cjs` runs jsdom in a worker.

## Build and test

Node 24. CI is `.github/workflows/test.yml`, and each step runs locally as written there. The main ones:

    cd agent-guards && npm ci && node test/run.cjs
    node scripts/sync-shared.js --check
    node scripts/corpus-report.js
    node scripts/benign-report.js --check agent-guards/corpus/benign/baseline.json
    node scripts/audit-deps.js

After any change under `agent-guards-plugin/`, bump its version in `plugin.json` and `marketplace.json`, then run
`node scripts/check-plugin-version.js --update`.

## Rules and decisions

- Never weaken a test or a corpus case to get green. A known miss is recorded as `miss`.
- No new rules for reworded prompt injection. It is a documented limit: 0 of 30 on the hidden set.
- `corpus/holdout-2026-12` is spent. Before the next round of rule work, make a new hidden set and commit its
  hashes first.
- Swapped letters and download-then-run warn and do not block. A wrong block costs more.
- A download whose checksum was verified still warns, because the text cannot show where the checksum came from.
- An install command that cannot be read in eight seconds asks the user. A hook killed at ten seconds would let
  it through.
- An exemption that would have removed 19 name false alarms was rejected: it lost 41 known malicious names.
- zod is on 4.x because the advisory covers all of 3.x. `test/interface.mjs` holds the MCP interface to its
  earlier bytes.
- cheerio was replaced because no release of it allows the fixed parsers.
- `agent-tools-api` is pinned to Node 24, or Vercel would pick 26.

## Known gaps

- A download in one tool call and the run in the next. The PowerShell tool. Archives, containers, heredoc programs.
- `wget --spider URL && bash ./file` is a false alarm. `curl … | bash -c "$0"` and `curl … | xargs -I% sh -c %`
  are missed.
- `/api/read`: pages nested about 2,000 levels deep can time out, and Readability 0.6 returns different text for
  some pages (5 of 28 live pages tried, one 11% shorter).
- `/api/extract` can hold its process for up to 10 seconds on a hostile selector.
- On Node 18, npm installs an `@hono/node-server` with a moderate advisory (GHSA-rmxm-3fg6-px4f). It has no Node
  18 fix and affects a file-serving feature these stdio servers do not use.

## Owner steps after merging

1. Turn on private vulnerability reporting in the repository settings. `SECURITY.md` depends on it.
2. Bump and publish the npm packages, then the registry records.
3. Deploy `agent-tools-api` to a preview, try `/api/read` and `/api/extract`, then promote it.
4. Try one "ask" prompt and one download-then-run warning in a live Claude Code session.

## Where settings live

- `RULES_SIGNING_KEY`: GitHub Actions secret. The public half is in `agent-guards/lib/feed.js`.
- `POSTHOG_KEY`: Vercel environment variable, optional.
