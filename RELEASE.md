# Release steps

For the owner, in PowerShell, one line at a time. Each part stands alone. Stop at the first error. The lines
say `npm.cmd` because Windows PowerShell refuses plain `npm` on a machine where scripts are turned off.

## 1. Merge

On GitHub, in this order: `js-sha3-0.16`, `guards-gaps-2026-12`, `api-limits-2026-12`. Mark each "Ready for review"
first and wait for its checks. Merging the second one releases plugin 1.6.0, because the plugin installs from
`main`. Then close Dependabot's pull request 2, if GitHub has not.

## 2. Get a clean copy of `main`

    git clone https://github.com/mlawsonking/MCP "$HOME\mcp-release"
    cd "$HOME\mcp-release"
    node scripts/sync-shared.js --check
    node scripts/check-registry-records.js

Both checks must end without an error.

## 3. npm

    npm.cmd login
    npm.cmd whoami

The second line must print `mlawsonking`. Then the core, and the six servers after it:

    npm.cmd publish .\agent-guards
    npm.cmd publish .\agent-firewall-mcp
    npm.cmd publish .\agent-tools-mcp
    npm.cmd publish .\code-guard-mcp
    npm.cmd publish .\email-guard-mcp
    npm.cmd publish .\package-guard-mcp
    npm.cmd publish .\payment-guard-mcp

`agent-tools-mcp` is published as `web-tools-mcp`. A version can never be published twice, so if one fails, fix the
cause and repeat only that line. Check from any folder:

    npm.cmd view agent-guards version
    npx.cmd -y -p agent-guards@0.5.0 guard package crossenv

The first must print 0.5.0, the second must call `crossenv` dangerous.

If a release is bad, do not unpublish. Point `latest` back, for example
`npm dist-tag add agent-guards@0.4.0 latest`, and publish a fixed version.

## 4. MCP registry records

npm must be done first, because the registry checks that each package version exists. Get `mcp-publisher` from
<https://github.com/modelcontextprotocol/registry/releases> (Windows, amd64) and unpack `mcp-publisher.exe` into the
release folder. The login lasts about an hour.

    .\mcp-publisher.exe login github
    foreach ($d in '.', 'agent-guards', 'agent-firewall-mcp', 'code-guard-mcp', 'email-guard-mcp', 'package-guard-mcp', 'payment-guard-mcp') { Push-Location $d; & "$HOME\mcp-release\mcp-publisher.exe" publish; Pop-Location }

Seven records are published. The one in the root folder is `web-tools-mcp`.

## 5. `agent-tools-api` preview

    cd "$HOME\mcp-release\agent-tools-api"
    npx.cmd vercel@latest login
    npx.cmd vercel@latest link --project agent-tools-api
    npx.cmd vercel@latest

The last line prints the preview address. It is behind the Vercel login, so open these in the browser where you are
signed in, with the preview address in front:

- `/api/read?url=https://en.wikipedia.org/wiki/Markdown` : the article as Markdown, in a few seconds.
- `/api/extract?url=https://example.com&selectors={"title":"title"}` : `Example Domain`.
- `/api/extract?url=https://en.wikipedia.org/wiki/Markdown&selectors={"x":":not(:has(* * * * * *)) :has(* * * *) *"}` :
  an answer or an error within about 15 seconds. Open the first address again in another tab meanwhile. It must
  still answer.

Then look at the function's memory in the Vercel dashboard, under Observability. The limits were tuned on Windows,
not on Vercel. If a request ends in a crash or "out of memory", do not go on.

    npx.cmd vercel@latest --prod

To undo it, open the project's Deployments, choose the previous production deployment and pick "Instant Rollback".

## 6. Afterwards

- Repository Settings, Advanced Security: turn on private vulnerability reporting. `SECURITY.md` depends on it.
- In a live Claude Code session with plugin 1.6.0, ask it to run `npm install crossenv` in PowerShell (it must be
  refused), and then to download a script in one command and run it in the next (there must be a warning).
