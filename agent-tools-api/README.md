# Agent Tools API (Engine #2 — tool suite)

Deterministic web utilities every AI agent/app needs, as one reliable HTTP call each. No LLM,
no paid services: HTML parsers and DNS only, $0 marginal cost.

## Endpoints
- **`GET /api/validate-email?email=`** — syntax + live MX/A DNS + disposable/role/free detection.
  Returns `{ valid_syntax, has_mx, accepts_mail, disposable, role_account, free_provider, deliverable, score }`.
  (MX-level — no SMTP probe, which is slow/abusive.)
- **`GET /api/extract?url=&selectors={...}`** — CSS-selector scraping → structured JSON.
  Selector syntax: `"css"` (text), `"css@attr"` (attribute), `"css[]"` (all matches),
  `"css@attr[]"` or `"css[]@attr"` (that attribute of every match). href/src → absolute.
- **`GET /api/read?url=`** — the main text of a page as Markdown, with title, byline and excerpt.
- **`GET /api/feed?url=&limit=25`** — RSS/Atom feed → clean JSON items.

All hardened: http/https only · SSRF guard (DNS-resolved) · 7s timeout · size cap · CORS open.

## Limits
- **`extract` stops after 10 seconds of selector work** and answers 500. Until then it blocks the process
  it runs in, so other requests to the same instance wait. Ordinary pages take milliseconds.
- **`read` stops after 15 seconds, or 768 MB, per page** and answers 500. It runs on its own thread, one
  page at a time. Very deep nesting is what gets there: 1,000 nested elements take about 3 seconds, and
  2,000 can reach the limit.
- `read` never runs a page's scripts or loads anything the page refers to.

## Changed in December 2026
The parsers were replaced to clear known vulnerabilities (cheerio is gone; jsdom and Readability are
newer). `test/golden.cjs` holds the outputs to the ones recorded before that. What differs:

| Selector | Before | Now |
|---|---|---|
| `:lang(en)`, `:nth-child(2 of .x)`, `:nth-last-child(1 of .x)`, `:read-write` | matched nothing | work |
| `:enabled` | every element, or things that cannot be disabled | form controls that are not disabled |
| `<p>` (a tag, not a selector) | `""` | `null`, like any other invalid selector |
| `a@href[]` | `""` | a list, as was always documented |

`read` can choose slightly different text on some pages, because Readability 0.6 judges side content
differently. Of 28 live pages compared, 5 changed in text, the largest loss being about 11%. The
excerpt is the first paragraph when a page declares none, so it can change with the text.

## Dev
Needs Node 24.15 or a later 24.
```
npm ci
node test/local.cjs         # endpoints, on fixtures
node test/local-read.cjs
node test/golden.cjs        # outputs against the recorded ones
node test/reader.cjs        # the thread behind /api/read, including when it breaks
node test/hostile.cjs       # pages and selectors built to exhaust the parsers
node test/deploy-shape.cjs  # the way Vercel starts functions
node test/live.cjs          # by hand: real sites
```
Deploy: `vercel deploy --prod --yes` (free tier). Monetize via RapidAPI / Apify / MCP / x402.
