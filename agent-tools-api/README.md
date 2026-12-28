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
- **`extract` gives the selectors of one request 5 seconds together** (it was 10) and answers 500 with
  `the selectors took too long on this page`. Ordinary pages take milliseconds. It runs on its own
  threads, up to 3 at once and 768 MB each, so a slow request no longer holds up the others.
- `extract` returns at most 5 million characters, and answers 500 beyond that. Vercel would refuse to send it.
- **`read` stops after 15 seconds, or 768 MB, per page** and answers 500. It runs on its own thread, one
  page at a time.
- **Deep nesting in `read`:** pages up to 512 levels deep are converted as they are. Deeper ones are first
  made shallower, by splitting `<div>`, `<font>` and the like around what is nested in them, which keeps all
  the text in order. A page more than 10,000 levels deep, or still more than 1,100 deep because of elements
  that cannot be split (lists, quotes, hidden or comment blocks), gets a 500 with
  `the page is nested too deeply to convert`.
- `read` returns what Readability takes for the main text, not every word. Text written directly in `<div>`s
  nested inside each other, up to 512 levels, can lose most of its lines that way, with no sign of it.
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

`read` can return slightly different text on some pages, because Readability 0.6 judges side content
differently from 0.5. Of 77 live pages compared, 22 differ and none is shorter. An earlier comparison of 28
pages had one that was about 11% shorter; which page it was is not recorded, so that loss is not explained.

- Kept now: footnotes, tables of data, short lines without links. Ordered lists keep their numbers.
- 0.6 on its own also drops a section heading when nothing else in its `<div>` has text (an empty permalink,
  or buttons). `lib/reader.cjs` puts those back. That includes the odd site title, as 0.5 did.
- A heading that contains a small block of its own can lose its `#`. Its text is still there.
- The excerpt is the first paragraph when a page declares none, so it can change with the text.

`test/readability.cjs` pins all of this except the excerpt and the lost `#`.

## Dev
Needs Node 24.15 or a later 24.
```
npm ci
node test/local.cjs         # endpoints, on fixtures
node test/local-read.cjs
node test/golden.cjs        # outputs against the recorded ones
node test/reader.cjs        # the thread behind /api/read, including when it breaks
node test/readability.cjs   # what /api/read keeps and drops (reader.cjs runs it too)
node test/hostile.cjs       # pages and selectors built to exhaust the parsers
node test/extractor.cjs     # the threads behind /api/extract (hostile.cjs runs it too)
node test/nesting.cjs       # very deep pages through /api/read (hostile.cjs runs it too)
node test/deploy-shape.cjs  # the way Vercel starts functions
node test/live.cjs          # by hand: real sites
```
Deploy: `vercel deploy --prod --yes` (free tier). Monetize via RapidAPI / Apify / MCP / x402.
