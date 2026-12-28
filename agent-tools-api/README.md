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
  `the selectors took too long on this page`. Ordinary pages take milliseconds. It runs on its own threads:
  three with 256 MB each for pages up to 400,000 characters, and one with 1 GB for larger ones. While all the
  threads for a page's size are taken by slow requests, others of that size wait. A smaller page that does not
  fit in 256 MB is run once more with 1 GB.
- `extract` returns at most 5 million characters, and answers 500 beyond that. Vercel would refuse to send it.
- **`read` stops after 15 seconds, or 768 MB, per page** and answers 500. It runs on one thread of its own,
  one page at a time, so a slow page holds up the others.
- **Waiting is limited.** A request that has waited 10 seconds for a thread (`extract`) or 20 seconds (`read`)
  gets a 503 with `Retry-After`. It gets that at once if the pages waiting come to more than 30 million
  characters, or are more than 100.
- **Deep nesting in `read`:** the time grows with the square of the depth. A page more than 512 levels deep is
  first tried as a shallower copy, which takes about a second, and is left out if it would take more than
  about 5. That answer is used only if it has all the text of the page. Otherwise the page is converted as it
  is, with its full 15 seconds after that: up to 2,000 or 3,000 levels finish. Pages more than 6,000 levels
  deep whose copy will not do, and all more than 10,000 deep, get a 500 with
  `the page is nested too deeply to convert`.
- Known limits: 600 or more unclosed `<font>` tags with differing attributes can still run out of time in
  `read`. In `extract`, 120 of them before 20,000 paragraphs (80 KB) need more than 1 GB and get a 500.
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
