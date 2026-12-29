// Web extract: fetch a page and pull structured data with CSS selectors.
// GET  /api/extract?url=...&selectors={"title":"h1","prices":".price[]","links":"a.item@href[]"}
// POST { "url": "...", "selectors": { ... } }
// Selector syntax: "css"  -> first match text;  "css@attr" -> attribute;  "css[]" -> all matches (array);
// "css@attr[]" or "css[]@attr" -> that attribute of every match.
// href/src attributes are resolved to absolute URLs. Deterministic, no LLM.

const { sendJson, handleOptions, safeFetch, track } = require('../lib/common.js');
const { extract, warm } = require('../lib/extractor.cjs');
const { Busy, RETRY_SECONDS } = require('../lib/threads.cjs');

module.exports = async (req, res) => {
  if (handleOptions(req, res)) return;
  const started = Date.now();
  const q = req.query || {};
  const body = req.body || {};
  const url = q.url || body.url;
  let selectors = q.selectors || body.selectors;
  if (!url) return sendJson(res, 400, { ok: false, error: 'Missing required url parameter' });
  if (selectors == null) return sendJson(res, 400, { ok: false, error: 'Missing selectors. JSON object {key:"css"}; suffix @attr for an attribute, [] for all matches.' });
  if (typeof selectors === 'string') { try { selectors = JSON.parse(selectors); } catch { return sendJson(res, 400, { ok: false, error: 'selectors must be valid JSON' }); } }
  if (typeof selectors !== 'object' || Array.isArray(selectors)) return sendJson(res, 400, { ok: false, error: 'selectors must be a JSON object of {key: "css selector"}' });
  const keys = Object.keys(selectors);
  if (keys.length === 0 || keys.length > 50) return sendJson(res, 400, { ok: false, error: 'Provide 1-50 selectors' });

  warm(); // the thread loads while the page is on its way
  const f = await safeFetch(url, { accept: 'text/html,application/xhtml+xml' });
  if (!f.ok) return sendJson(res, f.code || 502, { ok: false, error: f.error, detail: f.detail });

  let data;
  try {
    data = await extract(f.text, f.finalUrl, keys.map((k) => [k, String(selectors[k])]));
  } catch (e) {
    if (e instanceof Busy) {
      res.setHeader('Retry-After', String(RETRY_SECONDS));
      return sendJson(res, 503, { ok: false, error: 'Busy', detail: e.message });
    }
    return sendJson(res, 500, { ok: false, error: 'Extraction failed', detail: String((e && e.message) || e) });
  }
  track(req, 'guard_call', { product: 'agent-tools', endpoint: 'extract' });
  return sendJson(res, 200, { ok: true, url: f.finalUrl, data, ms: Date.now() - started });
};
