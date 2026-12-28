// URL -> clean Markdown reader (Readability + Turndown).
// GET /api/read?url=https://example.com[&format=json|markdown]
const { sendJson, handleOptions, safeFetch, track, upgradeInfo } = require('../lib/common.js');
const { toMarkdown } = require('../lib/reader.cjs');
const { Busy, RETRY_SECONDS } = require('../lib/threads.cjs');

module.exports = async (req, res) => {
  if (handleOptions(req, res)) return;
  track(req, 'guard_call', { product: 'agent-tools', endpoint: 'read' });
  const started = Date.now();
  const q = req.query || {};
  const target = q.url || (req.body && req.body.url);
  const format = String(q.format || 'json').toLowerCase();
  const wantMd = format === 'markdown' || format === 'md';
  if (!target) return sendJson(res, 400, { ok: false, error: 'Missing required ?url= parameter' });

  const f = await safeFetch(target, { accept: 'text/html,application/xhtml+xml', maxBytes: 5 * 1024 * 1024 });
  if (!f.ok) return sendJson(res, f.code || 502, { ok: false, error: f.error, detail: f.detail });
  if (!/text\/html|application\/xhtml/i.test(f.contentType || '')) {
    return sendJson(res, 415, { ok: false, error: `Unsupported content-type: ${f.contentType || 'unknown'}`, url: f.finalUrl });
  }

  let title, byline, excerpt, markdown;
  try {
    ({ title, byline, excerpt, markdown } = await toMarkdown(f.text, f.finalUrl));
  } catch (e) {
    if (e instanceof Busy) {
      res.setHeader('Retry-After', String(RETRY_SECONDS));
      return sendJson(res, 503, { ok: false, error: 'Busy', detail: e.message });
    }
    return sendJson(res, 500, { ok: false, error: 'Failed to parse content', detail: String((e && e.message) || e) });
  }

  if (wantMd) {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.statusCode = 200; res.end(markdown); return;
  }
  return sendJson(res, 200, {
    ok: true, url: f.finalUrl, title, byline: byline || undefined, excerpt: excerpt || undefined,
    words: markdown ? markdown.split(/\s+/).filter(Boolean).length : 0, chars: markdown.length,
    upgrade: upgradeInfo(req, 'agent-web-tools'), ms: Date.now() - started, markdown,
  });
};
