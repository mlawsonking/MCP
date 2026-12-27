// Serves committed fixtures to the real handlers, with no network.
//
// The stub sits below lib/core/lib/net.js, not in place of it: only Node's DNS lookup and its
// http/https request function are replaced. safeFetch still parses the URL, resolves the name, refuses
// a private address, pins the connection and re-checks every redirect, so the SSRF guard is running
// in every test here and is not opened to loopback for them. A name with no entry below does not
// resolve, and a URL with no fixture answers 404, so a test cannot quietly reach a live site.

const dns = require('dns');
const fs = require('fs');
const http = require('http');
const https = require('https');
const path = require('path');
const { Readable } = require('stream');
const { EventEmitter } = require('events');

// A suite that stops waiting for an answer that never comes would otherwise end quietly, as a success.
// Each one ends by calling process.exit with its result, which replaces this.
process.exitCode = 1;

const FIXTURES = path.join(__dirname, 'fixtures');
const PUBLIC_IP = '93.184.215.14';

const HOSTS = {
  'example.com': PUBLIC_IP,
  'fixtures.example.com': PUBLIC_IP,
  'news.ycombinator.com': '209.216.230.207',
  // A public name that points inside. The guard has to refuse it before any request is made.
  'internal.example.com': '127.0.0.1',
};
const MX = {
  'gmail.com': [{ exchange: 'alt1.gmail-smtp-in.l.google.com', priority: 10 }, { exchange: 'gmail-smtp-in.l.google.com', priority: 5 }],
  'mailinator.com': [{ exchange: 'mail.mailinator.com', priority: 1 }],
};
const TYPES = { '.html': 'text/html; charset=utf-8', '.xml': 'application/xml; charset=utf-8', '.txt': 'text/plain; charset=utf-8' };

const pages = new Map(); // url -> { status, headers, body }
const requests = [];     // every request that got past the guard: { url, connectedTo }

function serve(url, body, { status = 200, type = 'text/html; charset=utf-8', headers = {} } = {}) {
  pages.set(url, { status, headers: { 'content-type': type, ...headers }, body });
}
function serveFixture(url, file) {
  serve(url, fs.readFileSync(path.join(FIXTURES, file)), { type: TYPES[path.extname(file)] });
}

const notFound = (name) => Object.assign(new Error(`stub: ${name} does not resolve`), { code: 'ENOTFOUND' });

dns.promises.lookup = async (name, opts) => {
  if (!HOSTS[name]) throw notFound(name);
  const rec = { address: HOSTS[name], family: 4 };
  return opts && opts.all ? [rec] : rec;
};
dns.promises.resolveMx = async (name) => { if (!MX[name]) throw notFound(name); return MX[name].map((r) => ({ ...r })); };
dns.promises.resolve4 = async (name) => { if (!HOSTS[name]) throw notFound(name); return [HOSTS[name]]; };
dns.promises.resolve6 = async (name) => { throw notFound(name); };

function request(opts, onResponse) {
  const url = `${opts.protocol}//${opts.headers.Host}${opts.path}`;
  const req = new EventEmitter();
  req.setTimeout = () => req;
  req.destroy = (e) => { if (e) req.emit('error', e); };
  req.end = () => {
    // Ask the caller's own lookup where it would connect, as a real socket does. This is the pinned
    // address the guard approved, and the tests assert on it.
    opts.lookup(opts.hostname, {}, (err, address) => {
      requests.push({ url, connectedTo: address });
      const page = pages.get(url) || { status: 404, headers: { 'content-type': 'text/plain' }, body: 'no such fixture' };
      setImmediate(() => {
        const socket = new EventEmitter();
        socket.remoteAddress = address;
        req.emit('socket', socket);
        socket.emit('connect');
        const res = Readable.from([Buffer.from(page.body)]);
        res.statusCode = page.status;
        res.headers = page.headers;
        onResponse(res);
      });
    });
  };
  return req;
}
http.request = request;
https.request = request;
globalThis.fetch = async (url) => { throw new Error(`stub: unexpected fetch of ${url}`); };

function mockRes() {
  return { statusCode: 200, headers: {}, body: '', setHeader(k, v) { this.headers[k] = v; }, end(b) { this.body = b || ''; } };
}
async function call(handler, query, req = {}) {
  const res = mockRes();
  await handler({ method: 'GET', query, ...req }, res);
  let json = null;
  try { json = JSON.parse(res.body); } catch { /* a markdown body */ }
  return { code: res.statusCode, headers: res.headers, body: res.body, json };
}

module.exports = { serve, serveFixture, requests, call, FIXTURES, PUBLIC_IP };
