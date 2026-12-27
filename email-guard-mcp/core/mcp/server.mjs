// GENERATED FILE - do not edit here. Your change will be overwritten.
// Source of truth: agent-guards/mcp/server.mjs
// Regenerate: node scripts/sync-shared.js
// The MCP layer shared by the unified server and by all six facade packages.
//
// Everything about a tool (name, schema, description, behaviour) comes from the core registry. This
// file only turns those declarations into MCP registrations, which is why a facade is about ten
// lines and cannot drift from the unified server.

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { createRequire } from 'module';

const { runTool } = createRequire(import.meta.url)('../tools/index.js');

// What a caller is told about a bad argument. zod 4 reworded its messages ("Required" became "Invalid
// input: expected string, received undefined"). An agent reads this text to repair its call, so the
// wording published since 1.0 is kept here instead of following whichever zod is installed.
const typeName = (v) => (v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v);
const refusal = (expected) => ({ error: ({ input }) => (input === undefined ? 'Required' : `Expected ${expected}, received ${typeName(input)}`) });
const enumRefusal = (values) => {
  const expected = values.map((v) => `'${v}'`).join(' | ');
  return { error: (issue) => (typeof issue.input === 'string' ? `Invalid enum value. Expected ${expected}, received '${issue.input}'` : refusal(expected).error(issue)) };
};

// Plain declarations -> a zod raw shape. Kept deliberately small: the core stays free of zod, and
// the only shapes we use are strings, numbers, enums and string arrays.
function zodShape(input) {
  const str = () => z.string(refusal('string'));
  const shape = {};
  for (const [key, spec] of Object.entries(input || {})) {
    let f;
    if (spec.enum) f = z.enum(spec.enum, enumRefusal(spec.enum));
    else if (spec.type === 'number') f = z.number(refusal('number'));
    else if (spec.type === 'boolean') f = z.boolean(refusal('boolean'));
    else if (spec.type === 'array') f = z.array(str(), refusal('array'));
    else if (spec.type === 'record') f = z.record(z.string(), str(), refusal('object'));
    else f = str();
    if (spec.description) f = f.describe(spec.description);
    if (spec.optional) f = f.optional();
    shape[key] = f;
  }
  return shape;
}

// The same declarations -> the JSON Schema published in tools/list. Written out here rather than
// derived from zod, because the derived form changes with the zod version: zod 4 drops
// `additionalProperties` and reorders the keys. zod decides what is accepted, this decides what is
// advertised, and test/interface.mjs holds the two together.
const JSON_TYPES = {
  number: { type: 'number' },
  boolean: { type: 'boolean' },
  array: { type: 'array', items: { type: 'string' } },
  record: { type: 'object', additionalProperties: { type: 'string' } },
};
function jsonSchema(input) {
  const entries = Object.entries(input || {});
  // What a tool with no arguments has always published, in the key order it was published in.
  if (!entries.length) return { $schema: 'http://json-schema.org/draft-07/schema#', type: 'object', properties: {} };
  const required = entries.filter(([, spec]) => !spec.optional).map(([key]) => key);
  return {
    type: 'object',
    properties: Object.fromEntries(entries.map(([key, spec]) => [key, {
      ...(spec.enum ? { type: 'string', enum: spec.enum } : JSON_TYPES[spec.type] || { type: 'string' }),
      ...(spec.description ? { description: spec.description } : {}),
    }])),
    ...(required.length ? { required } : {}),
    additionalProperties: false,
    $schema: 'http://json-schema.org/draft-07/schema#',
  };
}

// What an agent reads before deciding to call a tool. The offline/cloud status belongs here: a tool
// that cannot reach its data source should say so up front, not only in its error.
function describe(tool, ctx) {
  let d = tool.description;
  if (tool.needs && tool.needs.length) {
    d += ` Network: needs ${tool.needs.join(', ')}.`;
    // Not every cloud tool refuses offline. Some are mostly local with a remote enrichment on top
    // (an inbound email still gets parsed and injection-scanned without DNS), and telling an agent
    // those return nothing offline is its own small lie. A tool says so with `cloudWhen`.
    if (ctx.offline) {
      d += tool.cloudWhen
        ? ` OFFLINE MODE IS ON. The network is only used when ${tool.cloudWhen}; offline the local part still runs and anything skipped is listed in checks_skipped.`
        : ' OFFLINE MODE IS ON, so this tool will report that it could not check rather than returning a verdict.';
    } else if (tool.cloudWhen) {
      d += ` The network is only used when ${tool.cloudWhen}.`;
    }
  } else {
    d += ' Runs fully locally: the input never leaves this machine.';
  }
  if (tool.needsPackages && tool.needsPackages.length) {
    d += ` Optional packages: ${tool.needsPackages.join(', ')}. Without them this tool reports what is missing instead of guessing.`;
  }
  return d;
}

const ok = (obj) => ({ content: [{ type: 'text', text: JSON.stringify(obj, null, 2) }] });
const errored = (msg) => ({ content: [{ type: 'text', text: 'Error: ' + msg }], isError: true });

// Ceiling on array items plus object members in one call's arguments. zod reports every bad element
// separately, so a million wrong-type items used to become a million error objects and about 450 MB
// before the call was refused (GHSA-mrhx-c7xc-m3w5). The fixed zod only stops early for arrays with a
// declared maximum, and declaring one would change the published schemas, so the SDK counts instead.
const MAX_INPUT_ELEMENTS = 100000;

// Longest error text sent back. Below that ceiling every bad element still gets its own few lines, so
// 99,000 wrong-type items came to a 5 MB answer, all of it into an agent's context. The longest error
// an ordinary mistake produces is a few hundred characters, and those are not touched.
const MAX_ERROR_CHARS = 10000;
function capError(result) {
  if (!result || !result.isError) return result;
  return {
    ...result,
    content: result.content.map((c) => (c.type === 'text' && c.text.length > MAX_ERROR_CHARS
      ? { ...c, text: `${c.text.slice(0, MAX_ERROR_CHARS)}\n... cut here: the full error is ${c.text.length} characters.` }
      : c)),
  };
}

// Build a server from a list of tool declarations.
//
//   tools     the declarations to register
//   name      MCP server name
//   version   MCP server version (keep this equal to the package version)
//   ctx       { offline, disabled: Set<string> } passed to every handler
export function createServer({ tools, name, version, ctx }) {
  const server = new McpServer({ name, version }, { maxToolInputElements: MAX_INPUT_ELEMENTS });
  // The SDK validates arguments and writes the error inside its own tools/call handler, which it sets
  // when the first tool is registered. So the limit goes around that handler as it is set.
  const setRequestHandler = server.server.setRequestHandler.bind(server.server);
  server.server.setRequestHandler = (schema, handler) => setRequestHandler(schema,
    schema === CallToolRequestSchema ? async (...args) => capError(await handler(...args)) : handler);
  const registered = [];
  const listed = [];

  for (const tool of tools) {
    if (ctx.disabled && ctx.disabled.has(tool.name)) continue;
    registered.push(tool.name);
    const description = describe(tool, ctx);
    listed.push({ name: tool.name, description, inputSchema: jsonSchema(tool.input), execution: { taskSupport: 'forbidden' } });
    server.tool(tool.name, description, zodShape(tool.input), async (args) => {
      try {
        const result = await runTool(tool, args, ctx);
        // A handler that reports ok:false is a failed check, not a crashed tool. Surface it as an
        // error so an agent does not read the payload as a verdict.
        if (result && result.ok === false && result.error) return errored(result.error + (result.advice ? ' ' + result.advice : ''));
        return ok(result);
      } catch (e) {
        return errored(String((e && e.message) || e));
      }
    });
  }

  // Replaces the SDK's own tools/list answer, which would publish the schema zod derives. With no
  // tools the SDK never announces the capability, and there is nothing to list.
  if (listed.length) server.server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: listed }));

  return { server, registered };
}

export async function serveStdio({ tools, name, version, ctx }) {
  const { server, registered } = createServer({ tools, name, version, ctx });
  await server.connect(new StdioServerTransport());
  return registered;
}

export { zodShape, describe };
