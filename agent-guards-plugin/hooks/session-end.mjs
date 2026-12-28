#!/usr/bin/env node
// SessionEnd: forget what this session downloaded (see lib/session.mjs).

import { readInput, run, silent } from './lib/hookio.mjs';
import { endSession } from './lib/session.mjs';

await run('session end', async () => {
  const input = await readInput('session end', { timeoutMs: 2000 });
  endSession(input.session_id);
  silent();
});
