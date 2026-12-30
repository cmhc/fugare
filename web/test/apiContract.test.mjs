import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { ERROR_MESSAGES } from '../src/api.js';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const contractPath = path.resolve(testDir, '..', '..', 'contracts', 'go-js-contract.json');

test('frontend API error messages match the shared contract', async () => {
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  const apiErrors = contract.apiErrors;
  assert.ok(apiErrors && apiErrors.messages && apiErrors.statuses);
  for (const [code, message] of Object.entries(apiErrors.messages)) {
    assert.equal(ERROR_MESSAGES[code], message, `message for ${code} drifted from contract`);
  }
  for (const code of Object.keys(apiErrors.statuses)) {
    assert.ok(code in ERROR_MESSAGES, `frontend ERROR_MESSAGES missing server code ${code}`);
  }
});
