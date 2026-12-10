import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { findPlanFiles } from '../src/collect.js';

const fixtures = path.resolve(import.meta.dirname, 'fixtures/stack');

test('finds one plan per unit, sorted', async () => {
  const files = await findPlanFiles(fixtures, 'tfplan.json');
  assert.deepEqual(files.map((f) => f.unit), ['app', 'empty', 'network']);
});

test('a missing plan-dir gives a clear error', async () => {
  await assert.rejects(findPlanFiles(path.join(fixtures, 'nope'), 'tfplan.json'), /does not exist/);
});
