import { test } from 'node:test';
import assert from 'node:assert/strict';
import { actionOf, summarizePlan } from '../src/plan.js';

test('actionOf maps Terraform action lists', () => {
  assert.equal(actionOf(['create']), 'create');
  assert.equal(actionOf(['update']), 'update');
  assert.equal(actionOf(['delete']), 'delete');
  assert.equal(actionOf(['delete', 'create']), 'replace');
  assert.equal(actionOf(['create', 'delete']), 'replace');
  assert.equal(actionOf(['no-op']), 'no-op');
  assert.equal(actionOf(['forget']), 'forget');
  assert.equal(actionOf([]), 'no-op');
});

test('summarizePlan counts each action once and skips data sources', () => {
  const s = summarizePlan({
    resource_changes: [
      { address: 'a.b', mode: 'managed', change: { actions: ['create'] } },
      { address: 'a.c', mode: 'managed', change: { actions: ['delete', 'create'] } },
      { address: 'a.d', mode: 'managed', change: { actions: ['no-op'] } },
      { address: 'data.x.y', mode: 'data', change: { actions: ['read'] } },
    ],
  });
  assert.deepEqual([s.create, s.update, s.replace, s.delete], [1, 0, 1, 0]);
  assert.deepEqual(s.resources.map((r) => r.address), ['a.c', 'a.b']);
  assert.equal(s.hasChanges, true);
});

test('summarizePlan handles a plan without changes', () => {
  const s = summarizePlan({ resource_changes: [] });
  assert.equal(s.hasChanges, false);
  assert.deepEqual(s.outputs, []);
});

test('summarizePlan counts imports, moves and forgets as changes', () => {
  const s = summarizePlan({
    resource_changes: [
      { address: 'a.imported', change: { actions: ['no-op'], importing: { id: 'i-123' } } },
      { address: 'a.new', previous_address: 'a.old', change: { actions: ['no-op'] } },
      { address: 'a.gone', change: { actions: ['forget'] } },
      { address: 'a.same', previous_address: 'a.same', change: { actions: ['no-op'] } },
    ],
  });
  assert.deepEqual([s.import, s.move, s.forget, s.other], [1, 1, 1, 3]);
  assert.equal(s.hasChanges, true);
});

test('summarizePlan treats output-only changes as changes', () => {
  const s = summarizePlan({ resource_changes: [], output_changes: { a: { actions: ['update'] }, b: { actions: ['no-op'] } } });
  assert.deepEqual(s.outputs, ['a']);
  assert.equal(s.hasChanges, true);
});
