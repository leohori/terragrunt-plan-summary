import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { attributePath, changeReason, describeReason } from '../src/reason.js';
import { summarizePlan } from '../src/plan.js';
import { render } from '../src/render.js';

// Trimmed from a real `terraform show -json` (Terraform 1.12.2) with seven of the replace and delete reasons.
const plan = JSON.parse(await readFile(path.resolve(import.meta.dirname, 'fixtures/reasons.json'), 'utf8'));
const why = (address) => describeReason(summarizePlan(plan).resources.find((r) => r.address === address));

test('explains each replace and delete in a real plan', () => {
  assert.equal(why('terraform_data.cannot_update'), 'forced by triggers_replace');
  assert.equal(why('terraform_data.tainted'), 'tainted');
  assert.equal(why('terraform_data.requested'), 'requested with -replace');
  assert.equal(why('terraform_data.by_trigger'), 'replace_triggered_by');
  assert.equal(why('terraform_data.counted[1]'), 'count index out of range');
  assert.equal(why('terraform_data.keyed["b"]'), 'for_each key removed');
  assert.equal(why('terraform_data.removed_from_config'), 'removed from the configuration');
  assert.equal(why('module.gone.terraform_data.inner'), 'removed from the configuration');
});

test('a taint, -replace or trigger is named even when Terraform also lists replace_paths', () => {
  for (const [reason, text] of [['replace_by_request', 'requested with -replace'], ['replace_by_triggers', 'replace_triggered_by'], ['replace_because_tainted', 'tainted']]) {
    assert.equal(describeReason(changeReason({ action_reason: reason, change: { replace_paths: [['triggers_replace']] } })), text);
  }
  assert.equal(describeReason(changeReason({ change: { replace_paths: [['engine']] } })), 'forced by engine');
  assert.equal(describeReason({ reason: 'replace_because_cannot_update' }), 'cannot be updated in place');
});

test('formats nested attribute paths and hides keys that can be values', () => {
  assert.equal(attributePath(['ebs_block_device', 0, 'volume_size']), 'ebs_block_device[0].volume_size');
  assert.equal(attributePath(['ingress', { from_port: 22, cidr_blocks: ['10.0.0.0/8'] }, 'protocol']), 'ingress[…].protocol');
  assert.equal(attributePath(['security_groups', 'sg-0123secret']), 'security_groups[…]');
  assert.equal(attributePath(['environment', 'variables', 'DB_PASSWORD']), 'environment[…][…]');
  assert.equal(attributePath(['tags', 'kubernetes.io/role']), 'tags[…]');
  assert.equal(attributePath([]), null);
  assert.equal(attributePath([{}]), null);
  assert.equal(attributePath([0]), null);
  assert.equal(attributePath(['a'.repeat(150)]).length, 100);
});

test('malformed replace_paths are ignored instead of failing the run', () => {
  for (const replace_paths of ['x', {}, [null, 'x', [1]], null]) {
    assert.deepEqual(changeReason({ change: { replace_paths } }), {});
  }
});

test('lists attribute names only, deduplicated, sorted and capped', () => {
  const rc = { change: { replace_paths: [['zone'], ['engine'], ['engine'], ['a'], ['b']] }, action_reason: 'replace_because_cannot_update' };
  const r = changeReason(rc);
  assert.deepEqual(r, { reason: 'replace_because_cannot_update', forcedBy: ['a', 'b', 'engine', 'zone'] });
  assert.equal(describeReason(r), 'forced by a, b, engine and 1 more');
});

test('an unknown or missing reason adds nothing', () => {
  assert.deepEqual(changeReason({ change: { actions: ['delete'] } }), {});
  assert.equal(describeReason({ reason: 'replace_because_something_new' }), '');
});

test('the diff and the protected warning show the reason', () => {
  const summary = summarizePlan(plan, { protectedPatterns: ['terraform_data.cannot_update'] });
  const md = render([{ unit: 'app', summary }], { title: 'Plan', marker: 'm' });
  assert.match(md, /-\/\+ terraform_data\.cannot_update  \(forced by triggers_replace\)/);
  assert.match(md, /-\/\+ terraform_data\.tainted  \(tainted\)/);
  assert.match(md, /-   terraform_data\.counted\[1\]  \(count index out of range\)/);
  assert.match(md, /> - `terraform_data\.cannot_update` in `app` \(replace, forced by `triggers_replace`\)/);
});

test('keys never reach the comment, so they cannot inject Markdown', () => {
  const evil = { resource_changes: [{ address: 'aws_db_instance.x', type: 'aws_db_instance', change: { actions: ['delete', 'create'], replace_paths: [['tags', '`<img src=x>`|@team\n```']] } }] };
  const md = render([{ unit: 'app', summary: summarizePlan(evil, { protectedPatterns: ['aws_db_instance.*'] }) }], { title: 'Plan', marker: 'm' });
  assert.doesNotMatch(md, /img|@team/);
  assert.match(md, /> - `aws_db_instance\.x` in `app` \(replace, forced by `tags\[…\]`\)/);
  assert.match(md, /-\/\+ aws_db_instance\.x  \(forced by tags\[…\]\)/);
});
