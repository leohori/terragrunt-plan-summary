import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render, MAX_COMMENT } from '../src/render.js';
import { summarizePlan } from '../src/plan.js';

const opts = { title: 'Terragrunt plan', marker: 'terragrunt-plan-summary' };

function unit(name, actions) {
  return {
    unit: name,
    summary: summarizePlan({
      resource_changes: actions.map((a, i) => ({ address: `null_resource.r${i}`, change: { actions: a } })),
    }),
  };
}

test('starts with the marker so the comment can be found again', () => {
  assert.match(render([], opts), /^<!-- terragrunt-plan-summary -->/);
});

test('reports when no unit has changes', () => {
  assert.match(render([unit('a', [['no-op']])], opts), /No changes in 1 unit\./);
});

test('warns on destroys and lists unchanged units', () => {
  const body = render([unit('app', [['delete']]), unit('db', [['no-op']])], opts);
  assert.match(body, /\| `app` :warning: \| 0 \| 0 \| 0 \| \*\*1\*\* \| 0 \|/);
  assert.match(body, /\[!WARNING\]/);
  assert.match(body, /1 unit\(s\) without changes/);
});

test('stays under the GitHub comment limit', () => {
  const big = Array.from({ length: 300 }, (_, i) => unit(`unit-${i}`, Array(50).fill(['create'])));
  const body = render(big, opts);
  assert.ok(body.length <= MAX_COMMENT);
  assert.match(body, /Output truncated/);
});

test('a larger limit keeps every unit, for the job summary', () => {
  const big = Array.from({ length: 300 }, (_, i) => unit(`unit-${i}`, Array(50).fill(['create'])));
  const body = render(big, { ...opts, maxBody: 1000000 });
  assert.doesNotMatch(body, /Output truncated/);
  assert.match(body, /unit-299/);
});

test('shows output-only changes, moves and forgets', () => {
  const summary = summarizePlan({
    resource_changes: [
      { address: 'a.new', previous_address: 'a.old', change: { actions: ['no-op'] } },
      { address: 'a.gone', change: { actions: ['forget'] } },
    ],
    output_changes: { url: { actions: ['create'] } },
  });
  const body = render([{ unit: 'app', summary }], opts);
  assert.match(body, /\| `app` \(1 output\) \| 0 \| 0 \| 0 \| 0 \| \*\*2\*\* \|/);
  assert.match(body, /-> +a\.new  \(from a\.old\)/);
  assert.match(body, /\. +a\.gone  \(removed from state only\)/);
  assert.match(body, /~   output\.url/);
});

test('shows the Terraform version and the unchanged resource count', () => {
  const plan = (version, actions) => summarizePlan({
    terraform_version: version,
    resource_changes: actions.map((a, i) => ({ address: `r.r${i}`, change: { actions: a } })),
  });
  const same = render([{ unit: 'a', summary: plan('1.12.2', [['create'], ['no-op']]) }, { unit: 'b', summary: plan('1.12.2', [['no-op']]) }], opts);
  assert.match(same, /<sub>Terraform 1\.12\.2 · 2 resources without changes<\/sub>/);

  const mixed = render([{ unit: 'a', summary: plan('1.12.2', [['no-op']]) }, { unit: 'b', summary: plan('1.9.0', [['no-op']]) }], opts);
  assert.match(mixed, /Mixed Terraform versions: 1\.12\.2, 1\.9\.0 · 2 resources without changes/);
});
