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

function withFindings(name, findings) {
  const summary = summarizePlan({ resource_changes: [{ address: 'r.a', change: { actions: ['create'] } }] });
  summary.security = findings;
  return { unit: name, summary };
}

test('addresses in the security table cannot inject Markdown, links or mentions', () => {
  const address = 'aws_s3_bucket_policy.p["x` [click](https://evil.example) @someone `y|z"]';
  const body = render([withFindings('app', [{ address, category: 'Data exposure', message: 'a | b\nc' }])], opts);
  const line = body.split('\n').find((l) => l.includes('click'));
  assert.ok(line.includes('``aws_s3_bucket_policy.p["x` [click](https://evil.example) @someone `y\\|z"]``'), line);
  assert.ok(line.endsWith('| a \\| b c |'), line);
});

test('the security table never pushes the comment past the limit', () => {
  const long = 'module.x["' + 'k'.repeat(1350) + '"].aws_security_group_rule.r';
  const findings = Array.from({ length: 60 }, (_, i) => ({ address: `${long}${i}`, category: 'Network exposure', message: 'Ingress open to the internet (0.0.0.0/0): tcp/443' }));
  const body = render([withFindings('app', findings)], opts);
  assert.ok(body.length <= MAX_COMMENT, String(body.length));
  assert.match(body, /…and \d+ more\. See the job summary\./);
});

test('the job summary stays under its limit and points to the output for the rest', () => {
  const findings = Array.from({ length: 16000 }, (_, i) => ({ address: `aws_security_group_rule.r${'x'.repeat(100)}${i}`, category: 'Network exposure', message: 'Ingress open to the internet (0.0.0.0/0): tcp/443' }));
  const body = render([withFindings('app', findings)], { ...opts, maxBody: 1000000 });
  assert.ok(body.length <= 1000000, String(body.length));
  assert.match(body, /See the `security-findings` output for the full list\./);
});

test('a cut unit table keeps the destroy warning and the security callout', () => {
  const many = Array.from({ length: 1500 }, (_, i) => unit(`some/long/path/to/unit-number-${i}`, [['delete']]));
  many.push(withFindings('last', [{ address: 'aws_security_group.web', category: 'Network exposure', message: 'Ingress open to the internet (0.0.0.0/0): tcp/22' }]));
  const body = render(many, opts);
  assert.ok(body.length <= MAX_COMMENT);
  assert.match(body, /\[!WARNING\]/);
  assert.match(body, /\*\*1 security-sensitive change\.\*\*/);
  assert.match(body, /aws_security_group\.web/);
  assert.match(body, /…and \d+ more units\./);
});

test('callouts and the table header are never dropped while later rows still fit', () => {
  const f = { address: 'aws_s3.b', category: 'Data', message: 'Public' };
  for (let maxBody = 500; maxBody < 1200; maxBody++) {
    const body = render([withFindings('a', [f])], { ...opts, maxBody });
    if (body.includes('`aws_s3.b`')) assert.ok(body.includes('[!CAUTION]') && body.includes('| Unit | Resource |'), String(maxBody));
  }
});

test('the job summary budget is measured in bytes', () => {
  const findings = Array.from({ length: 12000 }, (_, i) => ({ address: `aws_s3_bucket.tenant["顧客データ保管庫-${i}-東京リージョン本番環境"]`, category: 'Data exposure', message: 'Bucket ACL grants public access' }));
  const body = render([withFindings('app', findings)], { ...opts, maxBody: 1000000 });
  assert.ok(Buffer.byteLength(body, 'utf8') <= 1000000);
});

test('a cut unit table always leaves room for at least one finding row', () => {
  for (let pad = 1; pad < 40; pad++) {
    const units = [withFindings('net', [{ address: 'aws_security_group_rule.ssh', category: 'Network exposure', message: 'Ingress open to the internet (0.0.0.0/0): tcp/22' }])];
    for (let i = 0; i < 3000; i++) units.push(unit(`live/u${String(i).padStart(pad, '0')}`, [['create']]));
    const body = render(units, opts);
    assert.ok(body.length <= MAX_COMMENT);
    assert.ok(body.includes('aws_security_group_rule.ssh'), `pad ${pad}`);
  }
});

test('a unit name with blank lines stays inside its summary', () => {
  const body = render([unit('live/a\r\n\r\n[click](https://evil.example) @someone', [['create']])], opts);
  const summary = body.split('\n').find((l) => l.startsWith('<details><summary><code>live/a'));
  assert.ok(summary?.includes('[click]') && summary.endsWith('</code></summary>'), summary);
});

test('names protected resources in the destroy warning, capped in the comment', () => {
  const summary = summarizePlan({ resource_changes: Array.from({ length: 12 }, (_, i) => ({ address: `aws_s3_bucket.b${i}`, type: 'aws_s3_bucket', change: { actions: ['delete'] } })) }, { protectedPatterns: ['aws_s3_bucket'] });
  const body = render([{ unit: 'data', summary }], opts);
  assert.match(body, /> This plan destroys or replaces resources, including \*\*12 protected resources\*\*:/);
  assert.match(body, /> - `aws_s3_bucket\.b0` in `data` \(delete\)/);
  assert.match(body, /> - …and 2 more\. See the `protected-destroys` output\./);
  const full = render([{ unit: 'data', summary }], { ...opts, maxBody: 1000000 });
  assert.doesNotMatch(full, /more\. See the `protected-destroys`/);
});

test('a pipe in a protected address shows as is in the warning list', () => {
  const summary = summarizePlan({ resource_changes: [{ address: 'module.db["a|b"].aws_db_instance.this', type: 'aws_db_instance', change: { actions: ['delete'] } }] }, { protectedPatterns: ['aws_db_instance'] });
  assert.match(render([{ unit: 'live/x', summary }], opts), /> - `module\.db\["a\|b"\]\.aws_db_instance\.this` in `live\/x` \(delete\)/);
});

test('lists units that did not finish the plan before the unit table', () => {
  const failures = [
    { unit: 'broken', result: 'failed' },
    { unit: 'downstream', result: 'early exit', dependency: 'broken' },
    { unit: 'orphan', result: 'early exit' },
  ];
  const md = render([unit('app', [['create']])], { title: 'Plan', marker: 'm', failures });
  assert.match(md, /> \[!IMPORTANT\]\n> \*\*3 units did not finish the plan\*\*/);
  assert.match(md, /> - `broken`: the plan failed\. See the job log\./);
  assert.match(md, /> - `downstream`: skipped because its dependency `broken` failed\./);
  assert.match(md, /> - `orphan`: skipped because a dependency failed\./);
  assert.match(md, /\*\*1\*\* of 1 planned units have changes/);
  assert.ok(md.indexOf('[!IMPORTANT]') < md.indexOf('| Unit |'));
});

test('a run with failures never claims there are no changes', () => {
  const failures = [{ unit: 'broken', result: 'failed' }];
  assert.match(render([unit('app', [])], { title: 'Plan', marker: 'm', failures }), /No changes in the 1 unit that finished the plan\./);
  assert.match(render([], { title: 'Plan', marker: 'm', failures }), /\*\*1 unit did not finish the plan\*\*, so its changes[\s\S]*No unit finished the plan\./);
  assert.match(render([], { title: 'Plan', marker: 'm', reportMissing: true }), /run report was not found/);
});

test('caps the failure list in the comment, not in the job summary', () => {
  const failures = Array.from({ length: 12 }, (_, i) => ({ unit: `u${i}`, result: 'failed' }));
  const comment = render([unit('app', [['create']])], { title: 'Plan', marker: 'm', failures });
  assert.equal(comment.match(/: the plan failed/g).length, 10);
  assert.match(comment, /…and 2 more\. See the `failed-units` output\./);
  const full = render([unit('app', [['create']])], { title: 'Plan', marker: 'm', failures, maxBody: 1000000 });
  assert.equal(full.match(/: the plan failed/g).length, 12);
});

test('a failed unit that still wrote a plan is not called missing', () => {
  const md = render([unit('app', [['create']])], { title: 'Plan', marker: 'm', failures: [{ unit: 'app', result: 'failed' }, { unit: 'x', result: 'failed', ref: 'main' }] });
  assert.match(md, /> - `app`: the run failed after the plan was written/);
  assert.match(md, /> - `x` at `main`: the plan failed\./);
});
