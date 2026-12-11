import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parsePatterns, protectionMatcher, PRESETS } from '../src/protect.js';
import { summarizePlan } from '../src/plan.js';
import { readFileSync } from 'node:fs';

test('parses patterns from lines, commas and comments, and expands presets', () => {
  assert.deepEqual(parsePatterns('aws_db_instance, aws_s3_bucket\n\n# a comment\nmodule.legacy_vpc.*  # trailing\n'), ['aws_db_instance', 'aws_s3_bucket', 'module.legacy_vpc.*']);
  assert.deepEqual(parsePatterns(''), []);
  assert.ok(parsePatterns('aws-stateful').includes('aws_rds_cluster'));
  assert.equal(parsePatterns('aws-stateful, aws_rds_cluster').length, PRESETS['aws-stateful'].length);
});

test('matches the whole type or address, with * as a wildcard', () => {
  const match = protectionMatcher(parsePatterns('aws_s3_bucket, module.legacy_vpc.*, aws_fsx_*_file_system'));
  assert.ok(match({ type: 'aws_s3_bucket', address: 'aws_s3_bucket.logs' }));
  assert.ok(!match({ type: 'aws_s3_bucket_policy', address: 'aws_s3_bucket_policy.logs' }));
  assert.ok(match({ type: 'aws_vpc', address: 'module.legacy_vpc.aws_vpc.main' }));
  assert.ok(match({ type: 'aws_fsx_lustre_file_system', address: 'aws_fsx_lustre_file_system.x' }));
  // Regex characters in patterns are literal.
  assert.ok(protectionMatcher(['aws_s3_bucket.b["a.b"]'])({ type: 'aws_s3_bucket', address: 'aws_s3_bucket.b["a.b"]' }));
  assert.ok(!protectionMatcher(['aws_s3_bucket.b["a.b"]'])({ type: 'aws_s3_bucket', address: 'aws_s3_bucket.b["axb"]' }));
});

test('summarizePlan lists protected resources that are destroyed or replaced, not other changes', () => {
  const plan = {
    resource_changes: [
      { address: 'aws_db_instance.main', type: 'aws_db_instance', change: { actions: ['delete', 'create'] } },
      { address: 'aws_s3_bucket.logs', type: 'aws_s3_bucket', change: { actions: ['delete'] } },
      { address: 'aws_s3_bucket.new', type: 'aws_s3_bucket', change: { actions: ['create'] } },
      { address: 'aws_s3_bucket.kept', type: 'aws_s3_bucket', change: { actions: ['forget'] } },
      { address: 'aws_s3_bucket.renamed', previous_address: 'aws_s3_bucket.old', type: 'aws_s3_bucket', change: { actions: ['no-op'] } },
      { address: 'aws_instance.web', type: 'aws_instance', change: { actions: ['delete'] } },
      { address: 'data.aws_s3_bucket.x', mode: 'data', type: 'aws_s3_bucket', change: { actions: ['read'] } },
    ],
  };
  const summary = summarizePlan(plan, { protectedPatterns: parsePatterns('aws-stateful') });
  assert.deepEqual(summary.protected, [
    { address: 'aws_db_instance.main', action: 'replace' },
    { address: 'aws_s3_bucket.logs', action: 'delete' },
  ]);
  assert.deepEqual(summarizePlan(plan).protected, []);
});

test('a moved resource is matched by its old address too', () => {
  const plan = { resource_changes: [{ address: 'module.b.aws_vpc.main', previous_address: 'module.legacy_vpc.aws_vpc.main', type: 'aws_vpc', change: { actions: ['delete', 'create'] } }] };
  assert.equal(summarizePlan(plan, { protectedPatterns: ['module.legacy_vpc.*'] }).protected.length, 1);
});

test('every aws-stateful entry is a real AWS provider resource type', () => {
  const file = new URL('./fixtures/aws-resource-types.json', import.meta.url);
  const types = JSON.parse(readFileSync(file, 'utf8')); // AWS provider 6.75 schema
  for (const pattern of PRESETS['aws-stateful']) {
    const match = protectionMatcher([pattern]);
    assert.ok(types.some((type) => match({ type })), pattern);
  }
});

test('commas, "#" and spaces inside a for_each key stay part of the pattern', () => {
  assert.deepEqual(parsePatterns('aws_s3_bucket.b["a,b"], module.db["tenant#1"].aws_db_instance.this'), ['aws_s3_bucket.b["a,b"]', 'module.db["tenant#1"].aws_db_instance.this']);
  assert.deepEqual(parsePatterns('module.x["a b"].*  # note'), ['module.x["a b"].*']);
  const match = protectionMatcher(parsePatterns('module.db["eu,*"].*'));
  assert.ok(match({ address: 'module.db["eu,west"].aws_db_instance.this' }));
  assert.ok(!match({ address: 'module.web["x"].aws_instance.this' }));
});

test('splits a folded YAML string on spaces, and warns about a misspelled preset', () => {
  assert.deepEqual(parsePatterns('aws_db_instance aws_rds_cluster\n'), ['aws_db_instance', 'aws_rds_cluster']);
  const warnings = [];
  parsePatterns('aws-statefull, AWS-Stateful', (m) => warnings.push(m));
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /"aws-statefull" in protected-resources is not a known preset/);
});
