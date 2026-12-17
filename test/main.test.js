import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const run = promisify(execFile);
const root = path.resolve(import.meta.dirname, '..');

// Runs the action against plans produced by `terragrunt run --all plan --json-out-dir`.
test('summarizes the fixture stack without posting a comment', async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), 'tps-'));
  const output = path.join(tmp, 'output');
  const summary = path.join(tmp, 'summary.md');
  await writeFile(output, '');
  await writeFile(summary, '');

  await run(process.execPath, [path.join(root, 'src/main.js')], {
    env: {
      ...process.env,
      'INPUT_PLAN-DIR': path.join(root, 'test/fixtures/stack'),
      INPUT_COMMENT: 'false',
      GITHUB_OUTPUT: output,
      GITHUB_STEP_SUMMARY: summary,
    },
  });

  const outputs = await readFile(output, 'utf8');
  assert.match(outputs, /has-changes<<EOF_\w+\ntrue\n/);
  assert.match(outputs, /has-destroys<<EOF_\w+\ntrue\n/);
  assert.match(outputs, /changed-units<<EOF_\w+\n\["app","network"\]\n/);

  const md = await readFile(summary, 'utf8');
  assert.match(md, /\*\*2\*\* of 3 units have changes/);
  assert.match(md, /-\/\+ terraform_data\.service/);
  assert.match(md, /`empty`/);
  assert.match(md, /Terraform 1\.12\.2 · 3 resources without changes/);
});

test('fail-on-destroy fails the step after writing the outputs', async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), 'tps-'));
  const output = path.join(tmp, 'output');
  await writeFile(output, '');

  const err = await run(process.execPath, [path.join(root, 'src/main.js')], {
    env: {
      ...process.env,
      'INPUT_PLAN-DIR': path.join(root, 'test/fixtures/stack'),
      INPUT_COMMENT: 'false',
      'INPUT_FAIL-ON-DESTROY': 'true',
      GITHUB_OUTPUT: output,
    },
  }).catch((e) => e);

  assert.equal(err.code, 1);
  assert.match(err.stdout, /::error::The plan destroys or replaces resources in: app\./);
  assert.match(await readFile(output, 'utf8'), /has-destroys<<EOF_\w+\ntrue\n/);
});

test('reports security findings and can fail on them', async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), 'tps-'));
  const output = path.join(tmp, 'output');
  const summary = path.join(tmp, 'summary.md');
  await writeFile(output, '');
  await writeFile(summary, '');

  const err = await run(process.execPath, [path.join(root, 'src/main.js')], {
    env: {
      ...process.env,
      'INPUT_PLAN-DIR': path.join(root, 'test/fixtures/security'),
      INPUT_COMMENT: 'false',
      'INPUT_FAIL-ON-SECURITY-FINDINGS': 'true',
      GITHUB_OUTPUT: output,
      GITHUB_STEP_SUMMARY: summary,
    },
  }).catch((e) => e);

  assert.equal(err.code, 1);
  assert.match(err.stdout, /::error::The plan has 24 security-sensitive changes\./);
  const outputs = await readFile(output, 'utf8');
  assert.match(outputs, /has-security-findings<<EOF_\w+\ntrue\n/);
  const findings = JSON.parse(outputs.match(/^security-findings<<EOF_\w+\n(.*)\n/m)[1]);
  assert.equal(findings.length, 24);
  assert.deepEqual(Object.keys(findings[0]).sort(), ['address', 'category', 'message', 'unit']);
  const md = await readFile(summary, 'utf8');
  assert.match(md, /\*\*24 security-sensitive changes\.\*\*/);
  assert.match(md, /\| `updates` \| `aws_security_group.app` \| Network exposure \| Ingress open to the internet \(0\.0\.0\.0\/0\): tcp\/22 \|/);
});

test('security-checks false turns the findings off', async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), 'tps-'));
  const output = path.join(tmp, 'output');
  await writeFile(output, '');
  await run(process.execPath, [path.join(root, 'src/main.js')], {
    env: { ...process.env, 'INPUT_PLAN-DIR': path.join(root, 'test/fixtures/security'), INPUT_COMMENT: 'false', 'INPUT_SECURITY-CHECKS': 'false', GITHUB_OUTPUT: output },
  });
  assert.match(await readFile(output, 'utf8'), /has-security-findings<<EOF_\w+\nfalse\n/);
});

test('fail-on-destroy protected fails only on protected resources', async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), 'tps-'));
  const output = path.join(tmp, 'output');
  await writeFile(output, '');
  const env = (patterns) => ({
    ...process.env,
    'INPUT_PLAN-DIR': path.join(root, 'test/fixtures/stack'),
    INPUT_COMMENT: 'false',
    'INPUT_FAIL-ON-DESTROY': 'protected',
    'INPUT_PROTECTED-RESOURCES': patterns,
    GITHUB_OUTPUT: output,
  });

  const err = await run(process.execPath, [path.join(root, 'src/main.js')], { env: env('terraform_data.service') }).catch((e) => e);
  assert.equal(err.code, 1);
  assert.match(err.stdout, /::error::The plan destroys or replaces 1 protected resource: app: terraform_data\.service\./);
  assert.match(await readFile(output, 'utf8'), /protected-destroys<<EOF_\w+\n\[\{"unit":"app","address":"terraform_data\.service","action":"replace","reason":"replace_because_cannot_update","forced_by":\["triggers_replace"\]\}\]\n/);

  // The other destroys in the plan don't match, so the step passes.
  await run(process.execPath, [path.join(root, 'src/main.js')], { env: env('aws-stateful') });
});

test('fail-on-destroy rejects unknown values', async () => {
  const err = await run(process.execPath, [path.join(root, 'src/main.js')], {
    env: { ...process.env, 'INPUT_PLAN-DIR': path.join(root, 'test/fixtures/stack'), INPUT_COMMENT: 'false', 'INPUT_FAIL-ON-DESTROY': 'yes' },
  }).catch((e) => e);
  assert.equal(err.code, 1);
  assert.match(err.stdout, /fail-on-destroy must be true, false or protected/);
});

test('lists failed units from the run report and fails the step', async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), 'tps-'));
  const output = path.join(tmp, 'output');
  const summary = path.join(tmp, 'summary.md');
  await writeFile(output, '');
  await writeFile(summary, '');

  const err = await run(process.execPath, [path.join(root, 'src/main.js')], {
    env: {
      ...process.env,
      'INPUT_PLAN-DIR': path.join(root, 'test/fixtures/stack'),
      'INPUT_REPORT-FILE': path.join(root, 'test/fixtures/report/report.csv'),
      INPUT_COMMENT: 'false',
      GITHUB_OUTPUT: output,
      GITHUB_STEP_SUMMARY: summary,
    },
  }).catch((e) => e);

  assert.equal(err.code, 1);
  assert.match(err.stdout, /::error::2 units did not finish the plan: broken, downstream\./);
  const outputs = await readFile(output, 'utf8');
  assert.match(outputs, /has-failures<<EOF_\w+\ntrue\n/);
  assert.match(outputs, /failed-units<<EOF_\w+\n\[\{"unit":"broken","result":"failed"\},\{"unit":"downstream","result":"early exit","dependency":"broken"\}\]\n/);
  assert.match(await readFile(summary, 'utf8'), /\*\*2 units did not finish the plan\*\*/);
});

test('fail-on-failed-units false only reports; a missing report and plan-dir still comment', async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), 'tps-'));
  const output = path.join(tmp, 'output');
  const summary = path.join(tmp, 'summary.md');
  await writeFile(output, '');
  await writeFile(summary, '');

  const { stdout } = await run(process.execPath, [path.join(root, 'src/main.js')], {
    env: {
      ...process.env,
      'INPUT_PLAN-DIR': path.join(tmp, 'out'),
      'INPUT_REPORT-FILE': path.join(tmp, 'report.json'),
      'INPUT_FAIL-ON-FAILED-UNITS': 'false',
      INPUT_COMMENT: 'false',
      GITHUB_OUTPUT: output,
      GITHUB_STEP_SUMMARY: summary,
    },
  });

  assert.match(stdout, /::warning::The run report .*report\.json was not found/);
  assert.match(await readFile(output, 'utf8'), /has-failures<<EOF_\w+\ntrue\n/);
  assert.match(await readFile(summary, 'utf8'), /run report was not found/);
});
