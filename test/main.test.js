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
