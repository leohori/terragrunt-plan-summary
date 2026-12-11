import { appendFile, readFile } from 'node:fs/promises';
import { findPlanFiles, loadPlan } from './collect.js';
import { summarizePlan } from './plan.js';
import { render, MAX_STEP_SUMMARY } from './render.js';
import { upsertComment } from './github.js';

function input(name, fallback = '') {
  const value = process.env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`];
  return value === undefined || value === '' ? fallback : value.trim();
}

async function setOutput(name, value) {
  if (!process.env.GITHUB_OUTPUT) return;
  const delimiter = `EOF_${Math.random().toString(36).slice(2)}`;
  await appendFile(process.env.GITHUB_OUTPUT, `${name}<<${delimiter}\n${value}\n${delimiter}\n`);
}

async function pullRequestNumber() {
  if (!process.env.GITHUB_EVENT_PATH) return null;
  const event = JSON.parse(await readFile(process.env.GITHUB_EVENT_PATH, 'utf8'));
  return event.pull_request?.number ?? null;
}

export async function run() {
  const planDir = input('plan-dir');
  if (!planDir) throw new Error('Input plan-dir is required.');

  const header = input('header');
  const marker = header ? `terragrunt-plan-summary:${header}` : 'terragrunt-plan-summary';
  const title = input('title', 'Terragrunt plan');

  const files = await findPlanFiles(planDir, input('plan-file-name', 'tfplan.json'));
  const units = [];
  for (const { unit, file } of files) {
    units.push({ unit, summary: summarizePlan(await loadPlan(file), { security: input('security-checks', 'true') === 'true' }) });
  }

  const body = render(units, { title, marker, truncatedHint: 'See the job summary for the full list.' });
  const fullBody = render(units, { title, marker, maxBody: MAX_STEP_SUMMARY });
  const changed = units.filter((u) => u.summary.hasChanges);

  await setOutput('has-changes', String(changed.length > 0));
  await setOutput('has-destroys', String(changed.some((u) => u.summary.delete || u.summary.replace)));
  await setOutput('changed-units', JSON.stringify(changed.map((u) => u.unit)));
  const findings = units.flatMap((u) => u.summary.security.map((f) => ({ unit: u.unit, ...f })));
  await setOutput('has-security-findings', String(findings.length > 0));
  await setOutput('security-findings', JSON.stringify(findings));
  if (process.env.GITHUB_STEP_SUMMARY) {
    await appendFile(process.env.GITHUB_STEP_SUMMARY, `${fullBody}\n`);
  }

  if (input('comment', 'true') === 'true') await comment(marker, body);

  // Fails after the comment is posted, so the PR still shows what tripped the check.
  const errors = [];
  const destroying = changed.filter((u) => u.summary.delete || u.summary.replace).map((u) => u.unit);
  if (destroying.length && input('fail-on-destroy', 'false') === 'true') {
    errors.push(`The plan destroys or replaces resources in: ${destroying.join(', ')}.`);
  }
  if (findings.length && input('fail-on-security-findings', 'false') === 'true') {
    errors.push(`The plan has ${findings.length} security-sensitive change${findings.length === 1 ? '' : 's'}.`);
  }
  if (errors.length) throw new Error(errors.join(' '));
}

async function comment(marker, body) {
  const issueNumber = await pullRequestNumber();
  if (!issueNumber) {
    console.log('Not a pull_request event: skipping the PR comment.');
    return;
  }

  const result = await upsertComment({
    apiUrl: process.env.GITHUB_API_URL ?? 'https://api.github.com',
    token: input('github-token'),
    repo: process.env.GITHUB_REPOSITORY,
    issueNumber,
    marker,
    body,
    author: input('comment-author', 'github-actions[bot]'),
  });
  console.log(`${result.updated ? 'Updated' : 'Created'} comment ${result.id} on #${issueNumber}.`);
}

run().catch((err) => {
  console.log(`::error::${err.message}`);
  process.exitCode = 1;
});
