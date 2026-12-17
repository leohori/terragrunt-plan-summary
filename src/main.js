import { appendFile, readFile } from 'node:fs/promises';
import { findPlanFiles, loadPlan } from './collect.js';
import { summarizePlan } from './plan.js';
import { render, MAX_STEP_SUMMARY } from './render.js';
import { upsertComment } from './github.js';
import { parsePatterns } from './protect.js';
import { failedUnits, parseReport } from './report.js';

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

  const failOnDestroy = input('fail-on-destroy', 'false').toLowerCase();
  if (!['true', 'false', 'protected'].includes(failOnDestroy)) {
    throw new Error(`Input fail-on-destroy must be true, false or protected, not "${failOnDestroy}".`);
  }
  const protectedPatterns = parsePatterns(input('protected-resources'), (message) => console.log(`::warning::${message}`));
  if (failOnDestroy === 'protected' && !protectedPatterns.length) {
    console.log('::warning::fail-on-destroy is "protected" but protected-resources is empty, so no destroy fails the step.');
  }

  const failOnFailedUnits = input('fail-on-failed-units', 'true').toLowerCase();
  if (!['true', 'false'].includes(failOnFailedUnits)) {
    throw new Error(`Input fail-on-failed-units must be true or false, not "${failOnFailedUnits}".`);
  }
  const reportFile = input('report-file');
  const report = reportFile ? await readReport(reportFile) : { failures: [], missing: false };
  const { failures } = report;

  // When every unit fails, Terragrunt may not create plan-dir at all; the report explains why.
  const files = await findPlanFiles(planDir, input('plan-file-name', 'tfplan.json')).catch((err) => {
    if (err.code === 'NO_PLAN_DIR' && (failures.length || report.missing)) return [];
    throw err;
  });
  const units = [];
  const security = input('security-checks', 'true') === 'true';
  for (const { unit, file } of files) {
    units.push({ unit, summary: summarizePlan(await loadPlan(file), { security, protectedPatterns }) });
  }

  const body = render(units, { title, marker, failures, reportMissing: report.missing, truncatedHint: 'See the job summary for the full list.' });
  const fullBody = render(units, { title, marker, failures, reportMissing: report.missing, maxBody: MAX_STEP_SUMMARY });
  const changed = units.filter((u) => u.summary.hasChanges);

  await setOutput('has-changes', String(changed.length > 0));
  await setOutput('has-destroys', String(changed.some((u) => u.summary.delete || u.summary.replace)));
  await setOutput('changed-units', JSON.stringify(changed.map((u) => u.unit)));
  const findings = units.flatMap((u) => u.summary.security.map((f) => ({ unit: u.unit, ...f })));
  await setOutput('has-security-findings', String(findings.length > 0));
  await setOutput('security-findings', JSON.stringify(findings));
  const protectedDestroys = units.flatMap((u) => u.summary.protected.map((r) => ({
    unit: u.unit,
    address: r.address,
    action: r.action,
    ...(r.reason && { reason: r.reason }),
    ...(r.forcedBy && { forced_by: r.forcedBy }),
  })));
  await setOutput('protected-destroys', JSON.stringify(protectedDestroys));
  await setOutput('has-failures', String(failures.length > 0 || report.missing));
  await setOutput('failed-units', JSON.stringify(failures));
  if (process.env.GITHUB_STEP_SUMMARY) {
    await appendFile(process.env.GITHUB_STEP_SUMMARY, `${fullBody}\n`);
  }

  if (input('comment', 'true') === 'true') await comment(marker, body);

  // Fails after the comment is posted, so the PR still shows what tripped the check.
  const errors = [];
  const destroying = changed.filter((u) => u.summary.delete || u.summary.replace).map((u) => u.unit);
  if (destroying.length && failOnDestroy === 'true') {
    errors.push(`The plan destroys or replaces resources in: ${destroying.join(', ')}.`);
  }
  if (protectedDestroys.length && failOnDestroy === 'protected') {
    const count = protectedDestroys.length;
    errors.push(`The plan destroys or replaces ${count} protected resource${count === 1 ? '' : 's'}: ${protectedDestroys.slice(0, 10).map((r) => `${r.unit}: ${r.address}`).join(', ')}${count > 10 ? ', …' : ''}.`);
  }
  if (findings.length && input('fail-on-security-findings', 'false') === 'true') {
    errors.push(`The plan has ${findings.length} security-sensitive change${findings.length === 1 ? '' : 's'}.`);
  }
  if (failOnFailedUnits === 'true') {
    if (report.missing) {
      errors.push(`The run report ${reportFile} was not found, so Terragrunt may have failed before planning any unit.`);
    } else if (failures.length) {
      const count = failures.length;
      errors.push(`${count} unit${count === 1 ? '' : 's'} did not finish the plan: ${failures.slice(0, 10).map((f) => f.unit).join(', ')}${count > 10 ? ', …' : ''}.`);
    }
  }
  if (errors.length) throw new Error(errors.join(' '));
}

// A missing report is not an error yet: Terragrunt writes none when it fails before running
// any unit, and the comment should still be posted.
async function readReport(file) {
  let text;
  try {
    text = await readFile(file, 'utf8');
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
    console.log(`::warning::The run report ${file} was not found. Did the plan step run with --report-file?`);
    return { failures: [], missing: true };
  }
  try {
    return { failures: failedUnits(parseReport(text)), missing: false };
  } catch (err) {
    throw new Error(`${file} is not a Terragrunt run report: ${err.message}`);
  }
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

// Escaped like @actions/core, so a newline in a unit name cannot start another workflow command.
const escapeData = (s) => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');

run().catch((err) => {
  console.log(`::error::${escapeData(err.message)}`);
  process.exitCode = 1;
});
