// Renders unit summaries as Markdown for the PR comment and the job summary.

import { describeReason } from './reason.js';

// GitHub rejects comment bodies over 65536 characters and step summaries over 1 MiB.
export const MAX_COMMENT = 65000;
export const MAX_STEP_SUMMARY = 1000000;
// Room kept for the "…and N more" notes once the body is cut.
const RESERVE = 300;

const SYMBOL = { create: '+', update: '~', replace: '-/+', delete: '-', forget: '.', import: '<=', move: '->' };

const longestRun = (s, ch) => Math.max(0, ...[...String(s).matchAll(new RegExp(`${ch}+`, 'g'))].map((m) => m[0].length));
const oneLine = (s) => String(s).replace(/[\r\n]+/g, ' ');
const bytes = (s) => Buffer.byteLength(s, 'utf8');
const html = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

// A table cell. Plan values such as addresses go in a code span, so Markdown, links and
// mentions in them stay literal; the fence is longer than any backtick run inside.
// Pipes are escaped only in table cells; elsewhere the backslash would show.
const cell = (s) => oneLine(s).replaceAll('|', '\\|');
function code(s, { table = true } = {}) {
  const text = table ? cell(s) : oneLine(s);
  const fence = '`'.repeat(longestRun(text, '`') + 1);
  const pad = text.startsWith('`') || text.endsWith('`') ? ' ' : '';
  return `${fence}${pad}${text}${pad}${fence}`;
}

function row(unit) {
  const s = unit.summary;
  const cells = [s.create, s.update, s.replace, s.delete, s.other].map((n) => (n ? `**${n}**` : '0'));
  const flag = s.delete || s.replace ? ' :warning:' : '';
  const outputs = s.outputs.length ? ` (${s.outputs.length} output${s.outputs.length === 1 ? '' : 's'})` : '';
  return `| ${code(unit.unit)}${flag}${outputs} | ${cells.join(' | ')} |`;
}

function details(unit) {
  const lines = unit.summary.resources.map((r) => {
    const why = describeReason(r, { format: oneLine });
    const suffix = r.action === 'move' ? `  (from ${oneLine(r.from)})` : r.action === 'forget' ? '  (removed from state only)' : why ? `  (${why})` : '';
    return `${SYMBOL[r.action].padEnd(3)} ${oneLine(r.address)}${suffix}`;
  });
  for (const name of unit.summary.outputs) lines.push(`~   output.${oneLine(name)}`);
  const fence = '`'.repeat(Math.max(3, longestRun(lines.join('\n'), '`') + 1));
  return [
    `<details><summary><code>${html(oneLine(unit.unit))}</code></summary>`,
    '',
    `${fence}diff`,
    ...lines,
    fence,
    '</details>',
  ].join('\n');
}

// One line with the Terraform version(s) and the count of resources left as they are.
function planInfo(units) {
  const versions = [...new Set(units.map((u) => u.summary.terraformVersion).filter((v) => /^[\w.+-]+$/.test(v ?? '')))].sort();
  const unchanged = units.reduce((n, u) => n + u.summary.unchanged, 0);
  const parts = [];
  if (versions.length === 1) parts.push(`Terraform ${versions[0]}`);
  if (versions.length > 1) parts.push(`:warning: Mixed Terraform versions: ${versions.join(', ')}`);
  parts.push(`${unchanged} resource${unchanged === 1 ? '' : 's'} without changes`);
  return `<sub>${parts.join(' · ')}</sub>`;
}

// Units from the run report whose plan failed or never ran. Their changes are missing, so the
// note goes first and is never cut.
function failureNote(failures, cap, reportMissing, planned) {
  if (reportMissing) {
    return ['> [!IMPORTANT]', '> **The Terragrunt run report was not found**, so units whose plan failed may be missing from this summary.', ''];
  }
  if (!failures.length) return [];
  const n = failures.length;
  const ref = (f) => (f.ref ? ` at ${code(f.ref, { table: false })}` : '');
  const why = (f) => {
    if (f.result === 'failed' && planned.has(f.unit)) return 'the run failed after the plan was written, so the plan below may be incomplete. See the job log.';
    if (f.result === 'failed') return 'the plan failed. See the job log.';
    if (f.dependency) return `skipped because its dependency ${code(f.dependency, { table: false })} failed.`;
    return 'skipped because a dependency failed.';
  };
  return [
    '> [!IMPORTANT]',
    `> **${n} unit${n === 1 ? '' : 's'} did not finish the plan**, so ${n === 1 ? 'its' : 'their'} changes are missing from this summary:`,
    ...failures.slice(0, cap).map((f) => `> - ${code(f.unit, { table: false })}${ref(f)}: ${why(f)}`),
    ...(n > cap ? [`> - …and ${n - cap} more. See the \`failed-units\` output.`] : []),
    '',
  ];
}

export function render(units, { title, marker, maxBody = MAX_COMMENT, truncatedHint = '', failures = [], reportMissing = false }) {
  const changed = units.filter((u) => u.summary.hasChanges);
  const unchanged = units.filter((u) => !u.summary.hasChanges);
  const destroys = changed.some((u) => u.summary.delete || u.summary.replace);
  const jobSummary = maxBody > MAX_COMMENT;

  const head = [`<!-- ${marker} -->`, `### ${title}`, '', ...failureNote(failures, jobSummary ? 50 : 10, reportMissing, new Set(units.map((u) => u.unit)))];

  if (units.length === 0) {
    return [...head, failures.length ? 'No unit finished the plan.' : 'No plan files were found.'].join('\n');
  }
  if (changed.length === 0) {
    const scope = failures.length ? ` the ${units.length} unit${units.length === 1 ? '' : 's'} that finished the plan` : ` ${units.length} unit${units.length === 1 ? '' : 's'}`;
    return [...head, `No changes in${scope}.`, '', planInfo(units)].join('\n');
  }

  const truncated = `\n\n_Output truncated: too many changes to fit.${truncatedHint ? ` ${truncatedHint}` : ''}_`;
  const findings = changed.flatMap((u) => u.summary.security.map((f) => ({ unit: u.unit, ...f })));
  // Protected destroys go in the warning, which always keeps its room; the list is capped.
  const protectedRows = changed.flatMap((u) => (u.summary.protected ?? []).map((r) => ({ unit: u.unit, ...r })));
  const protectedCap = jobSummary ? 50 : 10;
  const warning = !destroys ? '' : [
    '> [!WARNING]',
    protectedRows.length
      ? `> This plan destroys or replaces resources, including **${protectedRows.length} protected resource${protectedRows.length === 1 ? '' : 's'}**:`
      : '> This plan destroys or replaces resources.',
    ...protectedRows.slice(0, protectedCap).map((r) => {
      const why = describeReason(r, { format: (p) => code(p, { table: false }) });
      return `> - ${code(r.address, { table: false })} in ${code(r.unit, { table: false })} (${r.action}${why ? `, ${why}` : ''})`;
    }),
    ...(protectedRows.length > protectedCap ? [`> - …and ${protectedRows.length - protectedCap} more. See the \`protected-destroys\` output.`] : []),
    '',
  ].join('\n');
  const securityHead = findings.length
    ? [
      '> [!CAUTION]',
      `> **${findings.length} security-sensitive change${findings.length === 1 ? '' : 's'}.** Review before merging.`,
      '',
      '| Unit | Resource | Category | Change |',
      '| --- | --- | --- | --- |',
    ].join('\n')
    : '';

  // GitHub counts the step summary limit in bytes, so measure bytes for both limits.
  let text = [
    ...head,
    `**${changed.length}** of ${units.length} ${failures.length ? 'planned ' : ''}units have changes.`,
    '',
    planInfo(units),
    '',
    '| Unit | Add | Change | Replace | Destroy | Import / Move / Forget |',
    '| --- | ---: | ---: | ---: | ---: | ---: |',
  ].join('\n');
  let size = bytes(text);
  const room = maxBody - RESERVE - bytes(truncated);
  const fits = (block, reserve = 0) => size + 1 + bytes(block) + reserve <= room;
  const push = (block) => {
    text += `\n${block}`;
    size += 1 + bytes(block);
  };
  let cut = false;

  // The destroy warning and the security callout always get their room, even when the unit
  // table has to be cut.
  const findingRow = (f) => `| ${code(f.unit)} | ${code(f.address)} | ${cell(f.category)} | ${cell(f.message)} |`;
  // Also leaves room for the '…and N more units' note that a cut table adds before them.
  const riskRoom = 64 + (warning ? bytes(warning) + 1 : 0) + (securityHead ? bytes(securityHead) + bytes(findingRow(findings[0])) + 3 : 0);
  let shownUnits = 0;
  while (shownUnits < changed.length && fits(row(changed[shownUnits]), riskRoom)) push(row(changed[shownUnits++]));
  if (shownUnits < changed.length) {
    cut = true;
    push(`\n_…and ${changed.length - shownUnits} more units._`);
  }
  push('');
  if (warning) push(warning);

  if (securityHead) {
    push(securityHead);
    const cap = jobSummary ? Infinity : 50;
    let shown = 0;
    while (shown < findings.length && shown < cap) {
      const line = findingRow(findings[shown]);
      if (!fits(line)) {
        cut = true;
        break;
      }
      push(line);
      shown += 1;
    }
    if (shown < findings.length) {
      push(`\n_…and ${findings.length - shown} more. ${jobSummary ? 'See the `security-findings` output for the full list.' : 'See the job summary.'}_`);
    }
    push('');
  }
  if (cut) return text + truncated;

  for (const unit of changed) {
    const block = details(unit);
    if (!fits(block)) return text + truncated;
    push(block);
  }
  if (unchanged.length) {
    const footer = ['', `<details><summary>${unchanged.length} unit(s) without changes</summary>`, '', ...unchanged.map((u) => `- ${code(u.unit)}`), '</details>'].join('\n');
    if (!fits(footer)) return text + truncated;
    push(footer);
  }
  return text;
}
