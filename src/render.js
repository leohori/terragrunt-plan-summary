// Renders unit summaries as Markdown for the PR comment and the job summary.

// GitHub rejects comment bodies over 65536 characters and step summaries over 1 MiB.
export const MAX_COMMENT = 65000;
export const MAX_STEP_SUMMARY = 1000000;

const SYMBOL = { create: '+', update: '~', replace: '-/+', delete: '-', forget: '.', import: '<=', move: '->' };

function row(unit) {
  const s = unit.summary;
  const cells = [s.create, s.update, s.replace, s.delete, s.other].map((n) => (n ? `**${n}**` : '0'));
  const flag = s.delete || s.replace ? ' :warning:' : '';
  const outputs = s.outputs.length ? ` (${s.outputs.length} output${s.outputs.length === 1 ? '' : 's'})` : '';
  return `| \`${unit.unit}\`${flag}${outputs} | ${cells.join(' | ')} |`;
}

function details(unit) {
  const lines = unit.summary.resources.map((r) => {
    const suffix = r.action === 'move' ? `  (from ${r.from})` : r.action === 'forget' ? '  (removed from state only)' : '';
    return `${SYMBOL[r.action].padEnd(3)} ${r.address}${suffix}`;
  });
  for (const name of unit.summary.outputs) lines.push(`~   output.${name}`);
  return [
    `<details><summary><code>${unit.unit}</code></summary>`,
    '',
    '```diff',
    ...lines,
    '```',
    '</details>',
  ].join('\n');
}

export function render(units, { title, marker, maxBody = MAX_COMMENT, truncatedHint = '' }) {
  const changed = units.filter((u) => u.summary.hasChanges);
  const unchanged = units.filter((u) => !u.summary.hasChanges);
  const destroys = changed.some((u) => u.summary.delete || u.summary.replace);

  const head = [`<!-- ${marker} -->`, `### ${title}`, ''];

  if (units.length === 0) {
    return [...head, 'No plan files were found.'].join('\n');
  }
  if (changed.length === 0) {
    return [...head, `No changes in ${units.length} unit${units.length === 1 ? '' : 's'}.`].join('\n');
  }

  const body = [
    ...head,
    `**${changed.length}** of ${units.length} units have changes.`,
    '',
    '| Unit | Add | Change | Replace | Destroy | Import / Move / Forget |',
    '| --- | ---: | ---: | ---: | ---: | ---: |',
    ...changed.map(row),
    '',
  ];
  if (destroys) {
    body.push('> [!WARNING]', '> This plan destroys or replaces resources.', '');
  }

  const footer = unchanged.length
    ? ['', `<details><summary>${unchanged.length} unit(s) without changes</summary>`, '', ...unchanged.map((u) => `- \`${u.unit}\``), '</details>']
    : [];

  let text = body.join('\n');
  const truncated = `\n\n_Output truncated: too many changes to fit.${truncatedHint ? ` ${truncatedHint}` : ''}_`;
  for (const unit of changed) {
    const block = `\n${details(unit)}`;
    if (text.length + block.length + truncated.length > maxBody) {
      return text + truncated;
    }
    text += block;
  }
  const tail = footer.join('\n');
  return text.length + tail.length > maxBody ? text + truncated : text + tail;
}
