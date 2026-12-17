// Reads the run report Terragrunt writes with --report-file, in JSON or CSV.

// RFC 4180: fields may be quoted, and quoted fields may hold commas, quotes and newlines.
export function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') {
        field += '"';
        i += 1;
      } else if (ch === '"') {
        quoted = false;
      } else {
        field += ch;
      }
    } else if (ch === '"' && field === '') {
      quoted = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && text[i + 1] === '\n') i += 1;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field !== '' || row.length) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.some((f) => f !== ''));
}

// Report names are unit paths relative to the run's working directory, like plan-dir units.
export function unitName(name) {
  const unit = String(name).replaceAll('\\', '/').replace(/^(\.\/)+/, '').replace(/\/+$/, '');
  return unit || '.';
}

export function parseReport(text) {
  const trimmed = text.replace(/^﻿/, '').trim();
  if (!trimmed) return [];
  let records;
  if (/^[[{]/.test(trimmed)) {
    // JSON.parse quotes the input around a syntax error, and the input can hold error text.
    try {
      records = JSON.parse(trimmed);
    } catch {
      throw new Error('the report is not valid JSON');
    }
    if (!Array.isArray(records)) throw new Error('the JSON report is not an array');
  } else {
    const [header, ...rows] = parseCsv(trimmed);
    if (!header.includes('Name') || !header.includes('Result')) {
      throw new Error('the CSV report has no Name and Result columns');
    }
    records = rows.map((r) => Object.fromEntries(header.map((key, i) => [key, r[i] ?? ''])));
  }
  return records.map((r, i) => {
    if (typeof r?.Name !== 'string' || typeof r?.Result !== 'string') {
      throw new Error(`entry ${i + 1} has no Name or Result`);
    }
    return { unit: unitName(r.Name), result: r.Result, reason: r.Reason || '', cause: r.Cause || '', ref: r.Ref || '' };
  });
}

// Units whose plan failed, or that never ran because a dependency failed. The error text of a
// failed run is left out: it can quote variable values, and the job log already has it.
// For an early exit, Terragrunt names only the directory of the failed dependency, not its path.
// Terragrunt keeps one entry per unit, and a retried unit ends as succeeded; a unit appears twice
// only in runs over several git refs, so each failing entry is kept with its ref.
export function failedUnits(entries) {
  const failed = new Map();
  for (const e of entries) {
    if (e.result !== 'failed' && e.result !== 'early exit') continue;
    const dependency = e.result === 'early exit' && e.reason === 'ancestor error' && e.cause ? e.cause : undefined;
    failed.set(`${e.unit}\0${e.ref}`, { unit: e.unit, result: e.result, ...(dependency && { dependency }), ...(e.ref && { ref: e.ref }) });
  }
  return [...failed.values()].sort((a, b) => a.unit.localeCompare(b.unit) || (a.ref ?? '').localeCompare(b.ref ?? ''));
}
