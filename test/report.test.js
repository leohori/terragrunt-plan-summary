import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { failedUnits, parseCsv, parseReport, unitName } from '../src/report.js';

const fixture = (name) => readFile(path.resolve(import.meta.dirname, 'fixtures/report', name), 'utf8');

const expected = [
  { unit: 'broken', result: 'failed' },
  { unit: 'downstream', result: 'early exit', dependency: 'broken' },
];

test('reads failed and skipped units from a JSON report', async () => {
  assert.deepEqual(failedUnits(parseReport(await fixture('report.json'))), expected);
});

test('reads the same units from a CSV report with a multi-line cause', async () => {
  const entries = parseReport(await fixture('report.csv'));
  assert.equal(entries.length, 4);
  assert.match(entries[1].cause, /^Error: Reference.*\n\non main\.tf line 2, in resource "terraform_data" "x":$/s);
  assert.deepEqual(failedUnits(entries), expected);
});

test('the error text of a failed unit never reaches the result', async () => {
  const json = JSON.stringify(failedUnits(parseReport(await fixture('report.json'))));
  assert.doesNotMatch(json, /undeclared/);
});

test('parses CRLF line ends, quotes and empty cells', () => {
  assert.deepEqual(parseCsv('a,"b,""c"""\r\n,\r\nx,y'), [['a', 'b,"c"'], ['', ''], ['x', 'y']].filter((r) => r.some((f) => f)));
});

test('normalizes unit names like plan-dir units', () => {
  assert.equal(unitName('./live/app/'), 'live/app');
  assert.equal(unitName('live\\app'), 'live/app');
  assert.equal(unitName('./'), '.');
});

test('a failure at one git ref is kept when the same unit succeeds at another', () => {
  const report = JSON.stringify([
    { Name: 'app', Started: 't', Ended: 't', Result: 'failed', Reason: 'run error', Ref: 'main' },
    { Name: 'app', Started: 't', Ended: 't', Result: 'succeeded', Ref: 'HEAD' },
  ]);
  assert.deepEqual(failedUnits(parseReport(report)), [{ unit: 'app', result: 'failed', ref: 'main' }]);
});

test('a malformed JSON report never quotes its contents in the error', () => {
  assert.throws(() => parseReport('[{"Name":"x","Result":"failed","Cause":"password hunter2"}, oops]'), (err) => {
    assert.doesNotMatch(err.message, /hunter2/);
    return /not valid JSON/.test(err.message);
  });
});

test('an empty report has no entries', () => {
  assert.deepEqual(parseReport(''), []);
  assert.deepEqual(parseReport('Name,Started,Ended,Result,Reason,Cause\n'), []);
});

test('rejects files that are not a run report', () => {
  assert.throws(() => parseReport('{"Name": "app"}'), /JSON/);
  assert.throws(() => parseReport('[{"Name": "app"}]'), /entry 1 has no Name or Result/);
  assert.throws(() => parseReport('unit,status\napp,ok'), /no Name and Result columns/);
});
