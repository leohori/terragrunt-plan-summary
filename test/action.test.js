import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const manifest = readFileSync(new URL('../action.yml', import.meta.url), 'utf8');
const main = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');

test('plain YAML descriptions in action.yml contain no ": ", which breaks the manifest', () => {
  for (const line of manifest.split('\n')) {
    const value = line.match(/^\s+description: (.*)$/)?.[1];
    if (value && !/^['"|>]/.test(value)) assert.ok(!value.includes(': ') && !value.includes(' #'), line);
  }
});

test('every input and output the code uses is declared in action.yml', () => {
  const declared = (section) => new Set([...manifest.split(`\n${section}:\n`)[1].split(/\n\S/)[0].matchAll(/^ {2}([a-z-]+):/gm)].map((m) => m[1]));
  const inputs = declared('inputs');
  const outputs = declared('outputs');
  for (const [, name] of main.matchAll(/input\('([a-z-]+)'/g)) assert.ok(inputs.has(name), `input ${name}`);
  for (const [, name] of main.matchAll(/setOutput\('([a-z-]+)'/g)) assert.ok(outputs.has(name), `output ${name}`);
});
