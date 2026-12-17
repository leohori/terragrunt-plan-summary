import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';

const SKIP_DIRS = new Set(['.terragrunt-cache', '.terraform', '.git', 'node_modules']);

// Walks `root` and returns every plan file named `fileName`, keyed by its unit path.
export async function findPlanFiles(root, fileName) {
  const found = [];

  async function walk(dir) {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) await walk(full);
      } else if (entry.name === fileName) {
        const unit = path.relative(root, dir).split(path.sep).join('/') || '.';
        found.push({ unit, file: full });
      }
    }
  }

  try {
    await walk(root);
  } catch (err) {
    if (err.code === 'ENOENT' && err.path === root) {
      throw Object.assign(new Error(`plan-dir ${root} does not exist. Did the plan step run with --json-out-dir?`), { code: 'NO_PLAN_DIR' });
    }
    throw err;
  }
  return found.sort((a, b) => a.unit.localeCompare(b.unit));
}

export async function loadPlan(file) {
  const raw = await readFile(file, 'utf8');
  try {
    return JSON.parse(raw);
  } catch {
    // The parser's message quotes the input, which can hold sensitive plan values.
    throw new Error(`${file} is not valid JSON.`);
  }
}
