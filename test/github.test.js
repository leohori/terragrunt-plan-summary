import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { upsertComment } from '../src/github.js';

// Fake GitHub API: two pages of comments, then records the write it receives.
async function fakeApi(comments) {
  const writes = [];
  const server = http.createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    const url = new URL(req.url, 'http://x');
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'GET') {
      const page = Number(url.searchParams.get('page') ?? 1);
      if (page === 1) res.setHeader('Link', `<http://127.0.0.1:${server.address().port}${url.pathname}?per_page=100&page=2>; rel="next"`);
      res.end(JSON.stringify(page === 1 ? comments.slice(0, 1) : comments.slice(1)));
      return;
    }
    writes.push({ method: req.method, path: url.pathname, body: JSON.parse(body) });
    res.end(JSON.stringify({ id: 99 }));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { apiUrl: `http://127.0.0.1:${server.address().port}`, writes, close: () => server.close() };
}

const args = { token: 't', repo: 'o/r', issueNumber: 7, marker: 'tps', body: 'new', author: 'github-actions[bot]' };

test('updates our own comment found on a later page', async () => {
  const api = await fakeApi([
    { id: 1, user: { login: 'someone' }, body: 'hi' },
    { id: 2, user: { login: 'github-actions[bot]' }, body: '<!-- tps -->\nold' },
  ]);
  try {
    const result = await upsertComment({ ...args, apiUrl: api.apiUrl });
    assert.deepEqual(result, { id: 2, updated: true });
    assert.deepEqual(api.writes, [{ method: 'PATCH', path: '/repos/o/r/issues/comments/2', body: { body: 'new' } }]);
  } finally {
    api.close();
  }
});

test('never edits a human comment that copies the marker', async () => {
  const api = await fakeApi([
    { id: 1, user: { login: 'someone' }, body: '<!-- tps -->\nquoted' },
    { id: 3, user: { login: 'other' }, body: 'hi' },
  ]);
  try {
    const result = await upsertComment({ ...args, apiUrl: api.apiUrl });
    assert.deepEqual(result, { id: 99, updated: false });
    assert.deepEqual(api.writes, [{ method: 'POST', path: '/repos/o/r/issues/7/comments', body: { body: 'new' } }]);
  } finally {
    api.close();
  }
});
