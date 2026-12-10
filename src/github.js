// Minimal GitHub REST client: creates the summary comment or updates the previous one.

async function request(url, token, init = {}) {
  const res = await fetch(url, {
    ...init,
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      'X-GitHub-Api-Version': '2022-11-28',
      'Content-Type': 'application/json',
    },
  });
  if (!res.ok) {
    throw new Error(`${init.method ?? 'GET'} ${url} failed: ${res.status} ${await res.text()}`);
  }
  return { data: await res.json(), link: res.headers.get('link') };
}

function nextPage(link) {
  const match = link?.match(/<([^>]+)>;\s*rel="next"/);
  return match ? match[1] : null;
}

export async function upsertComment({ apiUrl, token, repo, issueNumber, marker, body, author }) {
  const base = `${apiUrl}/repos/${repo}/issues`;
  const tag = `<!-- ${marker} -->`;

  let url = `${base}/${issueNumber}/comments?per_page=100`;
  while (url) {
    const { data, link } = await request(url, token);
    // Only reuse our own comment: a human comment that starts with the marker must never be edited.
    const existing = data.find((c) => c.user?.login === author && c.body?.startsWith(tag));
    if (existing) {
      await request(`${base}/comments/${existing.id}`, token, { method: 'PATCH', body: JSON.stringify({ body }) });
      return { id: existing.id, updated: true };
    }
    url = nextPage(link);
  }

  const { data } = await request(`${base}/${issueNumber}/comments`, token, {
    method: 'POST',
    body: JSON.stringify({ body }),
  });
  return { id: data.id, updated: false };
}
