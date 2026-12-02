import { getStore } from '@netlify/blobs';

// One blob per record (kind/id) so concurrent writes never overwrite each other.
const blobs = getStore('social-hub');
export const store = {
  get: async (kind, id) => (await blobs.get(`${kind}/${id}`, { type: 'json' })) ?? null,
  put: (kind, id, v) => blobs.setJSON(`${kind}/${id}`, v),
  del: (kind, id) => blobs.delete(`${kind}/${id}`),
  async list(kind, n) {
    const { blobs: items } = await blobs.list({ prefix: kind + '/' });
    const keys = items.map(b => b.key).sort().reverse().slice(0, n);
    return (await Promise.all(keys.map(k => blobs.get(k, { type: 'json' })))).filter(Boolean);
  }
};
