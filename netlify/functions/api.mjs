import { getStore } from '@netlify/blobs';
import { handle } from '../../core.mjs';

const blobs = getStore('social-hub');
const store = {
  get: async (k, d) => (await blobs.get(k, { type: 'json' })) ?? d,
  set: (k, v) => blobs.setJSON(k, v)
};

export default (req) => handle(req, store);
export const config = { path: ['/api/*', '/webhook/*'] };
