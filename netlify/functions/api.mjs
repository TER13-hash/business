import { handle } from '../../core.mjs';
import { store } from './store.mjs';

export default (req) => handle(req, store);
export const config = { path: ['/api/*', '/webhook/*'] };
