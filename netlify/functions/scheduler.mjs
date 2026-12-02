import { runScheduled } from '../../core.mjs';
import { store } from './store.mjs';

export default async () => { await runScheduled(store); };
export const config = { schedule: '* * * * *' };
