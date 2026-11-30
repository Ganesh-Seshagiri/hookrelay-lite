import { loadEnv } from './config/env.js';
import { prisma } from './config/db.js';
import { createDeliveryQueue } from './config/queue.js';
import { createApp } from './app.js';

const env = loadEnv();
const queue = createDeliveryQueue(env.REDIS_URL, env.DELIVERY_MAX_ATTEMPTS);
const app = createApp({ prisma, queue, env });

app.listen(env.PORT, () => {
  console.log(`HookRelay Lite API listening on http://localhost:${env.PORT}`);
});
