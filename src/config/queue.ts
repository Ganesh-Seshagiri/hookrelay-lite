import { Queue } from 'bullmq';
import { Redis } from 'ioredis';
import { loadEnv } from './env.js';

export const DELIVERY_QUEUE_NAME = 'deliveries';

export function createRedisConnection(redisUrl: string): Redis {
  return new Redis(redisUrl, {
    maxRetriesPerRequest: null,
  });
}

export function createDeliveryQueue(redisUrl?: string, maxAttempts?: number) {
  const env = loadEnv();
  const connection = createRedisConnection(redisUrl ?? env.REDIS_URL);

  return new Queue<{ deliveryId: string }>(DELIVERY_QUEUE_NAME, {
    connection,
    defaultJobOptions: {
      attempts: maxAttempts ?? env.DELIVERY_MAX_ATTEMPTS,
      backoff: {
        type: 'exponential',
        delay: 5000, // 5s, 10s, 20s, 40s, 80s
      },
      removeOnComplete: 500,
      removeOnFail: 1000,
    },
  });
}
