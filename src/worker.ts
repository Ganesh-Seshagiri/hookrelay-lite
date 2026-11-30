import { Worker } from 'bullmq';
import type { PrismaClient } from '@prisma/client';
import { loadEnv, type Env } from './config/env.js';
import { prisma as defaultPrisma } from './config/db.js';
import { createRedisConnection, DELIVERY_QUEUE_NAME } from './config/queue.js';
import { signWebhook } from './utils/crypto.js';
import { validateEndpointUrl } from './utils/ssrf.js';

/**
 * Processes a single webhook delivery job.
 * Exported separately so tests can call it directly without needing Redis.
 */
export async function processDeliveryJob(
  deliveryId: string,
  prisma: PrismaClient,
  env: Pick<
    Env,
    'ALLOW_HTTP_ENDPOINTS' | 'SSRF_BLOCK_PRIVATE_RANGES' | 'DELIVERY_TIMEOUT_MS' | 'DELIVERY_MAX_ATTEMPTS'
  >,
): Promise<void> {
  const delivery = await prisma.delivery.findUnique({
    where: { id: deliveryId },
    include: { event: true, endpoint: true },
  });

  if (!delivery || delivery.status === 'SUCCEEDED' || delivery.endpoint.status === 'DISABLED') {
    return;
  }

  // 1. Re-check SSRF before sending request
  await validateEndpointUrl(delivery.endpoint.url, {
    allowHttp: env.ALLOW_HTTP_ENDPOINTS,
    blockPrivateRanges: env.SSRF_BLOCK_PRIVATE_RANGES,
  });

  // 2. Build payload and HMAC signature headers
  const rawBody = JSON.stringify({
    id: delivery.event.id,
    type: delivery.event.type,
    createdAt: delivery.event.createdAt.toISOString(),
    data: delivery.event.payload,
  });
  const timestamp = Math.floor(Date.now() / 1000);
  const signature = signWebhook(delivery.endpoint.secret, timestamp, rawBody);

  const attemptNumber = delivery.attemptCount + 1;
  const startMs = Date.now();
  let statusCode: number | null = null;
  let responseBody: string | null = null;
  let errorMsg: string | null = null;
  let success = false;

  // 3. Send POST request (timeout + no redirects)
  try {
    const response = await fetch(delivery.endpoint.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Webhook-Id': delivery.id,
        'X-Webhook-Timestamp': String(timestamp),
        'X-Webhook-Signature': signature,
      },
      body: rawBody,
      redirect: 'manual',
      signal: AbortSignal.timeout(env.DELIVERY_TIMEOUT_MS),
    });

    statusCode = response.status;
    responseBody = (await response.text()).slice(0, 2000);
    success = statusCode >= 200 && statusCode < 300;
    if (!success) errorMsg = `HTTP ${statusCode}`;
  } catch (err) {
    errorMsg = err instanceof Error ? err.message : 'Network error';
  }

  const durationMs = Date.now() - startMs;

  // 4. Record the attempt log
  await prisma.deliveryAttempt.create({
    data: {
      deliveryId: delivery.id,
      attemptNumber,
      statusCode,
      durationMs,
      responseBody,
      error: errorMsg,
      success,
    },
  });

  // 5. Update Delivery status (and auto-disable endpoint on repeated failures)
  if (success) {
    await prisma.delivery.update({
      where: { id: delivery.id },
      data: { status: 'SUCCEEDED', attemptCount: attemptNumber, lastStatusCode: statusCode, lastError: null },
    });
    await prisma.endpoint.update({
      where: { id: delivery.endpointId },
      data: { failureCount: 0 },
    });
    return;
  }

  const retriesExhausted = attemptNumber >= env.DELIVERY_MAX_ATTEMPTS;
  await prisma.delivery.update({
    where: { id: delivery.id },
    data: {
      status: retriesExhausted ? 'FAILED' : 'PENDING',
      attemptCount: attemptNumber,
      lastStatusCode: statusCode,
      lastError: errorMsg,
    },
  });

  if (retriesExhausted) {
    const updatedEndpoint = await prisma.endpoint.update({
      where: { id: delivery.endpointId },
      data: { failureCount: { increment: 1 } },
    });
    if (updatedEndpoint.failureCount >= 20) {
      await prisma.endpoint.update({
        where: { id: delivery.endpointId },
        data: { status: 'DISABLED' },
      });
    }
    return; // Stop retrying
  }

  // Throw error so BullMQ schedules the next exponential-backoff retry
  throw new Error(errorMsg ?? 'Webhook delivery failed');
}

const isMain = process.argv[1]?.endsWith('worker.ts') || process.argv[1]?.endsWith('worker.js');
if (isMain) {
  const env = loadEnv();
  const connection = createRedisConnection(env.REDIS_URL);

  const worker = new Worker<{ deliveryId: string }>(
    DELIVERY_QUEUE_NAME,
    async (job) => {
      await processDeliveryJob(job.data.deliveryId, defaultPrisma, env);
    },
    { connection, concurrency: 10 },
  );

  worker.on('failed', (job, err) => {
    console.log(`Delivery ${job?.data.deliveryId} failed (attempt ${job?.attemptsMade}): ${err.message}`);
  });

  process.on('SIGTERM', () => void worker.close().then(() => process.exit(0)));
  process.on('SIGINT', () => void worker.close().then(() => process.exit(0)));

  console.log('HookRelay Lite Worker listening for delivery jobs...');
}
