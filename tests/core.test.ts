import http from 'node:http';
import type { AddressInfo } from 'node:net';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { signWebhook, verifyWebhook } from '../src/utils/crypto.js';
import { isPrivateOrRestrictedIp, validateEndpointUrl } from '../src/utils/ssrf.js';
import { processDeliveryJob } from '../src/worker.js';

describe('Crypto & SSRF helpers', () => {
  it('signs and verifies webhook payloads with 5-minute tolerance', () => {
    const secret = 'whsec_test_123';
    const body = JSON.stringify({ id: 'evt_1', type: 'invoice.paid' });
    const ts = 1_764_500_000;
    const sig = signWebhook(secret, ts, body);

    expect(
      verifyWebhook({ rawBody: body, timestamp: String(ts), signature: sig, secret, nowSeconds: ts + 60 }),
    ).toBe(true);

    // Expired (> 300s)
    expect(
      verifyWebhook({ rawBody: body, timestamp: String(ts), signature: sig, secret, nowSeconds: ts + 400 }),
    ).toBe(false);

    // Tampered body
    expect(
      verifyWebhook({ rawBody: body + 'x', timestamp: String(ts), signature: sig, secret, nowSeconds: ts }),
    ).toBe(false);
  });

  it('blocks private/loopback IPs and non-HTTPS URLs when configured', async () => {
    expect(isPrivateOrRestrictedIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrRestrictedIp('10.0.0.5')).toBe(true);
    expect(isPrivateOrRestrictedIp('169.254.169.254')).toBe(true);
    expect(isPrivateOrRestrictedIp('::1')).toBe(true);
    expect(isPrivateOrRestrictedIp('93.184.216.34')).toBe(false);

    await expect(
      validateEndpointUrl('http://example.com/hooks', { allowHttp: false, blockPrivateRanges: true }),
    ).rejects.toThrow(/HTTPS/i);

    await expect(
      validateEndpointUrl('https://127.0.0.1/hooks', { allowHttp: false, blockPrivateRanges: true }),
    ).rejects.toThrow(/SSRF/i);
  });
});

describe('End-to-end core flow (with in-memory Prisma double & real HTTP receiver)', () => {
  let receiverServer: http.Server;
  let receiverUrl: string;
  let receiverStatus = 200;
  const receivedHeaders: Array<http.IncomingHttpHeaders> = [];

  beforeAll(async () => {
    receiverServer = http.createServer((req, res) => {
      receivedHeaders.push(req.headers);
      res.writeHead(receiverStatus, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
    await new Promise<void>((resolve) => receiverServer.listen(0, '127.0.0.1', () => resolve()));
    receiverUrl = `http://127.0.0.1:${(receiverServer.address() as AddressInfo).port}/hooks`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) =>
      receiverServer.close((err) => (err ? reject(err) : resolve())),
    );
  });

  it('registers, creates API key & endpoint, publishes idempotently, delivers, and replays', async () => {
    const db = createFakePrisma();
    const queued: string[] = [];
    const fakeQueue = {
      add: (_name: string, data: { deliveryId: string }) => {
        queued.push(data.deliveryId);
        return Promise.resolve({} as never);
      },
      remove: () => Promise.resolve(1),
    };

    const env = {
      NODE_ENV: 'test' as const,
      PORT: 3000,
      DATABASE_URL: 'postgresql://localhost/test',
      REDIS_URL: 'redis://localhost:6379',
      JWT_SECRET: 'test_jwt_secret_123456',
      ALLOW_HTTP_ENDPOINTS: true,
      SSRF_BLOCK_PRIVATE_RANGES: false,
      DELIVERY_TIMEOUT_MS: 2000,
      DELIVERY_MAX_ATTEMPTS: 2,
    };

    const app = createApp({ prisma: db as never, queue: fakeQueue, env });

    // 1. Register & Login
    const reg = await request(app)
      .post('/v1/auth/register')
      .send({ email: 'fresher@example.com', password: 'Password123' });
    expect(reg.status).toBe(201);

    const login = await request(app)
      .post('/v1/auth/login')
      .send({ email: 'fresher@example.com', password: 'Password123' });
    const jwt = (login.body as { accessToken: string }).accessToken;

    // 2. Create API key
    const keyRes = await request(app)
      .post('/v1/api-keys')
      .set('Authorization', `Bearer ${jwt}`)
      .send({ name: 'Backend' });
    expect(keyRes.status).toBe(201);
    const apiKey = (keyRes.body as { key: string }).key;

    // 3. Create Endpoint
    const epRes = await request(app)
      .post('/v1/endpoints')
      .set('Authorization', `Bearer ${jwt}`)
      .send({ url: receiverUrl, eventTypes: ['invoice.paid'] });
    expect(epRes.status).toBe(201);

    // 4. Publish Event (and test Idempotency-Key)
    const evt1 = await request(app)
      .post('/v1/events')
      .set('Authorization', `Bearer ${apiKey}`)
      .set('Idempotency-Key', 'order_1')
      .send({ type: 'invoice.paid', payload: { amount: 500 } });
    expect(evt1.status).toBe(202);
    expect(queued).toHaveLength(1);

    const evt2 = await request(app)
      .post('/v1/events')
      .set('Authorization', `Bearer ${apiKey}`)
      .set('Idempotency-Key', 'order_1')
      .send({ type: 'invoice.paid', payload: { amount: 500 } });
    expect(evt2.status).toBe(200);
    expect(queued).toHaveLength(1);

    // 5. Simulate failing receiver -> exhaust 2 attempts -> FAILED -> replay -> SUCCEEDED
    const deliveryId = queued[0]!;
    receiverStatus = 500;
    await expect(processDeliveryJob(deliveryId, db as never, env)).rejects.toThrow(/HTTP 500/);
    await processDeliveryJob(deliveryId, db as never, env);
    expect(db.state.deliveries[0]?.status).toBe('FAILED');

    const replayRes = await request(app)
      .post(`/v1/deliveries/${deliveryId}/replay`)
      .set('Authorization', `Bearer ${jwt}`);
    expect(replayRes.status).toBe(202);

    receiverStatus = 200;
    await processDeliveryJob(deliveryId, db as never, env);
    expect(db.state.deliveries[0]?.status).toBe('SUCCEEDED');
    expect(receivedHeaders.at(-1)?.['x-webhook-signature']).toMatch(/^v1=/);
  });
});

/** Minimal in-memory Prisma stub for fast tests without Docker. */
function createFakePrisma() {
  const state = {
    users: [] as Array<{ id: string; email: string; passwordHash: string; createdAt: Date }>,
    apiKeys: [] as Array<{
      id: string;
      userId: string;
      name: string;
      prefix: string;
      keyHash: string;
      lastUsedAt: Date | null;
      revokedAt: Date | null;
      createdAt: Date;
    }>,
    endpoints: [] as Array<{
      id: string;
      userId: string;
      url: string;
      secret: string;
      eventTypes: string[];
      status: 'ACTIVE' | 'DISABLED';
      failureCount: number;
      createdAt: Date;
    }>,
    events: [] as Array<{
      id: string;
      userId: string;
      type: string;
      payload: unknown;
      idempotencyKey: string | null;
      createdAt: Date;
    }>,
    deliveries: [] as Array<{
      id: string;
      eventId: string;
      endpointId: string;
      status: 'PENDING' | 'SUCCEEDED' | 'FAILED';
      attemptCount: number;
      lastStatusCode: number | null;
      lastError: string | null;
      createdAt: Date;
    }>,
    attempts: [] as Array<{ id: string; deliveryId: string; attemptNumber: number; success: boolean }>,
  };

  let seq = 1;
  const nextId = () => `id_${seq++}`;

  const models = {
    user: {
      findUnique: ({ where }: { where: { email: string } }) =>
        Promise.resolve(state.users.find((u) => u.email === where.email) ?? null),
      create: ({ data }: { data: { email: string; passwordHash: string } }) => {
        const u = { id: nextId(), ...data, createdAt: new Date() };
        state.users.push(u);
        return Promise.resolve(u);
      },
    },
    apiKey: {
      create: ({ data }: { data: { userId: string; name: string; prefix: string; keyHash: string } }) => {
        const k = { id: nextId(), ...data, lastUsedAt: null, revokedAt: null, createdAt: new Date() };
        state.apiKeys.push(k);
        return Promise.resolve(k);
      },
      findUnique: ({ where }: { where: { keyHash: string } }) =>
        Promise.resolve(state.apiKeys.find((k) => k.keyHash === where.keyHash) ?? null),
      update: ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
        const k = state.apiKeys.find((row) => row.id === where.id)!;
        Object.assign(k, data);
        return Promise.resolve(k);
      },
    },
    endpoint: {
      create: ({ data }: { data: { userId: string; url: string; eventTypes: string[]; secret: string } }) => {
        const ep = { id: nextId(), ...data, status: 'ACTIVE' as const, failureCount: 0, createdAt: new Date() };
        state.endpoints.push(ep);
        return Promise.resolve(ep);
      },
      findMany: ({ where }: { where: { userId: string; status?: string; eventTypes?: { hasSome: string[] } } }) =>
        Promise.resolve(
          state.endpoints.filter(
            (ep) =>
              ep.userId === where.userId &&
              (!where.status || ep.status === where.status) &&
              (!where.eventTypes || where.eventTypes.hasSome.some((t) => ep.eventTypes.includes(t))),
          ),
        ),
      update: ({
        where,
        data,
      }: {
        where: { id: string };
        data: { failureCount?: number | { increment: number }; status?: 'ACTIVE' | 'DISABLED' };
      }) => {
        const ep = state.endpoints.find((row) => row.id === where.id)!;
        if (typeof data.failureCount === 'object') ep.failureCount += data.failureCount.increment;
        else if (typeof data.failureCount === 'number') ep.failureCount = data.failureCount;
        if (data.status) ep.status = data.status;
        return Promise.resolve(ep);
      },
    },
    event: {
      findUnique: ({ where }: { where: { userId_idempotencyKey: { userId: string; idempotencyKey: string } } }) =>
        Promise.resolve(
          state.events.find(
            (e) =>
              e.userId === where.userId_idempotencyKey.userId &&
              e.idempotencyKey === where.userId_idempotencyKey.idempotencyKey,
          ) ?? null,
        ),
      create: ({ data }: { data: { userId: string; type: string; payload: unknown; idempotencyKey: string | null } }) => {
        const ev = { id: nextId(), ...data, createdAt: new Date() };
        state.events.push(ev);
        return Promise.resolve(ev);
      },
    },
    delivery: {
      create: ({ data }: { data: { eventId: string; endpointId: string; status: 'PENDING' } }) => {
        const d = {
          id: nextId(),
          ...data,
          attemptCount: 0,
          lastStatusCode: null,
          lastError: null,
          createdAt: new Date(),
        };
        state.deliveries.push(d);
        return Promise.resolve(d);
      },
      findFirst: ({ where }: { where: { id: string; event: { userId: string } } }) => {
        const d = state.deliveries.find((row) => row.id === where.id);
        if (!d) return Promise.resolve(null);
        const ev = state.events.find((e) => e.id === d.eventId);
        if (!ev || ev.userId !== where.event.userId) return Promise.resolve(null);
        const endpoint = state.endpoints.find((ep) => ep.id === d.endpointId)!;
        return Promise.resolve({ ...d, endpoint });
      },
      findUnique: ({ where }: { where: { id: string } }) => {
        const d = state.deliveries.find((row) => row.id === where.id);
        if (!d) return Promise.resolve(null);
        return Promise.resolve({
          ...d,
          event: state.events.find((e) => e.id === d.eventId)!,
          endpoint: state.endpoints.find((ep) => ep.id === d.endpointId)!,
        });
      },
      update: ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
        const d = state.deliveries.find((row) => row.id === where.id)!;
        Object.assign(d, data);
        return Promise.resolve(d);
      },
    },
    deliveryAttempt: {
      create: ({ data }: { data: { deliveryId: string; attemptNumber: number; success: boolean } }) => {
        const att = { id: nextId(), ...data };
        state.attempts.push(att);
        return Promise.resolve(att);
      },
    },
  };

  return {
    state,
    ...models,
    $queryRaw: () => Promise.resolve(1),
    $transaction: <T>(fn: (tx: typeof models) => Promise<T>) => fn(models),
  };
}
