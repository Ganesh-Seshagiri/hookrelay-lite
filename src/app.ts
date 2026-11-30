import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import type { PrismaClient } from '@prisma/client';
import type { Queue } from 'bullmq';
import type { Env } from './config/env.js';
import { createJwtAuth } from './middleware/authJwt.js';
import { createApiKeyAuth } from './middleware/authApiKey.js';
import { errorHandler } from './middleware/errorHandler.js';
import { createAuthRouter } from './routes/auth.routes.js';
import { createApiKeysRouter } from './routes/apiKeys.routes.js';
import { createEndpointsRouter } from './routes/endpoints.routes.js';
import { createEventsRouter } from './routes/events.routes.js';
import { createDeliveriesRouter } from './routes/deliveries.routes.js';

export function createApp(deps: {
  prisma: PrismaClient;
  queue: Pick<Queue<{ deliveryId: string }>, 'add' | 'remove'>;
  env: Env;
}) {
  const { prisma, queue, env } = deps;
  const app = express();

  app.use(helmet());
  app.use(cors());
  app.use(express.json({ limit: '256kb' }));

  app.get('/health', async (_req, res) => {
    try {
      await prisma.$queryRaw`SELECT 1`;
      res.json({ status: 'ok' });
    } catch {
      res.status(503).json({ status: 'error' });
    }
  });

  const requireJwt = createJwtAuth(env.JWT_SECRET);
  const requireApiKey = createApiKeyAuth(prisma);

  app.use('/v1/auth', createAuthRouter(prisma, env.JWT_SECRET));
  app.use('/v1/api-keys', requireJwt, createApiKeysRouter(prisma));
  app.use('/v1/endpoints', requireJwt, createEndpointsRouter(prisma, env));
  app.use('/v1/events', createEventsRouter(prisma, queue, requireJwt, requireApiKey));
  app.use('/v1/deliveries', requireJwt, createDeliveriesRouter(prisma, queue));

  app.use(errorHandler);
  return app;
}
