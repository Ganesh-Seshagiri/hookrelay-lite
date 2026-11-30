import { Router } from 'express';
import type { PrismaClient } from '@prisma/client';
import { z } from 'zod';
import { generateToken } from '../utils/crypto.js';
import { validateEndpointUrl } from '../utils/ssrf.js';
import { AppError } from '../middleware/errorHandler.js';
import type { Env } from '../config/env.js';

const createEndpointSchema = z.object({
  url: z.string().url(),
  eventTypes: z.array(z.string().min(1)).min(1),
});

const updateEndpointSchema = z.object({
  url: z.string().url().optional(),
  eventTypes: z.array(z.string().min(1)).min(1).optional(),
  status: z.enum(['ACTIVE', 'DISABLED']).optional(),
});

export function createEndpointsRouter(
  prisma: PrismaClient,
  env: Pick<Env, 'ALLOW_HTTP_ENDPOINTS' | 'SSRF_BLOCK_PRIVATE_RANGES'>,
): Router {
  const router = Router();

  // POST /v1/endpoints
  router.post('/', async (req, res, next) => {
    try {
      const body = createEndpointSchema.parse(req.body);
      try {
        await validateEndpointUrl(body.url, {
          allowHttp: env.ALLOW_HTTP_ENDPOINTS,
          blockPrivateRanges: env.SSRF_BLOCK_PRIVATE_RANGES,
        });
      } catch (err) {
        throw new AppError(422, (err as Error).message);
      }

      const endpoint = await prisma.endpoint.create({
        data: {
          userId: req.userId!,
          url: body.url,
          eventTypes: body.eventTypes,
          secret: generateToken('whsec_'),
        },
      });

      res.status(201).json(endpoint);
    } catch (err) {
      next(err);
    }
  });

  // GET /v1/endpoints
  router.get('/', async (req, res, next) => {
    try {
      const endpoints = await prisma.endpoint.findMany({
        where: { userId: req.userId! },
        orderBy: { createdAt: 'desc' },
        select: {
          id: true,
          url: true,
          eventTypes: true,
          status: true,
          failureCount: true,
          createdAt: true,
        },
      });
      res.json({ data: endpoints });
    } catch (err) {
      next(err);
    }
  });

  // PATCH /v1/endpoints/:id
  router.patch('/:id', async (req, res, next) => {
    try {
      const body = updateEndpointSchema.parse(req.body);
      const existing = await prisma.endpoint.findFirst({
        where: { id: req.params.id, userId: req.userId! },
      });
      if (!existing) throw new AppError(404, 'Endpoint not found');

      if (body.url) {
        try {
          await validateEndpointUrl(body.url, {
            allowHttp: env.ALLOW_HTTP_ENDPOINTS,
            blockPrivateRanges: env.SSRF_BLOCK_PRIVATE_RANGES,
          });
        } catch (err) {
          throw new AppError(422, (err as Error).message);
        }
      }

      const updated = await prisma.endpoint.update({
        where: { id: existing.id },
        data: {
          ...body,
          ...(body.status === 'ACTIVE' ? { failureCount: 0 } : {}),
        },
      });

      res.json(updated);
    } catch (err) {
      next(err);
    }
  });

  // POST /v1/endpoints/:id/rotate-secret
  router.post('/:id/rotate-secret', async (req, res, next) => {
    try {
      const existing = await prisma.endpoint.findFirst({
        where: { id: req.params.id, userId: req.userId! },
      });
      if (!existing) throw new AppError(404, 'Endpoint not found');

      const newSecret = generateToken('whsec_');
      await prisma.endpoint.update({
        where: { id: existing.id },
        data: { secret: newSecret },
      });

      res.json({ secret: newSecret });
    } catch (err) {
      next(err);
    }
  });

  // DELETE /v1/endpoints/:id
  router.delete('/:id', async (req, res, next) => {
    try {
      const existing = await prisma.endpoint.findFirst({
        where: { id: req.params.id, userId: req.userId! },
      });
      if (!existing) throw new AppError(404, 'Endpoint not found');

      await prisma.endpoint.delete({ where: { id: existing.id } });
      res.status(204).send();
    } catch (err) {
      next(err);
    }
  });

  return router;
}
