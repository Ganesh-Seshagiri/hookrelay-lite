import { Router } from 'express';
import type { PrismaClient } from '@prisma/client';
import { z } from 'zod';
import { generateToken, sha256 } from '../utils/crypto.js';
import { AppError } from '../middleware/errorHandler.js';

const createKeySchema = z.object({
  name: z.string().trim().min(1).max(100),
});

export function createApiKeysRouter(prisma: PrismaClient): Router {
  const router = Router();

  // POST /v1/api-keys — full key is returned only once!
  router.post('/', async (req, res, next) => {
    try {
      const { name } = createKeySchema.parse(req.body);
      const rawKey = generateToken('hr_live_');

      const record = await prisma.apiKey.create({
        data: {
          userId: req.userId!,
          name,
          prefix: rawKey.slice(0, 12),
          keyHash: sha256(rawKey),
        },
      });

      res.status(201).json({
        id: record.id,
        name: record.name,
        prefix: record.prefix,
        key: rawKey,
        createdAt: record.createdAt,
      });
    } catch (err) {
      next(err);
    }
  });

  // GET /v1/api-keys
  router.get('/', async (req, res, next) => {
    try {
      const keys = await prisma.apiKey.findMany({
        where: { userId: req.userId! },
        orderBy: { createdAt: 'desc' },
        select: {
          id: true,
          name: true,
          prefix: true,
          lastUsedAt: true,
          revokedAt: true,
          createdAt: true,
        },
      });
      res.json({ data: keys });
    } catch (err) {
      next(err);
    }
  });

  // DELETE /v1/api-keys/:id — revokes immediately
  router.delete('/:id', async (req, res, next) => {
    try {
      const key = await prisma.apiKey.findFirst({
        where: { id: req.params.id, userId: req.userId! },
      });
      if (!key) throw new AppError(404, 'API key not found');

      await prisma.apiKey.update({
        where: { id: key.id },
        data: { revokedAt: new Date() },
      });

      res.status(204).send();
    } catch (err) {
      next(err);
    }
  });

  return router;
}
