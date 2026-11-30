import { Router } from 'express';
import type { PrismaClient } from '@prisma/client';
import type { Queue } from 'bullmq';
import { AppError } from '../middleware/errorHandler.js';

export function createDeliveriesRouter(
  prisma: PrismaClient,
  queue: Pick<Queue<{ deliveryId: string }>, 'add' | 'remove'>,
): Router {
  const router = Router();

  // GET /v1/deliveries?status=FAILED
  router.get('/', async (req, res, next) => {
    try {
      const status = req.query.status as 'PENDING' | 'SUCCEEDED' | 'FAILED' | undefined;
      const deliveries = await prisma.delivery.findMany({
        where: {
          event: { userId: req.userId! },
          ...(status ? { status } : {}),
        },
        orderBy: { createdAt: 'desc' },
        take: 50,
      });
      res.json({ data: deliveries });
    } catch (err) {
      next(err);
    }
  });

  // GET /v1/deliveries/:id (includes attempt logs)
  router.get('/:id', async (req, res, next) => {
    try {
      const delivery = await prisma.delivery.findFirst({
        where: { id: req.params.id, event: { userId: req.userId! } },
        include: {
          attempts: { orderBy: { attemptNumber: 'asc' } },
        },
      });
      if (!delivery) throw new AppError(404, 'Delivery not found');
      res.json(delivery);
    } catch (err) {
      next(err);
    }
  });

  // POST /v1/deliveries/:id/replay
  router.post('/:id/replay', async (req, res, next) => {
    try {
      const delivery = await prisma.delivery.findFirst({
        where: { id: req.params.id, event: { userId: req.userId! } },
        include: { endpoint: true },
      });
      if (!delivery) throw new AppError(404, 'Delivery not found');
      if (delivery.endpoint.status === 'DISABLED') {
        throw new AppError(409, 'Cannot replay delivery for a disabled endpoint');
      }

      await prisma.delivery.update({
        where: { id: delivery.id },
        data: { status: 'PENDING', attemptCount: 0, lastError: null },
      });

      // Remove old BullMQ job if present, then re-enqueue
      await queue.remove(delivery.id).catch(() => undefined);
      await queue.add('deliver', { deliveryId: delivery.id }, { jobId: delivery.id });

      res.status(202).json({ id: delivery.id, status: 'PENDING' });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
