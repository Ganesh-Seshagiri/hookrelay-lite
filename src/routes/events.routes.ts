import { Router, type RequestHandler } from 'express';
import type { Prisma, PrismaClient } from '@prisma/client';
import type { Queue } from 'bullmq';
import { z } from 'zod';

const publishEventSchema = z.object({
  type: z.string().min(1),
  payload: z.record(z.unknown()),
});

export function createEventsRouter(
  prisma: PrismaClient,
  queue: Pick<Queue<{ deliveryId: string }>, 'add'>,
  requireJwt: RequestHandler,
  requireApiKey: RequestHandler,
): Router {
  const router = Router();

  // POST /v1/events (authenticated by API Key)
  router.post('/', requireApiKey, async (req, res, next) => {
    try {
      const { type, payload } = publishEventSchema.parse(req.body);
      const idempotencyKey = req.header('idempotency-key')?.trim() || undefined;
      const userId = req.userId!;

      // 1. Check if this idempotency key was already processed
      if (idempotencyKey) {
        const existing = await prisma.event.findUnique({
          where: { userId_idempotencyKey: { userId, idempotencyKey } },
        });
        if (existing) {
          res.status(200).json({ ...existing, replayedIdempotency: true });
          return;
        }
      }

      // 2. Save Event + Delivery rows in ONE database transaction (durability first!)
      let createdDeliveries: { id: string }[] = [];
      let event;

      try {
        const txResult = await prisma.$transaction(async (tx) => {
          const newEvent = await tx.event.create({
            data: {
              userId,
              type,
              payload: payload as Prisma.InputJsonValue,
              idempotencyKey: idempotencyKey ?? null,
            },
          });

          const endpoints = await tx.endpoint.findMany({
            where: {
              userId,
              status: 'ACTIVE',
              eventTypes: { hasSome: [type, '*'] },
            },
            select: { id: true },
          });

          const deliveries = await Promise.all(
            endpoints.map((ep) =>
              tx.delivery.create({
                data: {
                  eventId: newEvent.id,
                  endpointId: ep.id,
                  status: 'PENDING',
                },
                select: { id: true },
              }),
            ),
          );

          return { event: newEvent, deliveries };
        });

        event = txResult.event;
        createdDeliveries = txResult.deliveries;
      } catch (err) {
        // Handle concurrent duplicate request hitting unique constraint (P2002)
        const isUniqueError =
          typeof err === 'object' && err !== null && (err as { code?: string }).code === 'P2002';

        if (idempotencyKey && isUniqueError) {
          const existing = await prisma.event.findUnique({
            where: { userId_idempotencyKey: { userId, idempotencyKey } },
          });
          if (existing) {
            res.status(200).json({ ...existing, replayedIdempotency: true });
            return;
          }
        }
        throw err;
      }

      // 3. Push one background job per delivery to BullMQ
      for (const delivery of createdDeliveries) {
        await queue.add('deliver', { deliveryId: delivery.id }, { jobId: delivery.id });
      }

      // 4. Return 202 Accepted immediately without waiting for webhook HTTP calls
      res.status(202).json({
        id: event.id,
        type: event.type,
        deliveriesCreated: createdDeliveries.length,
        createdAt: event.createdAt,
      });
    } catch (err) {
      next(err);
    }
  });

  // GET /v1/events (authenticated by JWT)
  router.get('/', requireJwt, async (req, res, next) => {
    try {
      const events = await prisma.event.findMany({
        where: { userId: req.userId! },
        orderBy: { createdAt: 'desc' },
        take: 50,
      });
      res.json({ data: events });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
