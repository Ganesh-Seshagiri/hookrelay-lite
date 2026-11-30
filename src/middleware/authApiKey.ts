import type { NextFunction, Request, Response } from 'express';
import type { PrismaClient } from '@prisma/client';
import { sha256 } from '../utils/crypto.js';
import { AppError } from './errorHandler.js';

export function createApiKeyAuth(prisma: PrismaClient) {
  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    try {
      const header = req.header('authorization');
      if (!header?.startsWith('Bearer hr_live_')) {
        throw new AppError(401, 'Missing or invalid API key');
      }

      const rawKey = header.slice('Bearer '.length).trim();
      const apiKey = await prisma.apiKey.findUnique({
        where: { keyHash: sha256(rawKey) },
      });

      if (!apiKey || apiKey.revokedAt !== null) {
        throw new AppError(401, 'Invalid or revoked API key');
      }

      await prisma.apiKey.update({
        where: { id: apiKey.id },
        data: { lastUsedAt: new Date() },
      });

      req.userId = apiKey.userId;
      next();
    } catch (err) {
      next(err);
    }
  };
}
