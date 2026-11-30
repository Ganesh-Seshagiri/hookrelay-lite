import type { NextFunction, Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import { AppError } from './errorHandler.js';

declare module 'express-serve-static-core' {
  interface Request {
    userId?: string;
  }
}

export function createJwtAuth(jwtSecret: string) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    const header = req.header('authorization');
    if (!header?.startsWith('Bearer ')) {
      next(new AppError(401, 'Missing Bearer token'));
      return;
    }

    const token = header.slice('Bearer '.length).trim();
    try {
      const payload = jwt.verify(token, jwtSecret) as { sub?: string };
      if (!payload.sub) {
        next(new AppError(401, 'Invalid token'));
        return;
      }
      req.userId = payload.sub;
      next();
    } catch {
      next(new AppError(401, 'Invalid or expired token'));
    }
  };
}
