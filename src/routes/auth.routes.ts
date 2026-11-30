import { Router } from 'express';
import type { PrismaClient } from '@prisma/client';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { hashPassword, verifyPassword } from '../utils/crypto.js';
import { AppError } from '../middleware/errorHandler.js';

const registerSchema = z.object({
  email: z.string().trim().toLowerCase().email(),
  password: z.string().min(8, 'Password must be at least 8 characters'),
});

const loginSchema = z.object({
  email: z.string().trim().toLowerCase().email(),
  password: z.string().min(1),
});

export function createAuthRouter(prisma: PrismaClient, jwtSecret: string): Router {
  const router = Router();

  // POST /v1/auth/register
  router.post('/register', async (req, res, next) => {
    try {
      const { email, password } = registerSchema.parse(req.body);

      const existing = await prisma.user.findUnique({ where: { email } });
      if (existing) {
        throw new AppError(409, 'Email is already registered');
      }

      const user = await prisma.user.create({
        data: {
          email,
          passwordHash: await hashPassword(password),
        },
        select: { id: true, email: true, createdAt: true },
      });

      res.status(201).json(user);
    } catch (err) {
      next(err);
    }
  });

  // POST /v1/auth/login
  router.post('/login', async (req, res, next) => {
    try {
      const { email, password } = loginSchema.parse(req.body);

      const user = await prisma.user.findUnique({ where: { email } });
      if (!user || !(await verifyPassword(password, user.passwordHash))) {
        throw new AppError(401, 'Invalid email or password');
      }

      const accessToken = jwt.sign({ email: user.email }, jwtSecret, {
        subject: user.id,
        expiresIn: '1h',
      });

      res.json({ accessToken });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
