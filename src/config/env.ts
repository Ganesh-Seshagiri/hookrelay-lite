import 'dotenv/config';
import { z } from 'zod';

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().default(3000),
  DATABASE_URL: z.string().min(1, 'DATABASE_URL is required'),
  REDIS_URL: z.string().min(1, 'REDIS_URL is required'),
  JWT_SECRET: z.string().min(16, 'JWT_SECRET must be at least 16 characters'),
  ALLOW_HTTP_ENDPOINTS: z
    .string()
    .default('false')
    .transform((v) => v === 'true'),
  SSRF_BLOCK_PRIVATE_RANGES: z
    .string()
    .default('true')
    .transform((v) => v !== 'false'),
  DELIVERY_TIMEOUT_MS: z.coerce.number().default(10000),
  DELIVERY_MAX_ATTEMPTS: z.coerce.number().default(5),
});

export type Env = z.infer<typeof envSchema>;

export function loadEnv(): Env {
  return envSchema.parse(process.env);
}
