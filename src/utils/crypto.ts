import crypto from 'node:crypto';
import bcrypt from 'bcrypt';

/** Hash a plaintext password before saving to DB. */
export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, 12);
}

/** Verify a login password against the stored bcrypt hash. */
export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash);
}

/** One-way SHA-256 hash used to store API keys safely in Postgres. */
export function sha256(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

/** Generate a random prefixed key/secret like hr_live_... or whsec_... */
export function generateToken(prefix: string): string {
  return `${prefix}${crypto.randomBytes(24).toString('base64url')}`;
}

/** Sign webhook payload as v1=<hex(HMAC-SHA256(secret, "timestamp.rawBody"))>. */
export function signWebhook(secret: string, timestamp: number, rawBody: string): string {
  const signature = crypto
    .createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody}`)
    .digest('hex');
  return `v1=${signature}`;
}

/** Verify an incoming webhook signature using constant-time comparison + 5-min replay check. */
export function verifyWebhook(params: {
  rawBody: string;
  timestamp: string | undefined;
  signature: string | undefined;
  secret: string;
  nowSeconds?: number;
}): boolean {
  const { rawBody, timestamp, signature, secret } = params;
  if (!timestamp || !signature) return false;

  const ts = Number(timestamp);
  const now = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(now - ts) > 300) return false;

  const expected = signWebhook(secret, ts, rawBody);
  if (signature.length !== expected.length) return false;

  return crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));
}
