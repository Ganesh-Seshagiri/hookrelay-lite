# HookRelay Lite

A clean, readable webhook delivery service built with **Node.js, TypeScript, Express, PostgreSQL (Prisma), and Redis (BullMQ)**.

## How It Works (In 4 Steps)

1. A developer registers, logs in (JWT), and creates an **API key** (`hr_live_...`).
2. They register a **webhook endpoint URL** (e.g. `https://customer.com/hooks`) and choose event types (`["invoice.paid"]` or `["*"]`).
3. Their backend sends an event (`POST /v1/events`). HookRelay saves the `Event` and `Delivery` rows in Postgres inside a single transaction, pushes a job to BullMQ (Redis), and immediately responds `202 Accepted`.
4. The background **Worker** (`src/worker.ts`) picks up the job, signs the payload with HMAC-SHA256, sends `POST` to the endpoint, and logs each `DeliveryAttempt`. Failed deliveries retry with exponential backoff.

## Quick Start

```powershell
npm install
Copy-Item .env.example .env
npx prisma generate
npx prisma db push
```

Run in 3 terminals (with Postgres and Redis running):

```powershell
# Terminal 1: API Server (http://localhost:3000)
npm run dev

# Terminal 2: Background Delivery Worker
npm run worker

# Terminal 3 (optional): Local Mock Receiver (http://localhost:4005/hooks)
npm run receiver
```

Run tests:

```powershell
npm test
npm run typecheck
```
