import express from 'express';
import { verifyWebhook } from './utils/crypto.js';

const app = express();

// Capture rawBody before JSON parsing so HMAC signature verification works reliably
app.use(
  express.json({
    verify: (req, _res, buf) => {
      (req as express.Request & { rawBody?: string }).rawBody = buf.toString('utf8');
    },
  }),
);

app.post('/hooks', (req, res) => {
  const rawBody = (req as express.Request & { rawBody?: string }).rawBody ?? '';
  const secret = process.env.WEBHOOK_SECRET;

  if (secret) {
    const valid = verifyWebhook({
      rawBody,
      timestamp: req.header('x-webhook-timestamp'),
      signature: req.header('x-webhook-signature'),
      secret,
    });
    if (!valid) {
      res.status(401).json({ error: 'Invalid signature' });
      return;
    }
  }

  console.log('Received webhook:', {
    id: req.header('x-webhook-id'),
    timestamp: req.header('x-webhook-timestamp'),
    body: req.body as unknown,
  });

  const status = Number(req.query.status ?? 200);
  res.status(status).json({ received: true });
});

const port = Number(process.env.RECEIVER_PORT ?? 4005);
app.listen(port, () => {
  console.log(`Mock webhook receiver listening on http://localhost:${port}/hooks`);
});
