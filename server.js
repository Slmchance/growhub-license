import crypto from "node:crypto";
import cors from "cors";
import express from "express";
import pg from "pg";
import Stripe from "stripe";

const app = express();
const database = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const stripe = process.env.STRIPE_SECRET_KEY
  ? new Stripe(process.env.STRIPE_SECRET_KEY)
  : null;

app.use(cors({ origin: true }));

async function initializeDatabase() {
  await database.query(`
    CREATE TABLE IF NOT EXISTS licenses (
      key TEXT PRIMARY KEY,
      email TEXT,
      stripe_payment_id TEXT UNIQUE,
      stripe_checkout_id TEXT UNIQUE,
      installation_id TEXT,
      activated_at TIMESTAMPTZ,
      revoked_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
}

function generateLicenseKey() {
  const segment = () => crypto.randomBytes(4).toString("hex").toUpperCase();
  return `GH-${segment()}-${segment()}-${segment()}-${segment()}`;
}

app.post("/stripe/webhook", express.raw({ type: "application/json" }), async (request, response) => {
  if (!stripe || !process.env.STRIPE_WEBHOOK_SECRET) {
    return response.status(503).json({ error: "Stripe is not configured" });
  }

  let event;
  try {
    const signature = request.headers["stripe-signature"];
    event = stripe.webhooks.constructEvent(
      request.body,
      signature,
      process.env.STRIPE_WEBHOOK_SECRET
    );
  } catch (error) {
    return response.status(400).json({ error: `Invalid webhook: ${error.message}` });
  }

  if (event.type !== "checkout.session.completed") {
    return response.json({ received: true });
  }

  const session = event.data.object;
  if (session.payment_status !== "paid") {
    return response.json({ received: true });
  }

  const existing = await database.query(
    "SELECT key FROM licenses WHERE stripe_checkout_id = $1",
    [session.id]
  );
  if (existing.rowCount > 0) {
    return response.json({ received: true });
  }

  const licenseKey = generateLicenseKey();
  await database.query(
    `INSERT INTO licenses
      (key, email, stripe_payment_id, stripe_checkout_id)
     VALUES ($1, $2, $3, $4)`,
    [
      licenseKey,
      session.customer_details?.email || session.customer_email || null,
      session.payment_intent || null,
      session.id
    ]
  );

  response.json({ received: true });
});

app.use(express.json());

app.get("/health", (_request, response) => {
  response.json({ ok: true });
});

app.post("/checkout", async (request, response) => {
  if (!stripe) {
    return response.status(503).json({ error: "Stripe is not configured" });
  }

  try {
    const storeUrl = (process.env.STORE_URL || "https://slmchance.github.io/growhub-support/").replace(/\/$/, "");
    const session = await stripe.checkout.sessions.create({
      mode: "payment",
      line_items: [{
        price_data: {
          currency: "usd",
          unit_amount: 1299,
          product_data: {
            name: "GrowHub",
            description: "Full GrowHub license for one device"
          }
        },
        quantity: 1
      }],
      customer_email: typeof request.body?.email === "string" ? request.body.email : undefined,
      success_url: `${storeUrl}/?purchase=success&session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${storeUrl}/?purchase=cancelled`
    });
    response.json({ checkout_url: session.url });
  } catch (error) {
    response.status(500).json({ error: "Could not create checkout" });
  }
});

app.get("/license/by-session/:sessionId", async (request, response) => {
  const result = await database.query(
    "SELECT key FROM licenses WHERE stripe_checkout_id = $1",
    [request.params.sessionId]
  );
  if (result.rowCount === 0) {
    return response.status(202).json({ pending: true });
  }
  response.json({ license_key: result.rows[0].key });
});

app.post("/license/activate", async (request, response) => {
  const licenseKey = String(request.body?.license_key || "").trim().toUpperCase();
  const installationId = String(request.body?.installation_id || "").trim();

  if (!/^GH-[A-F0-9]{8}(?:-[A-F0-9]{8}){3}$/.test(licenseKey) || !installationId) {
    return response.status(400).json({ active: false, error: "Invalid activation request" });
  }

  const result = await database.query(
    "SELECT key, installation_id, revoked_at FROM licenses WHERE key = $1",
    [licenseKey]
  );
  if (result.rowCount === 0) {
    return response.status(404).json({ active: false, error: "License key not found" });
  }

  const license = result.rows[0];
  if (license.revoked_at) {
    return response.status(403).json({ active: false, error: "License has been revoked" });
  }
  if (license.installation_id && license.installation_id !== installationId) {
    return response.status(409).json({ active: false, error: "License is already activated on another device" });
  }

  await database.query(
    `UPDATE licenses
     SET installation_id = $1, activated_at = COALESCE(activated_at, NOW())
     WHERE key = $2`,
    [installationId, licenseKey]
  );
  response.json({ active: true });
});

app.post("/license/verify", async (request, response) => {
  const licenseKey = String(request.body?.license_key || "").trim().toUpperCase();
  const installationId = String(request.body?.installation_id || "").trim();
  const result = await database.query(
    "SELECT installation_id, revoked_at FROM licenses WHERE key = $1",
    [licenseKey]
  );
  if (result.rowCount === 0) {
    return response.status(404).json({ active: false });
  }
  const license = result.rows[0];
  const active = !license.revoked_at && license.installation_id === installationId;
  response.status(active ? 200 : 403).json({ active });
});

initializeDatabase()
  .then(() => {
    const port = Number(process.env.PORT || 10000);
    app.listen(port, () => console.log(`GrowHub license server listening on ${port}`));
  })
  .catch(error => {
    console.error("Database initialization failed", error);
    process.exit(1);
  });
