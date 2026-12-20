const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 10000;
const JWT_SECRET = process.env.JWT_SECRET;
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || "https://fgene290.github.io";

if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required.");
if (!JWT_SECRET || JWT_SECRET.length < 32) throw new Error("Set a random JWT_SECRET of at least 32 characters.");

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false
});

app.set("trust proxy", 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(cors({
  origin: [FRONTEND_ORIGIN, "http://localhost:3000", "http://127.0.0.1:5500"],
  credentials: true
}));
app.use(express.json({ limit: "5mb", verify: (req, _res, buf) => { req.rawBody = Buffer.from(buf); } }));
app.use(cookieParser());

const COOKIE_NAME = "skillconnect_session";
const cookieOptions = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "none",
  path: "/",
  maxAge: 7 * 24 * 60 * 60 * 1000
};

function makeToken(user) {
  return jwt.sign({ sub: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: "7d" });
}

function requireAuth(req, res, next) {
  const authorization = String(req.headers.authorization || "");
  const bearer = authorization.match(/^Bearer\s+(.+)$/i);
  const token = bearer ? bearer[1] : req.cookies[COOKIE_NAME];
  if (!token) return res.status(401).json({ error: "Please sign in." });
  try {
    req.auth = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.clearCookie(COOKIE_NAME, cookieOptions);
    return res.status(401).json({ error: "Your session has expired. Please sign in again." });
  }
}

app.get("/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "ok", service: "SkillConnect API", database: "connected" });
  } catch {
    res.status(503).json({ status: "error", database: "unavailable" });
  }
});

app.post("/api/auth/register", async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const fullName = String(req.body.fullName || "").trim();
  const country = String(req.body.country || "").trim();
  const accountType = req.body.accountType === "provider" ? "provider" : "client";
  if (!/^\S+@\S+\.\S+$/.test(email) || password.length < 10) {
    return res.status(400).json({ error: "Enter a valid email and a password of at least 10 characters." });
  }
  if (fullName.length < 2 || fullName.length > 100 || country.length < 2 || country.length > 80) {
    return res.status(400).json({ error: "Enter a valid full name and country." });
  }
  try {
    const passwordHash = await bcrypt.hash(password, 12);
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const created = await client.query(
        "INSERT INTO users(email,password_hash) VALUES($1,$2) RETURNING id,email,role",
        [email, passwordHash]
      );
      const user = created.rows[0];
      await client.query(
        "INSERT INTO profiles(id,full_name,country,account_type) VALUES($1,$2,$3,$4)",
        [user.id, fullName, country, accountType]
      );
      await client.query("COMMIT");
      res.cookie(COOKIE_NAME, makeToken(user), cookieOptions);
      res.status(201).json({ user: { id: user.id, email: user.email, role: user.role }, profile: { full_name: fullName, country, account_type: accountType }, token: makeToken(user) });
    } catch (error) {
      await client.query("ROLLBACK");
      if (error.code === "23505") return res.status(409).json({ error: "An account with this email already exists." });
      throw error;
    } finally {
      client.release();
    }
  } catch (error) {
    console.error("Registration error:", error);
    res.status(500).json({ error: "Unable to create account right now." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  try {
    const result = await pool.query("SELECT id,email,password_hash,role FROM users WHERE email=$1", [email]);
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: "Email or password is incorrect." });
    }
    res.cookie(COOKIE_NAME, makeToken(user), cookieOptions);
    res.json({ user: { id: user.id, email: user.email, role: user.role }, token: makeToken(user) });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ error: "Unable to sign in right now." });
  }
});

app.post("/api/auth/logout", (_req, res) => {
  // Expire the session using the same cross-site cookie attributes used at login.
  res.cookie(COOKIE_NAME, "", {
    ...cookieOptions,
    maxAge: 0,
    expires: new Date(0)
  });
  res.set("Cache-Control", "no-store");
  res.json({ success: true });
});

app.get("/api/auth/me", requireAuth, async (req, res) => {
  const result = await pool.query(
    "SELECT u.id,u.email,u.role,p.full_name,p.country,p.skills,p.bio,p.account_type,p.portfolio_url,CASE WHEN p.avatar_data IS NOT NULL THEN '/api/media/avatar/'||p.id::text ELSE p.avatar_url END AS avatar_url FROM users u LEFT JOIN profiles p ON p.id=u.id WHERE u.id=$1",
    [req.auth.sub]
  );
  if (!result.rows[0]) return res.status(404).json({ error: "Account not found." });
  res.json({ user: result.rows[0] });
});

app.get("/api/profile", requireAuth, async (req, res) => {
  const result = await pool.query("SELECT id,full_name,country,skills,bio,account_type,portfolio_url,CASE WHEN avatar_data IS NOT NULL THEN '/api/media/avatar/'||id::text ELSE avatar_url END AS avatar_url,updated_at FROM profiles WHERE id=$1", [req.auth.sub]);
  res.json({ profile: result.rows[0] || null });
});

const allowedImageTypes = new Set(["image/jpeg","image/png","image/webp","image/gif"]);
function decodeImage(dataUrl) {
  const match = String(dataUrl || "").match(/^data:(image\/(?:jpeg|png|webp|gif));base64,([A-Za-z0-9+/]+={0,2})$/);
  if (!match || !allowedImageTypes.has(match[1])) return null;
  const buffer = Buffer.from(match[2], "base64");
  if (!buffer.length || buffer.length > 2 * 1024 * 1024) return null;
  return { buffer, mime: match[1] };
}

app.post("/api/profile/avatar", requireAuth, async (req, res) => {
  const image = decodeImage(req.body.image);
  if (!image) return res.status(400).json({ error: "Choose a JPG, PNG, WEBP or GIF image no larger than 2 MB." });
  await pool.query("UPDATE profiles SET avatar_data=$1,avatar_mime=$2,avatar_url=NULL,updated_at=now() WHERE id=$3", [image.buffer,image.mime,req.auth.sub]);
  res.json({ avatar_url: "/api/media/avatar/" + req.auth.sub });
});

app.get("/api/media/avatar/:id", async (req, res) => {
  const result = await pool.query("SELECT avatar_data,avatar_mime FROM profiles WHERE id=$1", [req.params.id]);
  const row = result.rows[0];
  if (!row || !row.avatar_data) return res.sendStatus(404);
  res.set("Content-Type", row.avatar_mime || "application/octet-stream");
  res.set("Cache-Control", "public, max-age=300");
  res.send(row.avatar_data);
});

app.get("/api/media/portfolio/:id", async (req, res) => {
  const result = await pool.query("SELECT image_data,image_mime FROM portfolio_items WHERE id=$1", [req.params.id]);
  const row = result.rows[0];
  if (!row || !row.image_data) return res.sendStatus(404);
  res.set("Content-Type", row.image_mime || "application/octet-stream");
  res.set("Cache-Control", "public, max-age=300");
  res.send(row.image_data);
});

app.put("/api/profile", requireAuth, async (req, res) => {
  const fullName = String(req.body.full_name || "").trim().slice(0, 120);
  const country = String(req.body.country || "").trim().slice(0, 100);
  const skills = Array.isArray(req.body.skills) ? req.body.skills.map(v => String(v).trim()).filter(Boolean).slice(0, 30) : [];
  const bio = String(req.body.bio || "").trim().slice(0, 2000);
  const accountType = req.body.account_type === "provider" ? "provider" : "client";
  const portfolio = req.body.portfolio_url ? String(req.body.portfolio_url).trim().slice(0, 500) : null;
  const avatar = req.body.avatar_url ? String(req.body.avatar_url).trim().slice(0, 500) : null;
  const result = await pool.query(
    "UPDATE profiles SET full_name=$1,country=$2,skills=$3,bio=$4,account_type=$5,portfolio_url=$6,avatar_url=$7,updated_at=now() WHERE id=$8 RETURNING *",
    [fullName,country,skills,bio,accountType,portfolio,avatar,req.auth.sub]
  );
  res.json({ profile: result.rows[0] });
});

app.get("/api/providers", async (_req, res) => {
  const result = await pool.query(
    "SELECT p.id AS user_id,p.full_name,p.country,p.skills,p.bio,p.portfolio_url,CASE WHEN p.avatar_data IS NOT NULL THEN '/api/media/avatar/'||p.id::text ELSE p.avatar_url END AS avatar_url FROM profiles p WHERE p.account_type='provider' AND (trim(p.full_name) <> '' OR cardinality(p.skills) > 0 OR trim(p.bio) <> '') ORDER BY p.updated_at DESC LIMIT 24"
  );
  res.json({ providers: result.rows });
});

app.get("/api/providers/:id", async (req, res) => {
  const result = await pool.query(
    "SELECT p.id AS user_id,p.full_name,p.country,p.skills,p.bio,p.portfolio_url,CASE WHEN p.avatar_data IS NOT NULL THEN '/api/media/avatar/'||p.id::text ELSE p.avatar_url END AS avatar_url,p.account_type FROM profiles p WHERE p.id=$1 AND p.account_type='provider'",
    [req.params.id]
  );
  if (!result.rows[0]) return res.status(404).json({ error: "Provider profile not found." });
  const projects = await pool.query(
    "SELECT id,title,description,CASE WHEN image_data IS NOT NULL THEN '/api/media/portfolio/'||id::text ELSE image_url END AS image_url,project_url,created_at FROM portfolio_items WHERE user_id=$1 ORDER BY created_at DESC",
    [req.params.id]
  );
  res.json({ profile: result.rows[0], portfolio: projects.rows });
});

app.get("/api/profile/portfolio", requireAuth, async (req, res) => {
  const result = await pool.query(
    "SELECT id,title,description,CASE WHEN image_data IS NOT NULL THEN '/api/media/portfolio/'||id::text ELSE image_url END AS image_url,project_url,created_at FROM portfolio_items WHERE user_id=$1 ORDER BY created_at DESC",
    [req.auth.sub]
  );
  res.json({ portfolio: result.rows });
});

app.post("/api/profile/portfolio", requireAuth, async (req, res) => {
  const title = String(req.body.title || "").trim().slice(0,120);
  const description = String(req.body.description || "").trim().slice(0,1200);
  const imageUrl = req.body.image_url ? String(req.body.image_url).trim().slice(0,1000) : null;
  const image = req.body.image ? decodeImage(req.body.image) : null;
  const projectUrl = req.body.project_url ? String(req.body.project_url).trim().slice(0,1000) : null;
  const validUrl = value => !value || /^https:\/\//i.test(value);
  if (title.length < 2 || !validUrl(imageUrl) || !validUrl(projectUrl) || (req.body.image && !image)) {
    return res.status(400).json({ error: "Enter a project title, use secure https project links and choose an image no larger than 2 MB." });
  }
  const result = await pool.query(
    "INSERT INTO portfolio_items(user_id,title,description,image_url,image_data,image_mime,project_url) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,title,description,project_url,created_at",
    [req.auth.sub,title,description,image ? null : imageUrl,image ? image.buffer : null,image ? image.mime : null,projectUrl]
  );
  res.status(201).json({ project: result.rows[0] });
});

app.delete("/api/profile/portfolio/:id", requireAuth, async (req, res) => {
  const result = await pool.query(
    "DELETE FROM portfolio_items WHERE id=$1 AND user_id=$2 RETURNING id",
    [req.params.id,req.auth.sub]
  );
  if (!result.rows[0]) return res.status(404).json({ error: "Portfolio project not found." });
  res.json({ success: true });
});

app.get("/api/services", async (_req, res) => {
  const result = await pool.query(
    "SELECT s.id,s.provider_id,s.title,s.category,s.description,s.price,s.currency,s.delivery_days,p.full_name AS provider_name,p.country AS provider_country FROM services s LEFT JOIN profiles p ON p.id=s.provider_id WHERE s.is_active=true ORDER BY s.created_at DESC LIMIT 100"
  );
  res.json({ services: result.rows });
});

app.post("/api/services", requireAuth, async (req, res) => {
  const title = String(req.body.title || "").trim();
  const category = String(req.body.category || "").trim();
  const description = String(req.body.description || "").trim().slice(0, 4000);
  const price = Number(req.body.price);
  const currency = String(req.body.currency || "USD").toUpperCase();
  const deliveryDays = Number(req.body.delivery_days || 7);
  if (title.length < 3 || title.length > 120 || !category || !Number.isFinite(price) || price < 0 || !Number.isInteger(deliveryDays) || deliveryDays < 1 || deliveryDays > 365) {
    return res.status(400).json({ error: "Check the service title, category, price and delivery time." });
  }
  const profile = await pool.query("SELECT account_type FROM profiles WHERE id=$1", [req.auth.sub]);
  if (profile.rows[0]?.account_type !== "provider") return res.status(403).json({ error: "Set your account type to Service Provider before publishing." });
  const result = await pool.query(
    "INSERT INTO services(provider_id,title,category,description,price,currency,delivery_days) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *",
    [req.auth.sub,title,category,description,price,currency,deliveryDays]
  );
  res.status(201).json({ service: result.rows[0] });
});

app.get("/api/my/services", requireAuth, async (req, res) => {
  const result = await pool.query("SELECT * FROM services WHERE provider_id=$1 ORDER BY created_at DESC", [req.auth.sub]);
  res.json({ services: result.rows });
});


app.get("/api/orders", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT o.*, cp.full_name AS client_name, pp.full_name AS provider_name, EXISTS(SELECT 1 FROM reviews r WHERE r.order_id=o.id) AS reviewed
       FROM orders o
       LEFT JOIN profiles cp ON cp.id=o.client_id
       LEFT JOIN profiles pp ON pp.id=o.provider_id
       WHERE o.client_id=$1 OR o.provider_id=$1
       ORDER BY o.created_at DESC LIMIT 100`,
      [req.auth.sub]
    );
    res.json({ orders: result.rows });
  } catch (error) {
    console.error("Load orders error:", error);
    res.status(500).json({ error: "Unable to load orders." });
  }
});

app.post("/api/orders", requireAuth, async (req, res) => {
  const serviceId = String(req.body.service_id || "");
  const requirements = String(req.body.requirements || "").trim().slice(0, 4000);
  if (!/^[0-9a-f-]{36}$/i.test(serviceId)) return res.status(400).json({ error: "Choose a valid service." });
  try {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const found = await client.query(
        "SELECT id,provider_id,title,price,currency FROM services WHERE id=$1 AND is_active=true",
        [serviceId]
      );
      if (!found.rows[0]) {
        await client.query("ROLLBACK");
        return res.status(404).json({ error: "That service is no longer available." });
      }
      const service = found.rows[0];
      if (service.provider_id === req.auth.sub) {
        await client.query("ROLLBACK");
        return res.status(400).json({ error: "You cannot order your own service." });
      }
      const created = await client.query(
        "INSERT INTO orders(service_id,client_id,provider_id,service_title,requirements,amount,currency) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *",
        [service.id,req.auth.sub,service.provider_id,service.title,requirements,service.price,service.currency]
      );
      await client.query(
        "INSERT INTO order_events(order_id,actor_id,status,note) VALUES($1,$2,'pending','Order placed')",
        [created.rows[0].id,req.auth.sub]
      );
      await client.query("INSERT INTO notifications(user_id,title,body,link) VALUES($1,$2,$3,$4)",[service.provider_id,"New service order","A client has requested "+service.title+".","dashboard.html#orders"]);
      await client.query("COMMIT");
      res.status(201).json({ order: created.rows[0] });
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  } catch (error) {
    console.error("Create order error:", error);
    res.status(500).json({ error: "Unable to place this order." });
  }
});


function amountInSubunits(amount) {
  const value = String(amount);
  if (!/^\d+(\.\d{1,2})?$/.test(value)) throw new Error("Invalid payment amount.");
  const parts = value.split(".");
  return Number(parts[0]) * 100 + Number(((parts[1] || "") + "00").slice(0, 2));
}
const PAYSTACK_CURRENCIES = new Set(["GHS", "NGN", "USD", "KES", "ZAR"]);

app.post("/api/payments/initialize", requireAuth, async (req, res) => {
  const orderId = String(req.body.order_id || "");
  const requestedChannel = String(req.body.channel || "all").toLowerCase();
  const channelOptions = { card: ["card"], mobile_money: ["mobile_money"], all: ["card", "mobile_money", "bank", "bank_transfer", "ussd"] };
  if (!channelOptions[requestedChannel]) return res.status(400).json({ error: "Choose a supported payment method." });
  if (!/^[0-9a-f-]{36}$/i.test(orderId)) return res.status(400).json({ error: "Choose a valid order." });
  if (!process.env.PAYSTACK_SECRET_KEY) return res.status(503).json({ error: "Paystack is not configured yet." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const found = await client.query(
      "SELECT o.*,u.email FROM orders o JOIN users u ON u.id=o.client_id WHERE o.id=$1 AND o.client_id=$2 FOR UPDATE OF o",
      [orderId, req.auth.sub]
    );
    const order = found.rows[0];
    if (!order) { await client.query("ROLLBACK"); return res.status(404).json({ error: "Order not found for this account." }); }
    if (order.status === "cancelled" || order.status === "completed") {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "This order is no longer eligible for payment." });
    }
    const currency = String(order.currency || "").toUpperCase();
    if (!PAYSTACK_CURRENCIES.has(currency)) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "Paystack does not support " + currency + " for this checkout. Set the service price in GHS, NGN, USD, KES or ZAR." });
    }
    const amount = amountInSubunits(order.amount);
    if (!Number.isSafeInteger(amount) || amount <= 0) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "This order has an invalid payment amount." });
    }
    const prior = await client.query("SELECT status FROM payments WHERE order_id=$1", [orderId]);
    if (prior.rows[0] && prior.rows[0].status === "paid") {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "This order has already been paid." });
    }
    const reference = "SC-" + crypto.randomBytes(16).toString("hex");
    const response = await fetch("https://api.paystack.co/transaction/initialize", {
      method: "POST",
      headers: { Authorization: "Bearer " + process.env.PAYSTACK_SECRET_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({
        email: order.email, amount, currency, reference,
        callback_url: "https://fgene290.github.io/skillconnect-global/dashboard.html",
        metadata: { order_id: order.id, platform: "SkillConnect" },
        channels: channelOptions[requestedChannel]
      })
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok || !result.status || !result.data || !result.data.authorization_url) {
      await client.query("ROLLBACK");
      console.error("Paystack initialize error:", result);
      return res.status(502).json({ error: result.message || "Paystack could not start checkout. Check your test integration settings." });
    }
    await client.query(
      "INSERT INTO payments(order_id,payer_id,provider_id,amount,currency,status,gateway,gateway_reference,checkout_url) VALUES($1,$2,$3,$4,$5,'processing','paystack',$6,$7) ON CONFLICT(order_id) DO UPDATE SET payer_id=EXCLUDED.payer_id,provider_id=EXCLUDED.provider_id,amount=EXCLUDED.amount,currency=EXCLUDED.currency,status='processing',gateway='paystack',gateway_reference=EXCLUDED.gateway_reference,checkout_url=EXCLUDED.checkout_url,updated_at=now()",
      [order.id, order.client_id, order.provider_id, order.amount, currency, reference, result.data.authorization_url]
    );
    await client.query("COMMIT");
    res.json({ authorization_url: result.data.authorization_url, reference });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Paystack initialize error:", error);
    res.status(500).json({ error: "Unable to start payment. Please try again." });
  } finally { client.release(); }
});

app.post("/api/payments/verify", requireAuth, async (req, res) => {
  const reference = String(req.body.reference || "");
  if (!/^[A-Za-z0-9.=\\-]{5,100}$/.test(reference)) return res.status(400).json({ error: "Invalid payment reference." });
  try {
    const found = await pool.query("SELECT * FROM payments WHERE gateway='paystack' AND gateway_reference=$1 AND payer_id=$2", [reference, req.auth.sub]);
    const payment = found.rows[0];
    if (!payment) return res.status(404).json({ error: "Payment record not found." });
    if (payment.status === "paid") return res.json({ success: true, status: "paid", message: "Payment already confirmed." });
    const response = await fetch("https://api.paystack.co/transaction/verify/" + encodeURIComponent(reference), {
      headers: { Authorization: "Bearer " + process.env.PAYSTACK_SECRET_KEY }
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok || !result.status || !result.data) return res.status(502).json({ error: "Could not verify this payment with Paystack yet." });
    const transaction = result.data;
    const expectedAmount = amountInSubunits(payment.amount);
    if (transaction.reference !== reference || String(transaction.currency).toUpperCase() !== String(payment.currency).toUpperCase() || Number(transaction.amount) !== expectedAmount) {
      console.error("Paystack verification mismatch:", reference);
      return res.status(409).json({ error: "Payment details did not match the order. Please contact support." });
    }
    if (transaction.status !== "success") return res.status(409).json({ error: "Payment is not confirmed yet. Current status: " + String(transaction.status || "pending") + "." });
    await pool.query("UPDATE payments SET status='paid',updated_at=now() WHERE id=$1 AND status<>'paid'", [payment.id]);
    res.json({ success: true, status: "paid", message: "Payment confirmed successfully." });
  } catch (error) {
    console.error("Paystack verification error:", error);
    res.status(500).json({ error: "Unable to verify payment right now." });
  }
});

app.get("/api/payments", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT p.id,p.order_id,p.payer_id,p.provider_id,p.amount,p.currency,p.status,p.gateway,p.gateway_reference,p.created_at,p.updated_at,
              o.service_title,o.created_at AS order_created_at,
              cp.full_name AS payer_name,cu.email AS payer_email,
              pp.full_name AS provider_name,pu.email AS provider_email
       FROM payments p
       JOIN orders o ON o.id=p.order_id
       JOIN users cu ON cu.id=p.payer_id
       JOIN users pu ON pu.id=p.provider_id
       LEFT JOIN profiles cp ON cp.id=p.payer_id
       LEFT JOIN profiles pp ON pp.id=p.provider_id
       WHERE p.payer_id=$1 OR p.provider_id=$1
       ORDER BY p.created_at DESC LIMIT 100`,
      [req.auth.sub]
    );
    res.json({ payments: result.rows });
  } catch (error) {
    console.error("Load payments error:", error);
    res.status(500).json({ error: "Unable to load payment records." });
  }
});

app.post("/api/payments/paystack-webhook", async (req, res) => {
  const secret = process.env.PAYSTACK_SECRET_KEY;
  const signature = String(req.headers["x-paystack-signature"] || "");
  if (!secret || !req.rawBody || !/^[0-9a-f]{128}$/i.test(signature)) return res.sendStatus(401);
  const expected = crypto.createHmac("sha512", secret).update(req.rawBody).digest();
  const supplied = Buffer.from(signature, "hex");
  if (expected.length !== supplied.length || !crypto.timingSafeEqual(expected, supplied)) return res.sendStatus(401);
  const event = req.body || {};
  if (event.event === "charge.success" && event.data && event.data.reference) {
    try {
      const reference = String(event.data.reference);
      const found = await pool.query("SELECT * FROM payments WHERE gateway='paystack' AND gateway_reference=$1", [reference]);
      const payment = found.rows[0];
      if (payment && Number(event.data.amount) === amountInSubunits(payment.amount) && String(event.data.currency).toUpperCase() === String(payment.currency).toUpperCase()) {
        const verifyResponse = await fetch("https://api.paystack.co/transaction/verify/" + encodeURIComponent(reference), { headers: { Authorization: "Bearer " + secret } });
        const verified = await verifyResponse.json().catch(() => ({}));
        if (verifyResponse.ok && verified.status && verified.data && verified.data.status === "success" && Number(verified.data.amount) === amountInSubunits(payment.amount) && String(verified.data.currency).toUpperCase() === String(payment.currency).toUpperCase()) {
          await pool.query("UPDATE payments SET status='paid',updated_at=now() WHERE id=$1 AND status<>'paid'", [payment.id]);
        }
      }
    } catch (error) {
      console.error("Paystack webhook processing error:", error);
      return res.sendStatus(500);
    }
  }
  res.sendStatus(200);
});

// Work delivery and revision workflow.
app.get("/api/orders/:id/deliveries", requireAuth, async (req,res) => {
  const order=await pool.query("SELECT id,client_id,provider_id FROM orders WHERE id=$1 AND (client_id=$2 OR provider_id=$2)",[req.params.id,req.auth.sub]);
  if(!order.rows[0])return res.status(404).json({error:"Order not found."});
  const result=await pool.query("SELECT d.id,d.order_id,d.provider_id,d.message,d.delivery_url,d.status,d.created_at,d.updated_at,p.full_name AS provider_name FROM order_deliveries d LEFT JOIN profiles p ON p.id=d.provider_id WHERE d.order_id=$1 ORDER BY d.created_at DESC",[req.params.id]);
  res.json({deliveries:result.rows});
});
app.post("/api/orders/:id/deliveries", requireAuth, async (req,res) => {
  const message=String(req.body.message||"").trim();
  const deliveryUrl=String(req.body.delivery_url||"").trim();
  if(message.length<10||message.length>4000)return res.status(400).json({error:"Delivery notes must be between 10 and 4,000 characters."});
  if(deliveryUrl && (!/^https:\/\//i.test(deliveryUrl)||deliveryUrl.length>1500))return res.status(400).json({error:"Provide a valid HTTPS link to your delivered work."});
  const db=await pool.connect();
  try{
    await db.query("BEGIN");
    const found=await db.query("SELECT * FROM orders WHERE id=$1 FOR UPDATE",[req.params.id]);
    const order=found.rows[0];
    if(!order||order.provider_id!==req.auth.sub){await db.query("ROLLBACK");return res.status(404).json({error:"Provider order not found."});}
    if(order.status!=="in_progress"){await db.query("ROLLBACK");return res.status(400).json({error:"You can submit delivery only while the order is in progress."});}
    const latest=await db.query("SELECT status FROM order_deliveries WHERE order_id=$1 ORDER BY created_at DESC LIMIT 1",[order.id]);
    if(latest.rows[0]?.status==="submitted"){await db.query("ROLLBACK");return res.status(409).json({error:"The client must review the current delivery before another submission."});}
    const saved=await db.query("INSERT INTO order_deliveries(order_id,provider_id,message,delivery_url) VALUES($1,$2,$3,$4) RETURNING *",[order.id,req.auth.sub,message,deliveryUrl]);
    await createNotification(db,order.client_id,"Work delivered","Your provider submitted work for "+order.service_title+". Please review it.","dashboard.html#orders");
    await db.query("COMMIT");
    res.status(201).json({delivery:saved.rows[0]});
  }catch(error){await db.query("ROLLBACK");console.error("Submit delivery error:",error);res.status(500).json({error:"Unable to submit delivery."});}
  finally{db.release();}
});
app.post("/api/orders/:id/deliveries/:deliveryId/revision", requireAuth, async (req,res) => {
  const note=String(req.body.note||"").trim();
  if(note.length<10||note.length>1200)return res.status(400).json({error:"Explain the requested changes in 10 to 1,200 characters."});
  const db=await pool.connect();
  try{
    await db.query("BEGIN");
    const found=await db.query("SELECT o.*,d.id AS delivery_id,d.status AS delivery_status FROM orders o JOIN order_deliveries d ON d.order_id=o.id WHERE o.id=$1 AND d.id=$2 FOR UPDATE OF o,d",[req.params.id,req.params.deliveryId]);
    const order=found.rows[0];
    if(!order||order.client_id!==req.auth.sub){await db.query("ROLLBACK");return res.status(404).json({error:"Delivery not found for this account."});}
    if(order.status!=="in_progress"||order.delivery_status!=="submitted"){await db.query("ROLLBACK");return res.status(400).json({error:"This delivery cannot receive a revision request."});}
    await db.query("UPDATE order_deliveries SET status='revision_requested',updated_at=now() WHERE id=$1",[order.delivery_id]);
    await db.query("INSERT INTO order_events(order_id,actor_id,status,note) VALUES($1,$2,'in_progress',$3)",[order.id,req.auth.sub,"Revision requested: "+note]);
    await createNotification(db,order.provider_id,"Revision requested","The client requested changes to "+order.service_title+": "+note,"dashboard.html#orders");
    await db.query("COMMIT");res.json({success:true});
  }catch(error){await db.query("ROLLBACK");console.error("Revision request error:",error);res.status(500).json({error:"Unable to request revisions."});}
  finally{db.release();}
});
app.post("/api/orders/:id/deliveries/:deliveryId/accept", requireAuth, async (req,res) => {
  const db=await pool.connect();
  try{
    await db.query("BEGIN");
    const found=await db.query("SELECT o.*,d.status AS delivery_status FROM orders o JOIN order_deliveries d ON d.order_id=o.id WHERE o.id=$1 AND d.id=$2 FOR UPDATE OF o,d",[req.params.id,req.params.deliveryId]);
    const order=found.rows[0];
    if(!order||order.client_id!==req.auth.sub){await db.query("ROLLBACK");return res.status(404).json({error:"Delivery not found for this account."});}
    if(order.status!=="in_progress"||order.delivery_status!=="submitted"){await db.query("ROLLBACK");return res.status(400).json({error:"Only a submitted delivery can be accepted."});}
    await db.query("UPDATE order_deliveries SET status='accepted',updated_at=now() WHERE id=$1",[req.params.deliveryId]);
    const updated=await db.query("UPDATE orders SET status='completed',updated_at=now() WHERE id=$1 RETURNING *",[order.id]);
    await db.query("INSERT INTO order_events(order_id,actor_id,status,note) VALUES($1,$2,'completed','Client accepted the delivered work')",[order.id,req.auth.sub]);
    await createNotification(db,order.provider_id,"Delivery accepted","The client accepted your delivery for "+order.service_title+".","dashboard.html#orders");
    await db.query("COMMIT");res.json({success:true,order:updated.rows[0]});
  }catch(error){await db.query("ROLLBACK");console.error("Accept delivery error:",error);res.status(500).json({error:"Unable to accept delivery."});}
  finally{db.release();}
});

app.get("/api/orders/:id/tracking", requireAuth, async (req, res) => {
  try {
    const order = await pool.query(
      "SELECT id,client_id,provider_id,service_title,status,created_at,updated_at FROM orders WHERE id=$1 AND (client_id=$2 OR provider_id=$2)",
      [req.params.id,req.auth.sub]
    );
    if (!order.rows[0]) return res.status(404).json({ error: "Order not found." });
    const events = await pool.query(
      "SELECT status,note,created_at FROM order_events WHERE order_id=$1 ORDER BY created_at ASC",
      [req.params.id]
    );
    res.json({ order: order.rows[0], events: events.rows });
  } catch (error) {
    console.error("Order tracking error:", error);
    res.status(500).json({ error: "Unable to load order tracking." });
  }
});

app.patch("/api/orders/:id/status", requireAuth, async (req, res) => {
  const nextStatus = String(req.body.status || "");
  const allowed = ["accepted","in_progress","completed","cancelled"];
  if (!allowed.includes(nextStatus)) return res.status(400).json({ error: "Invalid order status." });
  const note = String(req.body.note || "").trim().slice(0, 500);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const found = await client.query("SELECT * FROM orders WHERE id=$1 FOR UPDATE", [req.params.id]);
    const order = found.rows[0];
    if (!order || (order.client_id !== req.auth.sub && order.provider_id !== req.auth.sub)) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "Order not found." });
    }
    const providerTransitions = { pending:"accepted", accepted:"in_progress" };
    const validProviderMove = order.provider_id === req.auth.sub && providerTransitions[order.status] === nextStatus;
    const validClientCancel = order.client_id === req.auth.sub && order.status === "pending" && nextStatus === "cancelled";
    if (validProviderMove && (nextStatus === "accepted" || nextStatus === "in_progress")) {
      const payment = await client.query("SELECT status FROM payments WHERE order_id=$1", [order.id]);
      if (payment.rows[0]?.status !== "paid") {
        await client.query("ROLLBACK");
        return res.status(402).json({ error: "Payment must be confirmed before the provider can accept the order or start work." });
      }
    }
    if (!validProviderMove && !validClientCancel) {
      await client.query("ROLLBACK");
      return res.status(403).json({ error: "This status change is not allowed." });
    }
    const updated = await client.query(
      "UPDATE orders SET status=$1,updated_at=now() WHERE id=$2 RETURNING *",
      [nextStatus,req.params.id]
    );
    await client.query(
      "INSERT INTO order_events(order_id,actor_id,status,note) VALUES($1,$2,$3,$4)",
      [req.params.id,req.auth.sub,nextStatus,note || ("Order " + nextStatus.replace("_"," "))]
    );
    await client.query("INSERT INTO notifications(user_id,title,body,link) VALUES($1,$2,$3,$4)",[order.client_id===req.auth.sub?order.provider_id:order.client_id,"Order updated","Your order \""+order.service_title+"\" is now "+nextStatus.replace("_"," ")+".","dashboard.html#orders"]);
    await client.query("COMMIT");
    res.json({ order: updated.rows[0] });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Update order status error:", error);
    res.status(500).json({ error: "Unable to update order status." });
  } finally {
    client.release();
  }
});


// Marketplace collaboration, trust and account tools.
async function createNotification(db, userId, title, body, link = "dashboard.html#notifications") {
  await db.query("INSERT INTO notifications(user_id,title,body,link) VALUES($1,$2,$3,$4)", [userId,String(title).slice(0,120),String(body).slice(0,500),link]);
}
app.get("/api/notifications", requireAuth, async (req,res) => {
  const result=await pool.query("SELECT id,title,body,link,created_at,read_at FROM notifications WHERE user_id=$1 ORDER BY created_at DESC LIMIT 100",[req.auth.sub]);
  res.json({notifications:result.rows,unread:result.rows.filter(x=>!x.read_at).length});
});
app.patch("/api/notifications/read-all", requireAuth, async (req,res) => {
  await pool.query("UPDATE notifications SET read_at=now() WHERE user_id=$1 AND read_at IS NULL",[req.auth.sub]);res.json({success:true});
});
app.patch("/api/notifications/:id/read", requireAuth, async (req,res) => {
  const result=await pool.query("UPDATE notifications SET read_at=COALESCE(read_at,now()) WHERE id=$1 AND user_id=$2 RETURNING id",[req.params.id,req.auth.sub]);
  if(!result.rows[0])return res.status(404).json({error:"Notification not found."});res.json({success:true});
});
app.get("/api/favorites", requireAuth, async (req,res) => {
  const result=await pool.query("SELECT s.id,s.provider_id,s.title,s.category,s.description,s.price,s.currency,s.delivery_days,p.full_name AS provider_name,p.country AS provider_country FROM favorites f JOIN services s ON s.id=f.service_id LEFT JOIN profiles p ON p.id=s.provider_id WHERE f.user_id=$1 AND s.is_active=true ORDER BY f.created_at DESC",[req.auth.sub]);
  res.json({favorites:result.rows});
});
app.post("/api/favorites/:serviceId", requireAuth, async (req,res) => {
  const found=await pool.query("SELECT id FROM services WHERE id=$1 AND is_active=true",[req.params.serviceId]);
  if(!found.rows[0])return res.status(404).json({error:"Service not found."});
  await pool.query("INSERT INTO favorites(user_id,service_id) VALUES($1,$2) ON CONFLICT DO NOTHING",[req.auth.sub,req.params.serviceId]);res.json({success:true,saved:true});
});
app.delete("/api/favorites/:serviceId", requireAuth, async (req,res) => {
  await pool.query("DELETE FROM favorites WHERE user_id=$1 AND service_id=$2",[req.auth.sub,req.params.serviceId]);res.json({success:true,saved:false});
});
app.get("/api/orders/:id/messages", requireAuth, async (req,res) => {
  const access=await pool.query("SELECT id FROM orders WHERE id=$1 AND (client_id=$2 OR provider_id=$2)",[req.params.id,req.auth.sub]);
  if(!access.rows[0])return res.status(404).json({error:"Order not found."});
  const result=await pool.query("SELECT m.id,m.sender_id,m.recipient_id,m.body,m.created_at,m.read_at,p.full_name AS sender_name FROM messages m LEFT JOIN profiles p ON p.id=m.sender_id WHERE m.order_id=$1 ORDER BY m.created_at ASC LIMIT 300",[req.params.id]);
  await pool.query("UPDATE messages SET read_at=now() WHERE order_id=$1 AND recipient_id=$2 AND read_at IS NULL",[req.params.id,req.auth.sub]);res.json({messages:result.rows});
});
app.post("/api/orders/:id/messages", requireAuth, async (req,res) => {
  const body=String(req.body.body||"").trim();if(!body||body.length>4000)return res.status(400).json({error:"Message must be between 1 and 4,000 characters."});
  const found=await pool.query("SELECT id,client_id,provider_id,status,service_title FROM orders WHERE id=$1 AND (client_id=$2 OR provider_id=$2)",[req.params.id,req.auth.sub]);const order=found.rows[0];
  if(!order)return res.status(404).json({error:"Order not found."});if(order.status==="cancelled")return res.status(400).json({error:"Messaging is unavailable for cancelled orders."});
  const recipient=order.client_id===req.auth.sub?order.provider_id:order.client_id;
  const result=await pool.query("INSERT INTO messages(order_id,sender_id,recipient_id,body) VALUES($1,$2,$3,$4) RETURNING id,sender_id,recipient_id,body,created_at",[order.id,req.auth.sub,recipient,body]);
  await createNotification(pool,recipient,"New order message",body.slice(0,160),"dashboard.html#messages");res.status(201).json({message:result.rows[0]});
});
app.get("/api/providers/:id/reviews", async (req,res) => {
  const result=await pool.query("SELECT r.rating,r.comment,r.created_at,p.full_name AS client_name FROM reviews r LEFT JOIN profiles p ON p.id=r.client_id WHERE r.provider_id=$1 ORDER BY r.created_at DESC LIMIT 100",[req.params.id]);
  const summary=await pool.query("SELECT COALESCE(AVG(rating),0)::numeric(3,2) AS average,COUNT(*)::int AS total FROM reviews WHERE provider_id=$1",[req.params.id]);res.json({reviews:result.rows,summary:summary.rows[0]});
});
app.post("/api/orders/:id/review", requireAuth, async (req,res) => {
  const rating=Number(req.body.rating),comment=String(req.body.comment||"").trim().slice(0,1200);
  if(!Number.isInteger(rating)||rating<1||rating>5)return res.status(400).json({error:"Choose a rating from 1 to 5."});
  const found=await pool.query("SELECT id,client_id,provider_id,status,service_title FROM orders WHERE id=$1 AND client_id=$2",[req.params.id,req.auth.sub]);const order=found.rows[0];
  if(!order)return res.status(404).json({error:"Completed order not found."});if(order.status!=="completed")return res.status(400).json({error:"You can review a service after the order is completed."});
  try{const result=await pool.query("INSERT INTO reviews(order_id,client_id,provider_id,rating,comment) VALUES($1,$2,$3,$4,$5) RETURNING id,rating,comment,created_at",[order.id,order.client_id,order.provider_id,rating,comment]);
    await createNotification(pool,order.provider_id,"You received a new review","A client reviewed your completed service.","dashboard.html#reviews");res.status(201).json({review:result.rows[0]});
  }catch(error){if(error.code==="23505")return res.status(409).json({error:"This order has already been reviewed."});console.error("Create review error:",error);res.status(500).json({error:"Unable to save your review."});}
});
app.get("/api/my/reviews", requireAuth, async (req,res) => {
  const result=await pool.query("SELECT r.id,r.order_id,r.rating,r.comment,r.created_at,p.full_name AS client_name,o.service_title FROM reviews r LEFT JOIN profiles p ON p.id=r.client_id JOIN orders o ON o.id=r.order_id WHERE r.provider_id=$1 ORDER BY r.created_at DESC LIMIT 100",[req.auth.sub]);
  const summary=await pool.query("SELECT COALESCE(AVG(rating),0)::numeric(3,2) AS average,COUNT(*)::int AS total FROM reviews WHERE provider_id=$1",[req.auth.sub]);res.json({reviews:result.rows,summary:summary.rows[0]});
});
app.get("/api/analytics", requireAuth, async (req,res) => {
  const [a,b,c,d]=await Promise.all([
    pool.query("SELECT COUNT(*)::int AS total,COUNT(*) FILTER (WHERE is_active)::int AS active FROM services WHERE provider_id=$1",[req.auth.sub]),
    pool.query("SELECT COUNT(*)::int AS total,COUNT(*) FILTER (WHERE status='completed')::int AS completed,COUNT(*) FILTER (WHERE status IN ('pending','accepted','in_progress'))::int AS open FROM orders WHERE provider_id=$1",[req.auth.sub]),
    pool.query("SELECT COALESCE(SUM(amount),0)::numeric(12,2) AS total FROM payments WHERE provider_id=$1 AND status='paid'",[req.auth.sub]),
    pool.query("SELECT COALESCE(AVG(rating),0)::numeric(3,2) AS average,COUNT(*)::int AS total FROM reviews WHERE provider_id=$1",[req.auth.sub])
  ]);res.json({services:a.rows[0],orders:b.rows[0],earnings:c.rows[0],reviews:d.rows[0]});
});


// Customer protection workflows. Paystack payments are confirmed here, but funds
// are not held in escrow by this application; refunds must be processed at the gateway.
async function isAdmin(userId) {
 const r=await pool.query("SELECT role FROM users WHERE id=$1",[userId]);
 return r.rows[0]?.role==="admin";
}
app.get("/api/admin/audit-logs",requireAuth,async(req,res)=>{
 if(!(await isAdmin(req.auth.sub)))return res.status(403).json({error:"Administrator access is required."});
 const result=await pool.query("SELECT l.id,l.action,l.entity_type,l.entity_id,l.details,l.created_at,u.email AS admin_email FROM admin_audit_logs l LEFT JOIN users u ON u.id=l.admin_id ORDER BY l.created_at DESC LIMIT 100");res.json({logs:result.rows});
});

app.get("/api/protection",requireAuth,async(req,res)=>{
 const rows=await pool.query(
  `SELECT p.id AS payment_id,p.order_id,p.amount,p.currency,p.status AS payment_status,p.gateway_reference,
          o.service_title,o.status AS order_status,o.client_id,o.provider_id,
          CASE WHEN p.status='paid' AND o.status IN ('completed','cancelled') THEN 'payment_confirmed_order_closed'
               WHEN p.status='paid' THEN 'payment_confirmed_work_protection'
               WHEN p.status='refunded' THEN 'refund_recorded'
               ELSE 'awaiting_payment' END AS protection_status,
          (SELECT rr.status FROM refund_requests rr WHERE rr.payment_id=p.id ORDER BY rr.created_at DESC LIMIT 1) AS refund_status
   FROM payments p JOIN orders o ON o.id=p.order_id
   WHERE o.client_id=$1 OR o.provider_id=$1 ORDER BY p.created_at DESC LIMIT 100`,
  [req.auth.sub]);
 res.json({payments:rows.rows,escrow_enabled:false,notice:"SkillConnect confirms payment status and tracks disputes. Paystack currently processes payments; funds are not held in SkillConnect escrow."});
});
app.post("/api/orders/:id/cancellation",requireAuth,async(req,res)=>{
 const reason=String(req.body.reason||"").trim().slice(0,1500);
 if(reason.length<10)return res.status(400).json({error:"Explain the cancellation reason in at least 10 characters."});
 const order=(await pool.query("SELECT * FROM orders WHERE id=$1 AND (client_id=$2 OR provider_id=$2)",[req.params.id,req.auth.sub])).rows[0];
 if(!order)return res.status(404).json({error:"Order not found."});
 if(["completed","cancelled"].includes(order.status))return res.status(400).json({error:"This order is already closed."});
 try{
  const result=await pool.query("INSERT INTO cancellation_requests(order_id,requester_id,reason) VALUES($1,$2,$3) RETURNING *",[order.id,req.auth.sub,reason]);
  const other=order.client_id===req.auth.sub?order.provider_id:order.client_id;
  await createNotification(pool,other,"Order cancellation requested","A participant requested cancellation of "+order.service_title+". Please review it in Protection Centre.","dashboard.html#protection");
  res.status(201).json({request:result.rows[0]});
 }catch(error){if(error.code==="23505")return res.status(409).json({error:"There is already a pending cancellation request for this order."});throw error;}
});
app.get("/api/cancellations",requireAuth,async(req,res)=>{
 const rows=await pool.query(
  `SELECT c.*,o.service_title,o.status AS order_status,o.client_id,o.provider_id,p.full_name AS requester_name
   FROM cancellation_requests c JOIN orders o ON o.id=c.order_id LEFT JOIN profiles p ON p.id=c.requester_id
   WHERE o.client_id=$1 OR o.provider_id=$1 ORDER BY c.created_at DESC LIMIT 100`,[req.auth.sub]);
 res.json({requests:rows.rows});
});
app.post("/api/cancellations/:id/respond",requireAuth,async(req,res)=>{
 const decision=String(req.body.decision||"");const note=String(req.body.note||"").trim().slice(0,1000);
 if(!["approved","declined"].includes(decision))return res.status(400).json({error:"Choose approve or decline."});
 const db=await pool.connect();
 try{
  await db.query("BEGIN");
  const found=await db.query("SELECT c.*,o.client_id,o.provider_id,o.status AS order_status,o.service_title FROM cancellation_requests c JOIN orders o ON o.id=c.order_id WHERE c.id=$1 FOR UPDATE OF c,o",[req.params.id]);
  const row=found.rows[0];
  if(!row||![row.client_id,row.provider_id].includes(req.auth.sub)||row.requester_id===req.auth.sub){await db.query("ROLLBACK");return res.status(404).json({error:"Pending request not found for the other participant."});}
  if(row.status!=="pending"||["completed","cancelled"].includes(row.order_status)){await db.query("ROLLBACK");return res.status(409).json({error:"This cancellation request can no longer be changed."});}
  await db.query("UPDATE cancellation_requests SET status=$1,response_note=$2,responder_id=$3,updated_at=now() WHERE id=$4",[decision,note,req.auth.sub,row.id]);
  if(decision==="approved"){
   await db.query("UPDATE orders SET status='cancelled',updated_at=now() WHERE id=$1",[row.order_id]);
   await db.query("INSERT INTO order_events(order_id,actor_id,status,note) VALUES($1,$2,'cancelled',$3)",[row.order_id,req.auth.sub,"Cancellation approved: "+(note||row.reason)]);
  }
  const other=row.requester_id;
  await createNotification(db,other,"Cancellation request "+decision,"Your request for "+row.service_title+" was "+decision+".","dashboard.html#protection");
  await db.query("COMMIT");res.json({success:true,status:decision});
 }catch(error){await db.query("ROLLBACK");console.error("Cancellation response:",error);res.status(500).json({error:"Unable to update cancellation request."});}finally{db.release();}
});
app.post("/api/orders/:id/refunds",requireAuth,async(req,res)=>{
 const reason=String(req.body.reason||"").trim().slice(0,1500);
 if(reason.length<10)return res.status(400).json({error:"Explain the refund reason in at least 10 characters."});
 const payment=(await pool.query("SELECT p.*,o.client_id,o.status AS order_status FROM payments p JOIN orders o ON o.id=p.order_id WHERE p.order_id=$1 AND o.client_id=$2",[req.params.id,req.auth.sub])).rows[0];
 if(!payment)return res.status(404).json({error:"Paid order not found for this client."});
 if(payment.status!=="paid")return res.status(400).json({error:"A refund request requires a confirmed payment."});
 try{
  const result=await pool.query("INSERT INTO refund_requests(order_id,payment_id,requester_id,reason) VALUES($1,$2,$3,$4) RETURNING *",[payment.order_id,payment.id,req.auth.sub,reason]);
  await createNotification(pool,payment.provider_id,"Refund request opened","A client has requested a refund. Review the order and respond through Support.","dashboard.html#protection");
  res.status(201).json({request:result.rows[0],message:"Refund request submitted for review. This does not issue a refund automatically."});
 }catch(error){if(error.code==="23505")return res.status(409).json({error:"An open refund request already exists for this payment."});throw error;}
});
app.get("/api/refunds",requireAuth,async(req,res)=>{
 const admin=await isAdmin(req.auth.sub);
 const rows=await pool.query(
  `SELECT r.*,o.service_title,o.client_id,o.provider_id,p.amount,p.currency,p.status AS payment_status,
          u.email AS requester_email
   FROM refund_requests r JOIN orders o ON o.id=r.order_id JOIN payments p ON p.id=r.payment_id
   JOIN users u ON u.id=r.requester_id
   WHERE $2::boolean OR o.client_id=$1 OR o.provider_id=$1 ORDER BY r.created_at DESC LIMIT 150`,[req.auth.sub,admin]);
 res.json({requests:rows.rows});
});
app.patch("/api/refunds/:id",requireAuth,async(req,res)=>{
 if(!(await isAdmin(req.auth.sub)))return res.status(403).json({error:"Administrator review is required."});
 const status=String(req.body.status||"");const note=String(req.body.note||"").trim().slice(0,1200);
 if(!["approved_pending_gateway","declined","refunded"].includes(status))return res.status(400).json({error:"Invalid refund decision."});
 const db=await pool.connect();
 try{
  await db.query("BEGIN");
  const found=await db.query("SELECT r.*,p.status AS payment_status,o.service_title FROM refund_requests r JOIN payments p ON p.id=r.payment_id JOIN orders o ON o.id=r.order_id WHERE r.id=$1 FOR UPDATE OF r,p",[req.params.id]);
  const row=found.rows[0];if(!row){await db.query("ROLLBACK");return res.status(404).json({error:"Refund request not found."});}
  if(status==="refunded"&&row.status!=="approved_pending_gateway"){await db.query("ROLLBACK");return res.status(409).json({error:"Approve the request first, then confirm the gateway refund has actually completed."});}
  if(status==="refunded")await db.query("UPDATE payments SET status='refunded',updated_at=now() WHERE id=$1",[row.payment_id]);
  await db.query("UPDATE refund_requests SET status=$1,admin_note=$2,reviewed_by=$3,updated_at=now() WHERE id=$4",[status,note,req.auth.sub,row.id]);
  await db.query("INSERT INTO admin_audit_logs(admin_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)",[req.auth.sub,"refund_"+status,"refund_request",row.id,note]);
  await createNotification(db,row.requester_id,"Refund request updated","Your refund request for "+row.service_title+" is now "+status.replaceAll("_"," ")+".","dashboard.html#protection");
  await db.query("COMMIT");res.json({success:true,status});
 }catch(error){await db.query("ROLLBACK");console.error("Refund review:",error);res.status(500).json({error:"Unable to update refund request."});}finally{db.release();}
});
app.post("/api/support/cases",requireAuth,async(req,res)=>{
 const category=String(req.body.category||"other"),subject=String(req.body.subject||"").trim().slice(0,160),description=String(req.body.description||"").trim().slice(0,5000),evidence=String(req.body.evidence_url||"").trim().slice(0,1000),orderId=req.body.order_id||null;
 if(!["payment","order","dispute","account","other"].includes(category)||subject.length<4||description.length<10|| (evidence&&!/^https:\/\//i.test(evidence)))return res.status(400).json({error:"Check the category, subject, description and secure evidence link."});
 if(orderId){const access=await pool.query("SELECT id FROM orders WHERE id=$1 AND (client_id=$2 OR provider_id=$2)",[orderId,req.auth.sub]);if(!access.rows[0])return res.status(404).json({error:"Related order not found."});}
 const result=await pool.query("INSERT INTO support_cases(user_id,order_id,category,subject,description,evidence_url,priority) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *",[req.auth.sub,orderId,category,subject,description,evidence,category==="dispute"||category==="payment"?"high":"normal"]);
 res.status(201).json({case:result.rows[0]});
});
app.get("/api/support/cases",requireAuth,async(req,res)=>{
 const admin=await isAdmin(req.auth.sub);
 const rows=await pool.query(
  `SELECT c.*,u.email AS user_email,o.service_title FROM support_cases c JOIN users u ON u.id=c.user_id
   LEFT JOIN orders o ON o.id=c.order_id WHERE $2::boolean OR c.user_id=$1 ORDER BY c.updated_at DESC LIMIT 150`,[req.auth.sub,admin]);
 res.json({cases:rows.rows,is_admin:admin});
});
app.get("/api/support/cases/:id/messages",requireAuth,async(req,res)=>{
 const admin=await isAdmin(req.auth.sub);
 const access=await pool.query("SELECT id FROM support_cases WHERE id=$1 AND (user_id=$2 OR $3::boolean)",[req.params.id,req.auth.sub,admin]);
 if(!access.rows[0])return res.status(404).json({error:"Support case not found."});
 const rows=await pool.query("SELECT m.*,u.email AS sender_email FROM support_case_messages m JOIN users u ON u.id=m.sender_id WHERE m.case_id=$1 ORDER BY m.created_at",[req.params.id]);
 res.json({messages:rows.rows});
});
app.post("/api/support/cases/:id/messages",requireAuth,async(req,res)=>{
 const body=String(req.body.body||"").trim().slice(0,4000);if(!body)return res.status(400).json({error:"Write a message first."});
 const admin=await isAdmin(req.auth.sub);
 const found=await pool.query("SELECT id,user_id,subject FROM support_cases WHERE id=$1 AND (user_id=$2 OR $3::boolean)",[req.params.id,req.auth.sub,admin]);
 if(!found.rows[0])return res.status(404).json({error:"Support case not found."});
 const row=found.rows[0];const saved=await pool.query("INSERT INTO support_case_messages(case_id,sender_id,body) VALUES($1,$2,$3) RETURNING *",[row.id,req.auth.sub,body]);
 if(admin)await createNotification(pool,row.user_id,"Support replied","There is an update to your support case: "+row.subject,"dashboard.html#protection");
 else await createNotification(pool,req.auth.sub,"Support message sent","Your reply was added to case "+row.id,"dashboard.html#protection");
 res.status(201).json({message:saved.rows[0]});
});
app.patch("/api/support/cases/:id",requireAuth,async(req,res)=>{
 if(!(await isAdmin(req.auth.sub)))return res.status(403).json({error:"Administrator access is required."});
 const status=String(req.body.status||"");const priority=String(req.body.priority||"normal");
 if(!["open","in_review","waiting_for_user","resolved","closed"].includes(status)||!["normal","high"].includes(priority))return res.status(400).json({error:"Invalid case status or priority."});
 const result=await pool.query("UPDATE support_cases SET status=$1,priority=$2,assigned_to=$3,updated_at=now() WHERE id=$4 RETURNING *",[status,priority,req.auth.sub,req.params.id]);
 if(!result.rows[0])return res.status(404).json({error:"Support case not found."});
 await pool.query("INSERT INTO admin_audit_logs(admin_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5)",[req.auth.sub,"support_case_updated","support_case",result.rows[0].id,"status="+status+"; priority="+priority]);
 await createNotification(pool,result.rows[0].user_id,"Support case updated","Your case status is now "+status.replaceAll("_"," ")+".","dashboard.html#protection");
 res.json({case:result.rows[0]});
});

app.get("/api/admin/overview", requireAuth, async (req,res) => {
  const access=await pool.query("SELECT role FROM users WHERE id=$1",[req.auth.sub]);if(access.rows[0]?.role!=="admin")return res.status(403).json({error:"Administrator access is required."});
  const [a,b,c,d,e]=await Promise.all([
    pool.query("SELECT COUNT(*)::int AS total,COUNT(*) FILTER (WHERE created_at>now()-interval '30 days')::int AS new_30_days FROM users"),
    pool.query("SELECT COUNT(*)::int AS total,COUNT(*) FILTER (WHERE is_active)::int AS active FROM services"),
    pool.query("SELECT COUNT(*)::int AS total,COUNT(*) FILTER (WHERE status='completed')::int AS completed FROM orders"),
    pool.query("SELECT COALESCE(SUM(amount),0)::numeric(14,2) AS paid_total,COUNT(*) FILTER (WHERE status='paid')::int AS paid_count FROM payments"),
    pool.query("SELECT id,email,role,created_at FROM users ORDER BY created_at DESC LIMIT 20")
  ]);res.json({users:a.rows[0],services:b.rows[0],orders:c.rows[0],payments:d.rows[0],latest_users:e.rows});
});

app.use((error, _req, res, _next) => {
  console.error("Unhandled API error:", error);
  res.status(500).json({ error: "An unexpected server error occurred." });
});

async function start() {
  const schemaPath = path.join(__dirname, "..", "schema.sql");
  const schema = fs.readFileSync(schemaPath, "utf8");
  await pool.query(schema);
  console.log("SkillConnect database schema initialized.");
  app.listen(PORT, "0.0.0.0", () => console.log(`SkillConnect API listening on port ${PORT}`));
}

start().catch(error => {
  console.error("Startup failed:", error);
  process.exit(1);
});
