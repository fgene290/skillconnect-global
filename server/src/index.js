const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const fs = require("fs");
const path = require("path");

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
app.use(helmet());
app.use(cors({
  origin: [FRONTEND_ORIGIN, "http://localhost:3000", "http://127.0.0.1:5500"],
  credentials: true
}));
app.use(express.json({ limit: "1mb" }));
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
  const token = req.cookies[COOKIE_NAME];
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
  const accountType = req.body.accountType === "provider" ? "provider" : "client";
  if (!/^\\S+@\\S+\\.\\S+$/.test(email) || password.length < 10) {
    return res.status(400).json({ error: "Enter a valid email and a password of at least 10 characters." });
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
      await client.query("INSERT INTO profiles(id,account_type) VALUES($1,$2)", [user.id, accountType]);
      await client.query("COMMIT");
      res.cookie(COOKIE_NAME, makeToken(user), cookieOptions);
      res.status(201).json({ user: { id: user.id, email: user.email, role: user.role }, profile: { account_type: accountType } });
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
    res.json({ user: { id: user.id, email: user.email, role: user.role } });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ error: "Unable to sign in right now." });
  }
});

app.post("/api/auth/logout", (_req, res) => {
  res.clearCookie(COOKIE_NAME, { ...cookieOptions, maxAge: undefined });
  res.json({ success: true });
});

app.get("/api/auth/me", requireAuth, async (req, res) => {
  const result = await pool.query(
    "SELECT u.id,u.email,u.role,p.full_name,p.country,p.skills,p.bio,p.account_type,p.portfolio_url,p.avatar_url FROM users u LEFT JOIN profiles p ON p.id=u.id WHERE u.id=$1",
    [req.auth.sub]
  );
  if (!result.rows[0]) return res.status(404).json({ error: "Account not found." });
  res.json({ user: result.rows[0] });
});

app.get("/api/profile", requireAuth, async (req, res) => {
  const result = await pool.query("SELECT * FROM profiles WHERE id=$1", [req.auth.sub]);
  res.json({ profile: result.rows[0] || null });
});

app.put("/api/profile", requireAuth, async (req, res) => {
  const fullName = String(req.body.full_name || "").trim().slice(0, 120);
  const country = String(req.body.country || "").trim().slice(0, 100);
  const skills = Array.isArray(req.body.skills) ? req.body.skills.map(v => String(v).trim()).filter(Boolean).slice(0, 30) : [];
  const bio = String(req.body.bio || "").trim().slice(0, 2000);
  const accountType = req.body.account_type === "provider" ? "provider" : "client";
  const portfolio = req.body.portfolio_url ? String(req.body.portfolio_url).slice(0, 500) : null;
  const result = await pool.query(
    "UPDATE profiles SET full_name=$1,country=$2,skills=$3,bio=$4,account_type=$5,portfolio_url=$6,updated_at=now() WHERE id=$7 RETURNING *",
    [fullName,country,skills,bio,accountType,portfolio,req.auth.sub]
  );
  res.json({ profile: result.rows[0] });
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
