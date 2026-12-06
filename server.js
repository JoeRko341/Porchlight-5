// Porchlight — standalone server with real accounts
//
// What changed from v1:
//  - No more trust-the-browser identity. People sign up with a real email,
//    verify a code, and log in with a password. The server derives who
//    you are from a signed session cookie, never from the request body.
//  - Blocking and reporting, plus a tiny admin page to review reports and
//    ban accounts. The first person to sign up becomes the admin.
//  - Optional invite-code gate on signup (set SIGNUP_INVITE_CODE).
//  - Basic rate limiting on auth and posting endpoints.
//
// See README.md for environment variables and setup.

const express = require("express");
const http = require("http");
const { WebSocketServer, WebSocket } = require("ws");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const store = require("./store");

const PORT = process.env.PORT || 3000;
const SIGNUP_INVITE_CODE = process.env.SIGNUP_INVITE_CODE || null;
const RESEND_API_KEY = process.env.RESEND_API_KEY || null;
const EMAIL_FROM = process.env.EMAIL_FROM || "Porchlight <onboarding@resend.dev>";
const IS_PROD = process.env.NODE_ENV === "production";

if (IS_PROD && (!SIGNUP_INVITE_CODE || !RESEND_API_KEY)) {
  throw new Error("Production requires SIGNUP_INVITE_CODE and RESEND_API_KEY");
}

const POSTS_FILE = path.join(__dirname, "data.json");
const USERS_FILE = path.join(__dirname, "users.json");
const REPORTS_FILE = path.join(__dirname, "reports.json");
const SECRET_FILE = path.join(__dirname, ".jwt-secret");
const MESSAGES_FILE = path.join(__dirname, "messages.json");
const LEDGER_FILE = path.join(__dirname, "ledger.json");

// ---------- tiny JSON-file store helpers ----------
function collectionName(file) {
  return path.basename(file, ".json");
}

function loadJson(file, fallback) {
  try {
    return store.loadCollection(collectionName(file), fallback);
  } catch (err) {
    console.error("Collection read failed:", collectionName(file));
    return fallback;
  }
}

function saveJson(file, data) {
  store.saveCollection(collectionName(file), data);
}
function loadPosts() { return loadJson(POSTS_FILE, []); }
function savePosts(p) { saveJson(POSTS_FILE, p); }
function loadUsers() { return loadJson(USERS_FILE, []); }
function saveUsers(u) { saveJson(USERS_FILE, u); }
function loadReports() { return loadJson(REPORTS_FILE, []); }
function saveReports(r) { saveJson(REPORTS_FILE, r); }
function loadMessages() {
  return loadJson(MESSAGES_FILE, []);
}

function saveMessages(messages) {
  saveJson(MESSAGES_FILE, messages);
}

function loadLedger() {
  return loadJson(LEDGER_FILE, []);
}

function saveLedger(entries) {
  saveJson(LEDGER_FILE, entries);
}

function isPostParticipant(post, userId) {
  return post && (
    post.authorId === userId ||
    post.matchedWith === userId
  );
}

function getOrCreateSecret() {
  try { return fs.readFileSync(SECRET_FILE, "utf8").trim(); }
  catch (e) {
    const secret = crypto.randomBytes(32).toString("hex");
    fs.writeFileSync(SECRET_FILE, secret);
    return secret;
  }
}
const JWT_SECRET = process.env.JWT_SECRET || getOrCreateSecret();

let posts = loadPosts();

// ---------- email ----------
async function sendVerificationEmail(toEmail, code) {
  if (!RESEND_API_KEY) {
    if (IS_PROD) throw new Error("Email sending is not configured");
    console.log(`[development] Verification code for ${toEmail}: ${code}`);
    return;
  }

  const { Resend } = require("resend");
  const resend = new Resend(RESEND_API_KEY);
  const result = await resend.emails.send({
    from: EMAIL_FROM,
    to: toEmail,
    subject: "Your Porchlight verification code",
    text: `Your verification code is ${code}. It expires in 15 minutes.`,
  });
  if (result.error) throw new Error("Verification email could not be sent");
}

// ---------- rate limiting (in-memory, per IP) ----------
function makeLimiter(max, windowMs) {
  const hits = {};
  return function (req, res, next) {
    const key = req.ip || "unknown";
    const now = Date.now();
    hits[key] = (hits[key] || []).filter((t) => now - t < windowMs);
    if (hits[key].length >= max) return res.status(429).json({ error: "rate_limited" });
    hits[key].push(now);
    next();
  };
}
const authLimiter = makeLimiter(10, 10 * 60 * 1000); // 10 requests / 10 min / IP
const postLimiter = makeLimiter(20, 10 * 60 * 1000);

// ---------- auth helpers ----------
function issueSession(res, user) {
  const token = jwt.sign({ uid: user.id }, JWT_SECRET, { expiresIn: "30d" });
  res.cookie("session", token, {
    httpOnly: true,
    sameSite: "lax",
    secure: IS_PROD,
    maxAge: 30 * 24 * 60 * 60 * 1000,
  });
}
function publicUser(u) {
  return { id: u.id, name: u.name, email: u.email, isAdmin: !!u.isAdmin };
}
function authMiddleware(req, res, next) {
  const token = req.cookies && req.cookies.session;
  if (!token) return res.status(401).json({ error: "not_authenticated" });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const users = loadUsers();
    const user = users.find((u) => u.id === payload.uid);
    if (!user || user.banned) return res.status(401).json({ error: "not_authenticated" });
    req.user = user;
    next();
  } catch (e) {
    return res.status(401).json({ error: "not_authenticated" });
  }
}
function requireAdmin(req, res, next) {
  if (!req.user.isAdmin) return res.status(403).json({ error: "forbidden" });
  next();
}
function parseCookies(str) {
  const out = {};
  (str || "").split(";").forEach((pair) => {
    const idx = pair.indexOf("=");
    if (idx > -1) out[pair.slice(0, idx).trim()] = decodeURIComponent(pair.slice(idx + 1).trim());
  });
  return out;
}

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));

const server = http.createServer(app);
const wss = new WebSocketServer({ server });

function broadcast() {
  const payload = JSON.stringify({ type: "posts", posts });
  wss.clients.forEach((client) => {
    if (client.readyState === WebSocket.OPEN) client.send(payload);
  });
}

// ===================== AUTH =====================

app.post("/api/auth/signup", authLimiter, async (req, res) => {
  const { name, email, password, inviteCode } = req.body || {};
  if (SIGNUP_INVITE_CODE && inviteCode !== SIGNUP_INVITE_CODE) {
    return res.status(403).json({ error: "invalid_invite_code" });
  }
  if (!name || !email || !password) return res.status(400).json({ error: "missing_fields" });
  const cleanEmail = String(email).trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) return res.status(400).json({ error: "invalid_email" });
  if (String(password).length < 8) return res.status(400).json({ error: "weak_password" });

  const users = loadUsers();
  if (users.find((u) => u.email === cleanEmail)) return res.status(409).json({ error: "email_in_use" });

  const passwordHash = bcrypt.hashSync(password, 10);
  const code = String(Math.floor(100000 + Math.random() * 900000));
  const user = {
    id: crypto.randomUUID(),
    name: String(name).trim().slice(0, 40),
    email: cleanEmail,
    passwordHash,
    verified: false,
    verifyCode: code,
    verifyExpires: Date.now() + 15 * 60 * 1000,
    banned: false,
    isAdmin: users.length === 0, // first account on a fresh install is the admin
    blockedUserIds: [],
    createdAt: new Date().toISOString(),
  };
  users.push(user);
  saveUsers(users);

  try {
  await sendVerificationEmail(cleanEmail, code);
} catch (err) {
  saveUsers(users.filter((u) => u.id !== user.id));
  return res.status(503).json({ error: "verification_unavailable" });
}

  res.json({ ok: true, needsVerification: true });
});

app.post("/api/auth/verify", authLimiter, (req, res) => {
  const { email, code } = req.body || {};
  const users = loadUsers();
  const user = users.find((u) => u.email === String(email || "").trim().toLowerCase());
  if (!user) return res.status(404).json({ error: "not_found" });
  if (user.verified) return res.status(400).json({ error: "already_verified" });
  if (!user.verifyCode || user.verifyCode !== String(code || "").trim() || Date.now() > user.verifyExpires) {
    return res.status(400).json({ error: "invalid_or_expired" });
  }
  user.verified = true;
  user.verifyCode = null;
  user.verifyExpires = null;
  saveUsers(users);
  issueSession(res, user);
  res.json({ ok: true, user: publicUser(user) });
});

app.post("/api/auth/resend-code", authLimiter, async (req, res) => {
  const { email } = req.body || {};
  const users = loadUsers();
  const user = users.find((u) => u.email === String(email || "").trim().toLowerCase());
  if (!user) return res.status(404).json({ error: "not_found" });
  if (user.verified) return res.status(400).json({ error: "already_verified" });
  user.verifyCode = String(Math.floor(100000 + Math.random() * 900000));
  user.verifyExpires = Date.now() + 15 * 60 * 1000;
  saveUsers(users);
  await sendVerificationEmail(user.email, user.verifyCode);
  res.json({ ok: true });
});

app.post("/api/auth/login", authLimiter, (req, res) => {
  const { email, password } = req.body || {};
  const users = loadUsers();
  const user = users.find((u) => u.email === String(email || "").trim().toLowerCase());
  if (!user || !bcrypt.compareSync(password || "", user.passwordHash)) {
    return res.status(401).json({ error: "invalid_credentials" });
  }
  if (user.banned) return res.status(403).json({ error: "banned" });
  if (!user.verified) return res.status(403).json({ error: "not_verified" });
  issueSession(res, user);
  res.json({ ok: true, user: publicUser(user) });
});

app.post("/api/auth/logout", (req, res) => {
  res.clearCookie("session");
  res.json({ ok: true });
});

app.get("/api/auth/me", authMiddleware, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

// ===================== POSTS (all require a verified session) =====================

app.get("/api/posts", authMiddleware, (req, res) => {
  res.json(posts);
});

app.post("/api/posts", authMiddleware, postLimiter, (req, res) => {
  const body = req.body || {};
 if (!["need", "offer"].includes(body.type)) {
  return res.status(400).json({ error: "invalid_type" });
}

const title = String(body.title || "").trim();
if (!title || title.length > 90) {
  return res.status(400).json({ error: "invalid_title" });
}
  const post = {
    id: crypto.randomUUID(),
    type: body.type,
    category: body.category || "Other",
    title,
    description: String(body.description || "").slice(0, 400),
    timing: String(body.timing || "").slice(0, 60),
    authorId: req.user.id,
    authorName: req.user.name,
    status: "open",
    matchedWith: null,
    matchedWithName: null,
    scheduleNote: null,
    hours: null,
    createdAt: new Date().toISOString(),
    completedAt: null,
  };
  posts.unshift(post);
  savePosts(posts);
  broadcast();
  res.json(post);
});

app.post("/api/posts/:id/claim", authMiddleware, postLimiter, (req, res) => {
  const idx = posts.findIndex((p) => p.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: "not_found" });
  if (posts[idx].status !== "open") return res.status(409).json({ error: "not_open" });
  if (posts[idx].authorId === req.user.id) return res.status(400).json({ error: "cant_claim_own_post" });
  posts[idx] = Object.assign({}, posts[idx], {
    status: "matched",
    matchedWith: req.user.id,
    matchedWithName: req.user.name,
  });
  savePosts(posts);
  broadcast();
  res.json(posts[idx]);
});

app.patch("/api/posts/:id", authMiddleware, (req, res) => {
  const idx = posts.findIndex((p) => p.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: "not_found" });

  const post = posts[idx];
  const body = req.body || {};
  const keys = Object.keys(body);
  const isParticipant = [post.authorId, post.matchedWith].includes(req.user.id);

  if (keys.length !== 1) {
    return res.status(400).json({ error: "one_action_at_a_time" });
  }

  if (keys[0] === "scheduleNote") {
    if (post.status !== "matched" || !isParticipant) {
      return res.status(403).json({ error: "forbidden" });
    }
    const note = String(body.scheduleNote || "").trim();
    if (!note || note.length > 160) {
      return res.status(400).json({ error: "invalid_schedule_note" });
    }
    posts[idx] = { ...post, scheduleNote: note };
  } else if (keys[0] === "status" && body.status === "cancelled") {
    if (post.authorId !== req.user.id || !["open", "matched"].includes(post.status)) {
      return res.status(403).json({ error: "forbidden" });
    }
    posts[idx] = { ...post, status: "cancelled", cancelledAt: new Date().toISOString() };
  } else {
    return res.status(400).json({ error: "unsupported_update" });
  }

  savePosts(posts);
  broadcast();
  res.json(posts[idx]);
});

app.get("/api/posts/:id/messages", authMiddleware, (req, res) => {
  const post = posts.find((p) => p.id === req.params.id);

  if (!isPostParticipant(post, req.user.id)) {
    return res.status(404).json({ error: "not_found" });
  }

  const messages = loadMessages().filter((m) => m.postId === post.id);
  res.json(messages);
});

app.post("/api/posts/:id/messages", authMiddleware, postLimiter, (req, res) => {
  const post = posts.find((p) => p.id === req.params.id);

  if (
    !post ||
    post.status !== "matched" ||
    !isPostParticipant(post, req.user.id)
  ) {
    return res.status(403).json({ error: "not_matched_participant" });
  }

  const messageText = String((req.body || {}).text || "").trim();

  if (!messageText || messageText.length > 2000) {
    return res.status(400).json({ error: "invalid_message" });
  }

  const message = {
    id: crypto.randomUUID(),
    postId: post.id,
    senderId: req.user.id,
    text: messageText,
    createdAt: new Date().toISOString(),
  };

  const messages = loadMessages();
  messages.push(message);
  saveMessages(messages);

  res.status(201).json(message);
});

app.post("/api/posts/:id/confirm-hours", authMiddleware, (req, res) => {
  const idx = posts.findIndex((p) => p.id === req.params.id);
  if (idx < 0) return res.status(404).json({ error: "not_found" });
  const post = posts[idx];
  if (post.status !== "matched" || !isPostParticipant(post, req.user.id)) {
    return res.status(403).json({ error: "not_matched_participant" });
  }

  const hours = Number((req.body || {}).hours);
  if (!Number.isFinite(hours) || hours < 0.25 || hours > 24) {
    return res.status(400).json({ error: "invalid_hours" });
  }

  const confirmations = { ...(post.hourConfirmations || {}) };
  const otherId = req.user.id === post.authorId ? post.matchedWith : post.authorId;
  confirmations[req.user.id] = hours;
  posts[idx] = { ...post, hourConfirmations: confirmations };

  if (confirmations[otherId] !== undefined) {
    if (confirmations[otherId] !== hours) {
      savePosts(posts);
      return res.status(409).json({ error: "hours_disagree", confirmations });
    }
    const ledger = loadLedger();
    if (!ledger.some((entry) => entry.postId === post.id)) {
      const helperId = post.type === "need" ? post.matchedWith : post.authorId;
      const recipientId = post.type === "need" ? post.authorId : post.matchedWith;
      ledger.push({
        id: crypto.randomUUID(), postId: post.id, helperId, recipientId,
        hours, confirmedBy: [post.authorId, post.matchedWith],
        createdAt: new Date().toISOString(),
      });
      saveLedger(ledger);
    }
    posts[idx] = { ...posts[idx], status: "completed", hours, completedAt: new Date().toISOString() };
  }

  savePosts(posts);
  broadcast();
  res.json({ ok: true, completed: posts[idx].status === "completed", confirmations: posts[idx].hourConfirmations });
});

app.get("/api/ledger/me", authMiddleware, (req, res) => {
  const entries = loadLedger().filter((e) =>
    e.helperId === req.user.id || e.recipientId === req.user.id
  );
  const earned = entries.filter((e) => e.helperId === req.user.id).reduce((n, e) => n + e.hours, 0);
  const spent = entries.filter((e) => e.recipientId === req.user.id).reduce((n, e) => n + e.hours, 0);
  res.json({ earned, spent, balance: earned - spent, entries });
});

// ===================== BLOCKING =====================

app.get("/api/users/me/blocked", authMiddleware, (req, res) => {
  res.json({ blockedUserIds: req.user.blockedUserIds || [] });
});
app.post("/api/users/:id/block", authMiddleware, (req, res) => {
  const users = loadUsers();
  const me = users.find((u) => u.id === req.user.id);
  if (!me.blockedUserIds.includes(req.params.id)) me.blockedUserIds.push(req.params.id);
  saveUsers(users);
  res.json({ ok: true });
});
app.post("/api/users/:id/unblock", authMiddleware, (req, res) => {
  const users = loadUsers();
  const me = users.find((u) => u.id === req.user.id);
  me.blockedUserIds = (me.blockedUserIds || []).filter((id) => id !== req.params.id);
  saveUsers(users);
  res.json({ ok: true });
});

// ===================== REPORTING =====================

app.post("/api/reports", authMiddleware, postLimiter, (req, res) => {
  const { reportedUserId, postId, reason } = req.body || {};
  if (!reportedUserId || !reason) return res.status(400).json({ error: "missing_fields" });
  const reports = loadReports();
  reports.unshift({
    id: crypto.randomUUID(),
    reporterId: req.user.id,
    reporterName: req.user.name,
    reportedUserId,
    postId: postId || null,
    reason: String(reason).slice(0, 500),
    status: "open",
    createdAt: new Date().toISOString(),
  });
  saveReports(reports);
  res.json({ ok: true });
});

// ===================== ADMIN =====================
// The first account created on a fresh install is the admin. Open
// /admin.html while logged in as that account.

app.get("/api/admin/reports", authMiddleware, requireAdmin, (req, res) => {
  const reports = loadReports();
  const users = loadUsers();
  const withNames = reports.map((r) => {
    const reported = users.find((u) => u.id === r.reportedUserId);
    return Object.assign({}, r, {
      reportedUserName: reported ? reported.name : "Unknown",
      reportedUserEmail: reported ? reported.email : "",
      reportedUserBanned: reported ? !!reported.banned : false,
    });
  });
  res.json(withNames);
});
app.post("/api/admin/ban/:userId", authMiddleware, requireAdmin, (req, res) => {
  const users = loadUsers();
  const u = users.find((x) => x.id === req.params.userId);
  if (!u) return res.status(404).json({ error: "not_found" });
  u.banned = true;
  saveUsers(users);
  res.json({ ok: true });
});
app.post("/api/admin/unban/:userId", authMiddleware, requireAdmin, (req, res) => {
  const users = loadUsers();
  const u = users.find((x) => x.id === req.params.userId);
  if (!u) return res.status(404).json({ error: "not_found" });
  u.banned = false;
  saveUsers(users);
  res.json({ ok: true });
});
app.post("/api/admin/transfer/:userId", authMiddleware, requireAdmin, (req, res) => {
  if (req.params.userId === req.user.id) {
    return res.status(400).json({ error: "already_admin" });
  }
  const users = loadUsers();
  const nextAdmin = users.find((u) => u.id === req.params.userId && !u.banned);
  if (!nextAdmin) return res.status(404).json({ error: "user_not_found" });
  users.forEach((u) => { u.isAdmin = u.id === nextAdmin.id; });
  saveUsers(users);
  res.json({ ok: true });
});
app.post("/api/admin/reports/:id/resolve", authMiddleware, requireAdmin, (req, res) => {
  const reports = loadReports();
  const r = reports.find((x) => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: "not_found" });
  r.status = "resolved";
  saveReports(reports);
  res.json({ ok: true });
});

// ===================== WEBSOCKET (requires a valid session cookie) =====================

wss.on("connection", (ws, req) => {
  const cookies = parseCookies(req.headers.cookie);
  const token = cookies.session;
  let authed = false;
  if (token) {
    try { jwt.verify(token, JWT_SECRET); authed = true; } catch (e) { /* not authed */ }
  }
  if (!authed) { ws.close(4001, "unauthenticated"); return; }
  ws.send(JSON.stringify({ type: "posts", posts }));
});

server.listen(PORT, () => {
  console.log(`Porchlight running at http://localhost:${PORT}`);
  if (!RESEND_API_KEY) {
    console.log("No RESEND_API_KEY set — verification codes will print to this console instead of emailing.");
  }
  if (SIGNUP_INVITE_CODE) {
    console.log("Signup is gated behind an invite code.");
  }
});
