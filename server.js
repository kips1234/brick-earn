// Brick Earn backend: accounts, rounds, wallets, payouts, withdrawals.
// M-Pesa (Daraja) and SMS are NOT connected yet. See TODO notes below.
const express = require("express"), pg = require("pg"), bcrypt = require("bcryptjs"), jwt = require("jsonwebtoken"), path = require("path");
pg.types.setTypeParser(20, Number); // BIGINT -> number

const SECRET = process.env.JWT_SECRET;
const ADMIN = (process.env.ADMIN_IDENT || "").trim().toLowerCase().replace(/[\s-]/g, "");
const SANDBOX = process.env.SANDBOX === "true";
const MIN = 10, MIN_WD = 100, CUT = 0.30;
if (!SECRET || !process.env.DATABASE_URL) { console.error("Set JWT_SECRET and DATABASE_URL"); process.exit(1); }

const db = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost") ? false : { rejectUnauthorized: false },
});
const app = express();
app.use(express.json());

const norm = s => String(s || "").trim().toLowerCase().replace(/[\s-]/g, "");
const okIdent = s => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s) || /^\+?\d{9,15}$/.test(s);
const okPhone = s => /^\+?\d{9,15}$/.test(s);
const bad = m => { throw Object.assign(new Error(m), { bad: true }); };
const wrap = f => (req, res) => f(req, res).catch(e =>
  e.bad ? res.status(400).json({ error: e.message }) : (console.error(e), res.status(500).json({ error: "Server error" })));
async function inTx(fn) {
  const c = await db.connect();
  try { await c.query("BEGIN"); const out = await fn(c); await c.query("COMMIT"); return out; }
  catch (e) { await c.query("ROLLBACK"); throw e; }
  finally { c.release(); }
}
const token = uid => jwt.sign({ uid }, SECRET, { expiresIn: "7d" });
function auth(req, res, next) {
  try { req.uid = jwt.verify((req.headers.authorization || "").replace("Bearer ", ""), SECRET).uid; next(); }
  catch (e) { res.status(401).json({ error: "Please sign in" }); }
}
async function admin(req, res, next) {
  try {
        const r = await db.query("SELECT ident,is_admin FROM users WHERE id=$1", [req.uid]);
        if (!r.rows[0] || !(r.rows[0].is_admin || (ADMIN !== "" && r.rows[0].ident === ADMIN))) return res.status(403).json({ error: "Admin only" });
    next();
  } catch (e) { res.status(500).json({ error: "Server error" }); }
}

async function init() {
  await db.query(`
CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, ident TEXT UNIQUE NOT NULL, phone TEXT NOT NULL, pw TEXT NOT NULL,
  is_admin BOOLEAN DEFAULT false, bal_demo BIGINT DEFAULT 1000, bal_real BIGINT DEFAULT 0, seen BIGINT DEFAULT 0);
CREATE TABLE IF NOT EXISTS rounds(id SERIAL PRIMARY KEY, cat TEXT, q TEXT, correct BOOLEAN, status TEXT DEFAULT 'open',
  opened BIGINT, closed BIGINT, house_demo BIGINT DEFAULT 0, house_real BIGINT DEFAULT 0);
CREATE TABLE IF NOT EXISTS entries(id SERIAL PRIMARY KEY, round_id INT, user_id INT, mode TEXT, ans BOOLEAN, stake BIGINT,
  payout BIGINT, UNIQUE(round_id, user_id, mode));
CREATE TABLE IF NOT EXISTS tx(id SERIAL PRIMARY KEY, user_id INT, label TEXT, amt BIGINT, t BIGINT);
CREATE TABLE IF NOT EXISTS withdrawals(id SERIAL PRIMARY KEY, user_id INT, amt BIGINT, status TEXT DEFAULT 'pending', t BIGINT);`);
    await db.query("UPDATE users SET is_admin = true WHERE ident = $1", [ADMIN]);
}

// ---- accounts ----
app.post("/api/signup", wrap(async (req, res) => {
  const ident = norm(req.body.ident), phone = norm(req.body.phone), pw = String(req.body.password || "");
  if (!okIdent(ident) || !okPhone(phone)) bad("Check your email or phone, and your phone number.");
  if (pw.length < 6) bad("Password needs at least 6 characters.");
  const hash = await bcrypt.hash(pw, 10);
  try {
    const r = await db.query("INSERT INTO users(ident,phone,pw,is_admin) VALUES($1,$2,$3,$4) RETURNING id",
      [ident, phone, hash, ADMIN !== "" && ident === ADMIN]);
    res.json({ token: token(r.rows[0].id) }); // TODO: send SMS verification code here
  } catch (e) { if (e.code === "23505") bad("That account exists. Use Sign in."); throw e; }
}));
app.post("/api/login", wrap(async (req, res) => {
  const r = await db.query("SELECT id,pw FROM users WHERE ident=$1", [norm(req.body.ident)]);
  const u = r.rows[0];
  if (!u || !(await bcrypt.compare(String(req.body.password || ""), u.pw))) bad("Wrong details. Check and try again.");
  res.json({ token: token(u.id) });
}));
app.get("/api/me", auth, wrap(async (req, res) => {
    const r = await db.query("SELECT ident,phone,is_admin,bal_demo AS demo,bal_real AS real,seen FROM users WHERE id=$1", [req.uid]);
  const u = r.rows[0]; console.log("admin check: env length", ADMIN.length, "| sign-in length", u.ident.length, "| match", u.ident === ADMIN); u.is_admin = u.is_admin || (ADMIN !== "" && u.ident === ADMIN); res.json(u);
}));
app.post("/api/seen", auth, wrap(async (req, res) => {
  await db.query("UPDATE users SET seen=$1 WHERE id=$2", [Date.now(), req.uid]); res.json({ ok: true });
}));

// ---- rounds ----
app.get("/api/round", auth, wrap(async (req, res) => {
  const r = (await db.query("SELECT id,cat,q FROM rounds WHERE status='open' ORDER BY id DESC LIMIT 1")).rows[0];
  if (!r) return res.json({ round: null });
  const mine = (await db.query("SELECT mode,ans,stake FROM entries WHERE round_id=$1 AND user_id=$2", [r.id, req.uid])).rows;
  const pool = (await db.query("SELECT mode,COUNT(*)::int AS n,SUM(stake)::bigint AS total FROM entries WHERE round_id=$1 GROUP BY mode", [r.id])).rows;
  res.json({ round: r, mine, pool });
}));
app.post("/api/round", auth, admin, wrap(async (req, res) => {
  if ((await db.query("SELECT 1 FROM rounds WHERE status='open'")).rowCount) bad("A round is already open.");
  const q = String(req.body.q || "").trim(), cat = String(req.body.cat || "General").slice(0, 40);
  if (q.length < 5) bad("Write the question first.");
  await db.query("INSERT INTO rounds(cat,q,opened) VALUES($1,$2,$3)", [cat, q, Date.now()]);
  res.json({ ok: true });
}));
app.post("/api/entry", auth, wrap(async (req, res) => {
  const mode = req.body.mode === "real" ? "real" : "demo", col = "bal_" + mode, stake = Math.floor(+req.body.stake);
  if (typeof req.body.ans !== "boolean") bad("Tap Yes or No first.");
  if (!(stake >= MIN)) bad("Minimum amount is KSh 10.");
  await inTx(async c => {
    const rd = (await c.query("SELECT id FROM rounds WHERE status='open' FOR SHARE")).rows[0];
    if (!rd) bad("This round has closed.");
    const u = (await c.query(`SELECT ${col} AS b FROM users WHERE id=$1 FOR UPDATE`, [req.uid])).rows[0];
    if (u.b < stake) bad("Not enough balance.");
    const ins = await c.query("INSERT INTO entries(round_id,user_id,mode,ans,stake) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
      [rd.id, req.uid, mode, req.body.ans, stake]);
    if (!ins.rowCount) bad("You already joined this round.");
    await c.query(`UPDATE users SET ${col}=${col}-$1 WHERE id=$2`, [stake, req.uid]);
  });
  res.json({ ok: true });
}));
app.post("/api/round/close", auth, admin, wrap(async (req, res) => {
  if (typeof req.body.correct !== "boolean") bad("Choose the correct answer first.");
  const correct = req.body.correct;
  await inTx(async c => {
    const rd = (await c.query("SELECT id FROM rounds WHERE status='open' FOR UPDATE")).rows[0];
    if (!rd) bad("No open round.");
    const house = { demo: 0, real: 0 };
    for (const m of ["demo", "real"]) {
      const E = (await c.query("SELECT id,user_id,ans,stake FROM entries WHERE round_id=$1 AND mode=$2", [rd.id, m])).rows;
      if (!E.length) continue;
      const pool = E.reduce((s, e) => s + e.stake, 0);
      const W = E.filter(e => e.ans === correct), ws = W.reduce((s, e) => s + e.stake, 0);
      let paid = 0;
      for (const e of E) {
        // 70% of the pool is shared by winners by stake. If nobody is right, stakes are refunded.
        const p = !W.length ? e.stake : (e.ans === correct ? Math.floor(pool * (1 - CUT) * e.stake / ws) : 0);
        paid += p;
        await c.query("UPDATE entries SET payout=$1 WHERE id=$2", [p, e.id]);
        if (p > 0) await c.query(`UPDATE users SET bal_${m}=bal_${m}+$1 WHERE id=$2`, [p, e.user_id]);
        // TODO: send "you won" SMS here when p > e.stake
      }
      house[m] = pool - paid;
    }
    await c.query("UPDATE rounds SET status='closed',correct=$1,closed=$2,house_demo=$3,house_real=$4 WHERE id=$5",
      [correct, Date.now(), house.demo, house.real, rd.id]);
  });
  res.json({ ok: true });
}));
app.get("/api/history", auth, wrap(async (req, res) => {
  const r = await db.query(`SELECT r.id,r.cat,r.q,r.correct,r.closed,e.mode,e.ans,e.stake,e.payout
    FROM rounds r LEFT JOIN entries e ON e.round_id=r.id AND e.user_id=$1
    WHERE r.status='closed' ORDER BY r.id DESC, e.mode LIMIT 60`, [req.uid]);
  res.json(r.rows);
}));

// ---- wallet ----
app.get("/api/tx", auth, wrap(async (req, res) => {
  res.json((await db.query("SELECT label,amt,t FROM tx WHERE user_id=$1 ORDER BY id DESC LIMIT 100", [req.uid])).rows);
}));
app.post("/api/deposit/test", auth, wrap(async (req, res) => { // sandbox only; real deposits come from M-Pesa STK Push
  if (!SANDBOX) return res.status(404).json({ error: "Not available" });
  const n = Math.floor(+req.body.amt);
  if (!(n >= MIN && n <= 100000)) bad("Enter an amount from KSh 10 to 100,000.");
  await inTx(async c => {
    await c.query("UPDATE users SET bal_real=bal_real+$1 WHERE id=$2", [n, req.uid]);
    await c.query("INSERT INTO tx(user_id,label,amt,t) VALUES($1,$2,$3,$4)", [req.uid, "Deposit (test)", n, Date.now()]);
  });
  res.json({ ok: true });
}));
app.post("/api/withdraw", auth, wrap(async (req, res) => {
  const n = Math.floor(+req.body.amt);
  if (!(n >= MIN_WD)) bad("Minimum withdrawal is KSh 100.");
  await inTx(async c => {
    const u = (await c.query("SELECT bal_real AS b FROM users WHERE id=$1 FOR UPDATE", [req.uid])).rows[0];
    if (u.b < n) bad("Not enough real balance.");
    await c.query("UPDATE users SET bal_real=bal_real-$1 WHERE id=$2", [n, req.uid]);
    await c.query("INSERT INTO withdrawals(user_id,amt,t) VALUES($1,$2,$3)", [req.uid, n, Date.now()]);
    await c.query("INSERT INTO tx(user_id,label,amt,t) VALUES($1,$2,$3,$4)", [req.uid, "Withdrawal to M-Pesa (pending)", -n, Date.now()]);
  });
  res.json({ ok: true });
}));
app.get("/api/my/withdrawals", auth, wrap(async (req, res) => {
  res.json((await db.query("SELECT amt,status,t FROM withdrawals WHERE user_id=$1 ORDER BY id DESC LIMIT 5", [req.uid])).rows);
}));

// ---- admin ----
app.get("/api/admin/withdrawals", auth, admin, wrap(async (req, res) => {
  res.json((await db.query(`SELECT w.id,w.amt,w.t,u.ident,u.phone FROM withdrawals w JOIN users u ON u.id=w.user_id
    WHERE w.status='pending' ORDER BY w.id`)).rows);
}));
app.post("/api/admin/withdrawals/:id", auth, admin, wrap(async (req, res) => {
  const approve = req.body.approve === true;
  await inTx(async c => {
    const w = (await c.query("SELECT id,user_id,amt FROM withdrawals WHERE id=$1 AND status='pending' FOR UPDATE", [+req.params.id])).rows[0];
    if (!w) bad("Request not found or already handled.");
    await c.query("UPDATE withdrawals SET status=$1 WHERE id=$2", [approve ? "paid" : "rejected", w.id]);
    if (approve) {
      // TODO: call the M-Pesa B2C payout here. Until it is connected, you must send the money yourself.
      await c.query("INSERT INTO tx(user_id,label,amt,t) VALUES($1,$2,0,$3)", [w.user_id, "Withdrawal approved and paid", Date.now()]);
    } else {
      await c.query("UPDATE users SET bal_real=bal_real+$1 WHERE id=$2", [w.amt, w.user_id]);
      await c.query("INSERT INTO tx(user_id,label,amt,t) VALUES($1,$2,$3,$4)", [w.user_id, "Withdrawal rejected, money returned", w.amt, Date.now()]);
    }
    // TODO: send approval/rejection SMS here
  });
  res.json({ ok: true });
}));
app.get("/api/admin/summary", auth, admin, wrap(async (req, res) => {
  const r = await db.query("SELECT COALESCE(SUM(house_real),0)::bigint AS real, COALESCE(SUM(house_demo),0)::bigint AS demo FROM rounds");
  res.json(r.rows[0]);
}));

app.use(express.static(path.join(__dirname, "public")));
init().then(() => app.listen(process.env.PORT || 3000, () => console.log("Brick Earn running")))
  .catch(e => { console.error(e); process.exit(1); });
