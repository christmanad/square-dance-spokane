/* Spokane Area Council: flyer helper (Cloudflare Worker).
   - /admin               private page: upload flyers, approve or reject submitted flyers
   - /api/flyers          list of current flyers, used by the Flyers page
   - /api/flyers/ID/file  one flyer picture or PDF
   - /api/submit          public "send us a flyer" form (goes to a waiting list first)
   - /clubs               the Clubs page, filled in from the club list kept in the database
   - /learn               the Learn page, with the lesson table filled in from the database
   - /club                where a club's designated person signs in to update the club, its lessons and its flyers
   - every day at 8 pm Spokane time: an email if any flyers are waiting for approval
   Flyers are removed automatically the day after the event.
   All other addresses are served from the public folder as usual. */

const TYPES = ["Dance", "Lessons", "Special event"];
const FILE_TYPES = { "image/jpeg": 1, "image/png": 1, "image/webp": 1, "image/gif": 1, "application/pdf": 1 };
const MAX_BYTES = 24 * 1024 * 1024; /* the most one KV value can hold is 25 MB */
const MAX_PREVIEW = 6 * 1024 * 1024;
const MAX_PENDING = 40; /* stop taking submissions if this many are waiting */
const SITE_FALLBACK = "https://square-dance-spokane.adam-christman91.workers.dev";
const TZ = "America/Los_Angeles";

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: Object.assign({ "content-type": "application/json; charset=utf-8", "x-content-type-options": "nosniff" }, extra),
  });
}

/* today's date in Spokane time, like 2027-01-30 */
function todayPacific() {
  return new Intl.DateTimeFormat("en-CA", { timeZone: TZ, year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date());
}

/* the moment (in seconds) when a flyer should vanish: midnight at the start of the day after its last day */
function expiryFor(lastDate) {
  const p = lastDate.split("-").map(Number);
  const next = new Date(Date.UTC(p[0], p[1] - 1, p[2] + 1));
  let ts = Date.UTC(next.getUTCFullYear(), next.getUTCMonth(), next.getUTCDate(), 8, 0, 0); /* 00:00 PST */
  const h = Number(new Intl.DateTimeFormat("en-US", { timeZone: TZ, hour: "numeric", hourCycle: "h23" }).format(new Date(ts)));
  if (h === 1) ts -= 3600000; /* daylight time */
  return Math.floor(ts / 1000);
}

function validDate(s) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s || "")) return false;
  const d = new Date(s + "T00:00:00Z");
  return !isNaN(d) && d.toISOString().slice(0, 10) === s;
}

async function sameText(a, b) {
  const enc = new TextEncoder();
  const [x, y] = await Promise.all([crypto.subtle.digest("SHA-256", enc.encode(a)), crypto.subtle.digest("SHA-256", enc.encode(b))]);
  const A = new Uint8Array(x), B = new Uint8Array(y);
  let diff = 0;
  for (let i = 0; i < A.length; i++) diff |= A[i] ^ B[i];
  return diff === 0;
}

/* Who may use the admin page. ADMIN_PASSWORD is the main login: it is kept in Cloudflare, it always works,
   and it can reset anyone else. Every extra secret named ADMIN_PASSWORD_<NAME> (for example
   ADMIN_PASSWORD_WEBMASTER) adds one more person. That person may choose their own password on the admin
   page; from then on only their own password works, until the main login resets them. */
const MAIN = "Main login";
function adminPeople(env) {
  const list = [];
  if (env.ADMIN_PASSWORD) list.push({ name: MAIN, pw: String(env.ADMIN_PASSWORD), main: true });
  Object.keys(env).sort().forEach((k) => {
    const m = k.match(/^ADMIN_PASSWORD_([A-Za-z0-9_]+)$/);
    const v = m ? env[k] : "";
    if (m && typeof v === "string" && v.length >= 8) {
      list.push({ name: m[1].toLowerCase().split("_").filter(Boolean).map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(" "), pw: v, main: false });
    }
  });
  return list;
}
const WHO = new WeakMap(); /* remembers who logged in for this request */
function whoIs(request) { return WHO.get(request) || ""; }

/* passwords people chose for themselves are kept only as a scrambled (hashed) copy */
let pwReady = null;
async function pwTable(env) {
  if (pwReady !== env.DB) {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS admin_pw (name TEXT PRIMARY KEY, salt TEXT NOT NULL, hash TEXT NOT NULL, changed TEXT NOT NULL)").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS admin_seen (name TEXT PRIMARY KEY, at TEXT NOT NULL)").run();
    pwReady = env.DB;
  }
  return env.DB;
}
function hex(buf) { return Array.from(new Uint8Array(buf), (x) => ("0" + x.toString(16)).slice(-2)).join(""); }
async function hashPw(pw, saltHex) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveBits"]);
  const salt = new Uint8Array((saltHex.match(/../g) || []).map((h) => parseInt(h, 16)));
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 10000 }, key, 256));
}
async function ownPasswords(env) {
  const map = {};
  try {
    const D = await pwTable(env);
    ((await D.prepare("SELECT name, salt, hash FROM admin_pw").all()).results || []).forEach((r) => { map[r.name] = r; });
  } catch (e) { /* no table yet: everyone uses the password from Cloudflare */ }
  return map;
}

/* returns null when the password is right, or a Response to send back */
async function checkAuth(request, env) {
  const people = adminPeople(env);
  if (!people.length) return json({ error: "The Council password has not been set up yet." }, 503);
  const given = request.headers.get("x-admin-password") || "";
  const own = await ownPasswords(env);
  let found = "";
  for (const p of people) {
    let good;
    if (!p.main && own[p.name]) good = await sameText(await hashPw(given, own[p.name].salt), own[p.name].hash);
    else good = await sameText(given, p.pw);
    if (good) found = found || p.name;
  }
  if (found) { WHO.set(request, found); return null; }
  await new Promise((r) => setTimeout(r, 700));
  return json({ error: "That password is not right." }, 401);
}

const COLS = "id, title, type, date, end, last, place, ct, prev, status, sname, semail, note, created, club, slot";
/* the special-event cards on the Special Events page that a flyer can be shown under (the ids are used in events.html) */
const SLOTS = [["fifth", "Fifth Saturday Dance"], ["festival", "Summer Festival & Salmon BBQ"]];
const validSlot = (v) => (SLOTS.some((s) => s[0] === String(v || "")) ? String(v) : "");
let tableReady = null; /* remembers which database was already prepared */
async function db(env) {
  if (tableReady !== env.DB) {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS flyers (id TEXT PRIMARY KEY, title TEXT NOT NULL, type TEXT NOT NULL, date TEXT NOT NULL, end TEXT NOT NULL DEFAULT '', last TEXT NOT NULL, place TEXT NOT NULL DEFAULT '', ct TEXT NOT NULL, prev INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'live', sname TEXT NOT NULL DEFAULT '', semail TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', club TEXT NOT NULL DEFAULT '')").run();
    /* older databases get the new columns added once */
    const have = ((await env.DB.prepare("PRAGMA table_info(flyers)").all()).results || []).map((c) => c.name);
    const wanted = { status: "TEXT NOT NULL DEFAULT 'live'", sname: "TEXT NOT NULL DEFAULT ''", semail: "TEXT NOT NULL DEFAULT ''", note: "TEXT NOT NULL DEFAULT ''", club: "TEXT NOT NULL DEFAULT ''", slot: "TEXT NOT NULL DEFAULT ''" };
    for (const k in wanted) if (have.indexOf(k) < 0) await env.DB.prepare("ALTER TABLE flyers ADD COLUMN " + k + " " + wanted[k]).run();
    tableReady = env.DB;
  }
  return env.DB;
}

async function clubNames(env) {
  const map = {};
  try { ((await (await cdb(env)).prepare("SELECT id, name FROM clubs").all()).results || []).forEach((r) => { map[r.id] = r.name; }); } catch (e) { /* no clubs yet */ }
  return map;
}
async function listFlyers(env, status, clubId) {
  status = status || "live";
  const D = await db(env);
  const today = todayPacific();
  await D.prepare("DELETE FROM flyers WHERE last < ?").bind(today).run(); /* tidy up finished events */
  const rows = (await D.prepare("SELECT " + COLS + " FROM flyers WHERE last >= ? AND status = ? AND (? = '' OR club = ?) ORDER BY date ASC, title ASC").bind(today, status, clubId || "", clubId || "").all()).results || [];
  const names = rows.some((m) => m.club) ? await clubNames(env) : {};
  return rows.map((m) => {
    const o = {
      id: m.id, title: m.title, type: m.type, date: m.date, end: m.end || "", last: m.last,
      where: m.place || "", pdf: m.ct === "application/pdf", file: "/api/flyers/" + m.id + "/file",
      preview: m.prev ? "/api/flyers/" + m.id + "/preview" : "",
      download: "/api/flyers/" + m.id + "/file?download=1",
      club: m.club ? names[m.club] || "" : "",
      clubId: m.club || "",
      slot: m.slot || "",
    };
    if (status === "pending") { o.name = m.sname; o.email = m.semail; o.note = m.note; o.sent = m.created; }
    return o;
  });
}

async function countPending(env) {
  const D = await db(env);
  const r = await D.prepare("SELECT COUNT(*) AS n FROM flyers WHERE status = 'pending' AND last >= ?").bind(todayPacific()).first();
  return (r && r.n) || 0;
}

async function saveFlyer(form, env, status, clubId) {
  const title = String(form.get("title") || "").trim().slice(0, 80);
  const type = String(form.get("type") || "");
  const date = String(form.get("date") || "");
  const end = String(form.get("end") || "");
  const where = String(form.get("where") || "").trim().slice(0, 100);
  const file = form.get("file");
  const preview = form.get("preview");
  if (!title) return json({ error: "Please type a title." }, 400);
  if (TYPES.indexOf(type) < 0) return json({ error: "Please choose a type." }, 400);
  if (!validDate(date)) return json({ error: "Please choose the event date." }, 400);
  if (end && (!validDate(end) || end < date)) return json({ error: "The last day cannot be before the event date." }, 400);
  const last = end || date;
  if (last < todayPacific()) return json({ error: "That date has already passed, so the flyer would disappear right away." }, 400);
  if (!file || typeof file === "string" || !file.size) return json({ error: "Please choose a flyer picture or PDF." }, 400);
  if (!FILE_TYPES[file.type]) return json({ error: "The flyer must be a picture (JPG, PNG) or a PDF." }, 400);
  if (file.size > MAX_BYTES) return json({ error: "That file is too big. The limit is 24 MB." }, 400);
  const slot = status === "live" && !clubId ? validSlot(form.get("slot")) : ""; /* only the webmaster can put a flyer on the Special Events page */
  let sname = "", semail = "", note = "";
  if (status === "pending") {
    sname = String(form.get("name") || "").trim().slice(0, 80);
    semail = String(form.get("email") || "").trim().slice(0, 120);
    note = String(form.get("note") || "").trim().slice(0, 300);
    if (!sname) return json({ error: "Please type your name." }, 400);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(semail)) return json({ error: "Please type a good email address so we can reach you." }, 400);
    if ((await countPending(env)) >= MAX_PENDING) return json({ error: "Many flyers are waiting for review right now. Please try again in a few days." }, 429);
  }
  const id = crypto.randomUUID().replace(/-/g, "").slice(0, 10);
  const hasPrev = file.type === "application/pdf" && preview && typeof preview !== "string" && preview.size > 0 && preview.size <= MAX_PREVIEW && preview.type === "image/jpeg";
  const exp = expiryFor(last);
  const D = await db(env);
  if (hasPrev) await env.FLYERS.put("v:" + id, await preview.arrayBuffer(), { expiration: exp });
  await env.FLYERS.put("f:" + id, await file.arrayBuffer(), { expiration: exp });
  try {
    await D.prepare("INSERT INTO flyers (id, title, type, date, end, last, place, ct, prev, created, status, sname, semail, note, club, slot) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .bind(id, title, type, date, end, last, where, file.type, hasPrev ? 1 : 0, new Date().toISOString(), status, sname, semail, note, clubId || "", slot).run();
  } catch (e) {
    await env.FLYERS.delete("f:" + id); await env.FLYERS.delete("v:" + id);
    return json({ error: "Could not save the flyer. Please try again." }, 500);
  }
  return json({ ok: true, id });
}

/* admin: change the details of a flyer that is already posted (or waiting), without deleting it */
async function updateFlyer(request, env, id) {
  let form;
  try { form = await request.formData(); } catch (e) { return json({ error: "Could not read the form." }, 400); }
  const D = await db(env);
  const old = await D.prepare("SELECT " + COLS + " FROM flyers WHERE id = ?").bind(id).first();
  if (!old) return json({ error: "That flyer is no longer on the website. It may have been taken down or finished." }, 404);
  const title = String(form.get("title") || "").trim().slice(0, 80);
  const type = String(form.get("type") || "");
  const date = String(form.get("date") || "");
  const end = String(form.get("end") || "");
  const where = String(form.get("where") || "").trim().slice(0, 100);
  const file = form.get("file");
  const preview = form.get("preview");
  if (!title) return json({ error: "Please type a title." }, 400);
  if (TYPES.indexOf(type) < 0) return json({ error: "Please choose a type." }, 400);
  if (!validDate(date)) return json({ error: "Please choose the event date." }, 400);
  if (end && (!validDate(end) || end < date)) return json({ error: "The last day cannot be before the event date." }, 400);
  const last = end || date;
  if (last < todayPacific()) return json({ error: "That date has already passed, so the flyer would disappear right away." }, 400);
  let club = old.club || "";
  if (form.has("club")) {
    club = String(form.get("club") || "");
    if (club && !(await clubNames(env))[club]) return json({ error: "That club was not found." }, 400);
  }
  let slot = old.slot || "";
  if (form.has("slot")) slot = validSlot(form.get("slot"));
  const newFile = file && typeof file !== "string" && file.size > 0;
  if (newFile) {
    if (!FILE_TYPES[file.type]) return json({ error: "The flyer must be a picture (JPG, PNG) or a PDF." }, 400);
    if (file.size > MAX_BYTES) return json({ error: "That file is too big. The limit is 24 MB." }, 400);
  }
  const exp = expiryFor(last);
  let ct = old.ct, prev = old.prev ? 1 : 0;
  if (newFile) {
    const hasPrev = file.type === "application/pdf" && preview && typeof preview !== "string" && preview.size > 0 && preview.size <= MAX_PREVIEW && preview.type === "image/jpeg";
    if (hasPrev) await env.FLYERS.put("v:" + id, await preview.arrayBuffer(), { expiration: exp });
    else await env.FLYERS.delete("v:" + id);
    await env.FLYERS.put("f:" + id, await file.arrayBuffer(), { expiration: exp });
    ct = file.type; prev = hasPrev ? 1 : 0;
  } else if (last !== old.last) {
    /* the dates moved: give the stored picture the matching clean-up day */
    const f = await env.FLYERS.get("f:" + id, "arrayBuffer");
    if (f) await env.FLYERS.put("f:" + id, f, { expiration: exp });
    if (old.prev) { const v = await env.FLYERS.get("v:" + id, "arrayBuffer"); if (v) await env.FLYERS.put("v:" + id, v, { expiration: exp }); }
  }
  await D.prepare("UPDATE flyers SET title = ?, type = ?, date = ?, end = ?, last = ?, place = ?, ct = ?, prev = ?, club = ?, slot = ? WHERE id = ?")
    .bind(title, type, date, end, last, where, ct, prev, club, slot, id).run();
  return json({ ok: true });
}

async function addFlyer(request, env) {
  let form;
  try { form = await request.formData(); } catch (e) { return json({ error: "Could not read the form." }, 400); }
  return saveFlyer(form, env, "live");
}

/* the public "send us a flyer" form: flyers wait for approval before anyone can see them */
async function submitFlyer(request, env) {
  if (Number(request.headers.get("content-length") || 0) > 32 * 1024 * 1024) return json({ error: "That file is too big. The limit is 24 MB." }, 413);
  let form;
  try { form = await request.formData(); } catch (e) { return json({ error: "Could not read the form." }, 400); }
  if (String(form.get("website") || "")) return json({ ok: true }); /* hidden trap field: only robots fill it in */
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const key = "rl:" + ip + ":" + Math.floor(Date.now() / 3600000);
  const used = Number(await env.FLYERS.get(key)) || 0;
  if (used >= 5) return json({ error: "That is a lot of flyers from one device. Please try again in an hour." }, 429);
  if (env.TURNSTILE_SECRET) {
    const body = new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: String(form.get("cf-turnstile-response") || ""), remoteip: ip });
    let ok = false;
    try {
      const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body });
      ok = !!((await r.json()).success);
    } catch (e) { ok = false; }
    if (!ok) return json({ error: "Please tick the box that shows you are not a robot, then try again." }, 400);
  }
  const res = await saveFlyer(form, env, "pending");
  if (res.status === 200) await env.FLYERS.put(key, String(used + 1), { expirationTtl: 3600 });
  return res;
}

/* ---------- email (through Resend) ---------- */
/* NOTIFY_EMAIL may hold up to three addresses, separated by commas */
function notifyList(env) {
  const seen = [];
  String(env.NOTIFY_EMAIL || "").split(/[,;\s]+/).forEach((a) => {
    a = a.trim();
    if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(a) && seen.indexOf(a.toLowerCase()) < 0) seen.push(a.toLowerCase());
  });
  return seen.slice(0, 3);
}
async function sendEmail(env, subject, text, replyTo, attachments) {
  const to = notifyList(env);
  if (!env.RESEND_API_KEY || !to.length) throw new Error("Email is not set up yet. Add the secrets RESEND_API_KEY and NOTIFY_EMAIL.");
  const msg = { from: "Spokane Council Website <onboarding@resend.dev>", to, subject, text };
  if (replyTo) msg.reply_to = replyTo;
  if (attachments && attachments.length) msg.attachments = attachments;
  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { authorization: "Bearer " + env.RESEND_API_KEY, "content-type": "application/json" },
    body: JSON.stringify(msg),
  });
  if (!r.ok) throw new Error("The email service said: " + (await r.text()).slice(0, 300));
}

/* the Contact page form: emailed to the Council addresses. If email is not working, the page falls back to its older route. */
const CONTACT_TOPICS = ["General question", "Learn to dance", "Clubs or lessons", "Dances or calendar", "Photos or the gallery", "Website feedback"];
async function submitContact(request, env) {
  let d;
  try { d = await request.json(); } catch (e) { return json({ error: "Could not read the form." }, 400); }
  if (String(d._honey || "")) return json({ ok: true }); /* hidden trap field: only robots fill it in */
  const clean = (v, n) => String(v || "").replace(/[\r\n]+/g, " ").trim().slice(0, n);
  const first = clean(d.first, 60), last = clean(d.last, 60), email = clean(d.email, 120), phone = clean(d.phone, 40);
  const topic = CONTACT_TOPICS.indexOf(d.topic) >= 0 ? d.topic : "General question";
  const message = String(d.message || "").replace(/\r\n/g, "\n").trim().slice(0, 5000);
  if (!first || !last || !message) return json({ error: "Please fill in your name, email and message." }, 400);
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json({ error: "Please check your email address." }, 400);
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const key = "rlc:" + ip + ":" + Math.floor(Date.now() / 3600000);
  const used = Number(await env.FLYERS.get(key)) || 0;
  if (used >= 5) return json({ error: "That is a lot of messages from one device. Please try again in an hour." }, 429);
  try {
    await sendEmail(env, "Website message: " + topic + " (" + first + " " + last + ")",
      "A message came in through the Contact page.\n\nFrom: " + first + " " + last + "\nEmail: " + email + "\nPhone: " + (phone || "(not given)") + "\nAbout: " + topic + "\n\n" + message + "\n\n---\nPress Reply to answer " + first + " directly.", email);
  } catch (e) {
    console.error("Contact form email failed: " + e.message);
    return json({ error: "email-unavailable" }, 503);
  }
  await env.FLYERS.put(key, String(used + 1), { expirationTtl: 3600 });
  return json({ ok: true });
}

function adminLink(env) { return String(env.SITE_URL || SITE_FALLBACK).replace(/\/+$/, "") + "/admin"; }

function pacificHour() {
  return Number(new Intl.DateTimeFormat("en-US", { timeZone: TZ, hour: "numeric", hourCycle: "h23" }).format(new Date()));
}

/* runs at 03:00 and 04:00 UTC; only the run that lands on 8 pm Spokane time does anything */
async function dailyCheck(env) {
  if (pacificHour() !== 20) return;
  const n = await countPending(env);
  if (!n) return; /* nothing waiting: no email */
  await sendEmail(env,
    n + (n === 1 ? " flyer is" : " flyers are") + " waiting for approval",
    "Hello,\n\n" + n + (n === 1 ? " flyer is" : " flyers are") + " waiting for approval on the Spokane Area Council website.\n\n" +
    "Open the private page, enter the Council password, and tap Approve or Reject:\n" + adminLink(env) + "\n\n" +
    "You get this email once a day, at 8 pm, and only when something is waiting.");
}

/* ---------- weekly backup ---------- */
/* Sunday at 8 pm Spokane time: the information kept in the database is emailed to the Council addresses as one file.
   Passwords, private links and their fingerprints are left out. Flyer files and gallery photos are not in it. */
const BACKUP_LEFT_OUT = ["token", "lsalt", "lhash", "lkey"];
function pacificWeekday() {
  return new Intl.DateTimeFormat("en-US", { timeZone: TZ, weekday: "short" }).format(new Date());
}
async function buildBackup(env) {
  const D = await cdb(env);
  await fdb(env);
  await pdb(env);
  const want = [
    ["clubs", "SELECT * FROM clubs ORDER BY pos, name"],
    ["lessons", "SELECT * FROM lessons ORDER BY id"],
    ["faq", "SELECT * FROM faq ORDER BY pos, id"],
    ["photos", "SELECT * FROM photos ORDER BY created"],
    ["flyers", "SELECT * FROM flyers ORDER BY date"],
  ];
  const tables = {}, counts = {};
  for (const w of want) {
    const rows = ((await D.prepare(w[1]).all()).results || []).map((r) => {
      const o = {};
      for (const k in r) if (BACKUP_LEFT_OUT.indexOf(k) < 0) o[k] = r[k];
      return o;
    });
    tables[w[0]] = rows;
    counts[w[0]] = rows.length;
  }
  const made = new Date().toISOString();
  const body = JSON.stringify({
    about: "Backup of the Spokane Area Council website information. Passwords and private links are not included. Flyer files and gallery photos are not included.",
    made, counts, tables,
  }, null, 1);
  return { body, counts, made };
}
function toBase64(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 8192) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
  return btoa(bin);
}
async function emailBackup(env) {
  const b = await buildBackup(env);
  const day = todayPacific();
  const c = b.counts;
  await sendEmail(env, "Weekly backup of the Council website (" + day + ")",
    "Hello,\n\nThis is the weekly backup of the information on the Spokane Area Council website. The file is attached. Please keep it somewhere safe, and keep a few of the older ones.\n\n" +
    "In this backup: " + c.clubs + " clubs, " + c.lessons + " beginner lessons, " + c.faq + " FAQ answers, " + c.photos + " gallery photo records, and " + c.flyers + " flyer records.\n\n" +
    "It contains club and flyer contact details, so please do not post it publicly.\n\n" +
    "What is not in it: the flyer files and uploaded gallery photos themselves (keep the originals), and club passwords and private links (new ones can be made on the admin page if the site ever has to be rebuilt).\n\n" +
    "To restore from a backup, send the file to whoever looks after the website.\n\n" +
    "You get this email every Sunday at 8 pm. You can also make one any time on the admin page, under Backup.",
    null, [{ filename: "council-website-backup-" + day + ".json", content: toBase64(b.body) }]);
}

const EXT = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp", "image/gif": "gif", "application/pdf": "pdf" };

async function sendFile(id, env, kind, download, admin) {
  if (!/^[a-f0-9]{6,20}$/.test(id)) return new Response("Not found", { status: 404 });
  const D = await db(env);
  const meta = await D.prepare("SELECT title, ct, last, prev, status FROM flyers WHERE id = ?").bind(id).first();
  if (!meta || meta.last < todayPacific()) return new Response("Not found", { status: 404 });
  if (meta.status !== "live" && !admin) return new Response("Not found", { status: 404 }); /* waiting flyers are private */
  let ct = meta.ct;
  const key = kind === "preview" ? "v:" + id : "f:" + id;
  if (kind === "preview") { if (!meta.prev) return new Response("Not found", { status: 404 }); ct = "image/jpeg"; }
  const body = await env.FLYERS.get(key, { type: "arrayBuffer" });
  if (!body) return new Response("Not found", { status: 404 });
  const headers = { "content-type": ct, "cache-control": meta.status === "live" ? "public, max-age=60" : "private, no-store", "x-content-type-options": "nosniff" };
  if (ct !== "application/pdf") headers["content-security-policy"] = "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox";
  if (download) {
    const name = (String(meta.title || "flyer").replace(/[^A-Za-z0-9 _-]/g, "").trim().replace(/\s+/g, "-") || "flyer") + "." + (EXT[ct] || "bin");
    headers["content-disposition"] = 'attachment; filename="' + name + '"';
  }
  return new Response(body, { headers });
}


/* ================= FAQ PAGE ================= */
const SEED_FAQ = [{"g": "Getting started", "q": "Do I need a partner?", "a": "No. Many people come on their own, and experienced dancers are happy to dance with newcomers. Singles are always welcome."}, {"g": "Getting started", "q": "Do I need any experience?", "a": "None at all. Lessons start at the very beginning, so all you need is a willingness to have fun and laugh at your mistakes."}, {"g": "Getting started", "q": "What should I wear?", "a": "Dress casually and wear comfortable shoes you can move in. Western wear is fun but never required."}, {"g": "Getting started", "q": "How old do I have to be?", "a": "All ages are welcome. Children under 14 must have a parent/guardian present."}, {"g": "Getting started", "q": "Is square dancing good exercise?", "a": "Yes. A typical night adds up to about 9,000 to 10,000 steps, and because you’re listening and remembering the calls, it exercises your mind too."}, {"g": "Lessons", "q": "When do lessons start?", "a": "Sequential lessons usually start in September and January every year. Some clubs offer different start dates. {NEXT_LESSONS} See the [Learn to dance](learn.html) table for nights, times and locations."}, {"g": "Lessons", "q": "How much do lessons cost?", "a": "Each club sets its own price. The classes listed run about $5 to $7 per lesson, and some clubs offer a discount if a series of lessons is paid in full. Check the [class table](learn.html), or ask the club if a price isn’t listed."}, {"g": "Lessons", "q": "Can I join after lessons have started?", "a": "Lessons build on each other, so it’s best to start at the beginning. Try to come within the first two weeks of a class, and check with the club if you’re later than that."}, {"g": "Lessons", "q": "How long does it take to learn?", "a": "It depends on the club. Lessons are taught in a series, such as the 12-week series at Valley Cross Trailers, so ask the club how long its series runs."}, {"g": "Lessons", "q": "What do Mainstream and Plus mean?", "a": "They are levels of square dancing. Mainstream is the basic program that beginners learn first. Plus builds on Mainstream with additional calls."}, {"g": "Dances & clubs", "q": "What’s the difference between square, round and line dancing, and clogging?", "a": "**Square dancing** is danced in groups of four couples, with a caller telling you which moves to do. **Round dancing** is partner dancing to choreographed routines announced by a cuer. **Line dancing** is done solo, in rows, repeating a pattern of steps. **Clogging** is a lively style that focuses on rhythmic footwork."}, {"g": "Dances & clubs", "q": "Where and when are dances held?", "a": "Each club has its own dance night, usually on the same night each month. Check the [Calendar](calendar.html) page, and confirm with the club before you go, since dates can shift."}, {"g": "Dances & clubs", "q": "How do I find a club near me?", "a": "Browse the [Area Clubs](clubs.html) page, or use the [locations map](clubs.html#halls), then click **Find a dance** in any pin’s pop-up to search for clubs near you."}, {"g": "Dances & clubs", "q": "What is the Fifth Saturday dance?", "a": "In months with five Saturdays, the Spokane Area Council hosts a dance that everyone is welcome to attend."}, {"g": "Dances & clubs", "q": "What is the Summer Festival & Salmon BBQ?", "a": "It’s an August event at the Western Dance Center, hosted by the Western Dance Association."}, {"g": "About the Council", "q": "What is the Spokane Area Council?", "a": "The Council is the Spokane-area governing body for local square, round and other folk dance organizations. We’re part of the Square & Folk Dance Federation of Washington, and this site helps you find lessons, dances and clubs."}, {"g": "About the Council", "q": "I’m a club officer. How do I update my club’s information?", "a": "Sign in on the [club members’ page](/club) with the login the Council gave your club. You can update your club’s information, lesson times and flyers there. Don’t have a login yet? [Contact us](contact.html) and we’ll set one up."}];
const MAX_FAQ = 60;
let faqReady = null;
async function fdb(env) {
  if (faqReady !== env.DB) {
    const had = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'faq'").first();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS faq (id INTEGER PRIMARY KEY AUTOINCREMENT, grp TEXT NOT NULL, q TEXT NOT NULL, a TEXT NOT NULL, pos INTEGER NOT NULL DEFAULT 0)").run();
    if (!had) {
      let i = 0;
      for (const f of SEED_FAQ) await env.DB.prepare("INSERT INTO faq (grp, q, a, pos) VALUES (?, ?, ?, ?)").bind(f.g, f.q, f.a, i++).run();
    }
    faqReady = env.DB;
  }
  return env.DB;
}
async function listFaq(env) {
  const D = await fdb(env);
  return ((await D.prepare("SELECT grp AS g, q, a FROM faq ORDER BY pos ASC, id ASC").all()).results || []);
}
function faqEsc(s) { return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }
const FAQ_URL = /^(https?:\/\/|mailto:|tel:|\/|#|[a-z0-9_-]+\.html)[^\s"'<>]*$/i;
function faqAnswerHtml(text) {
  return String(text).split(/\n\s*\n/).map((para) => {
    let t = faqEsc(para.trim());
    t = t.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (m, label, url) => {
      if (!FAQ_URL.test(url)) return m;
      const ext = /^https?:/i.test(url);
      return '<a href="' + url + '"' + (ext ? ' target="_blank" rel="noopener"' : "") + ">" + label + "</a>";
    });
    t = t.replace(/\*\*(.+?)\*\*/g, "<b>$1</b>");
    t = t.replace(/\{NEXT_LESSONS\}/g, "<!--NEXTL3--><!--/NEXTL3-->");
    return "<p>" + t.replace(/\n/g, "<br>") + "</p>";
  }).join("");
}
function renderFaq(rows) {
  const groups = [];
  rows.forEach((r) => {
    let g = groups.find((x) => x.name === r.g);
    if (!g) { g = { name: r.g, items: [] }; groups.push(g); }
    g.items.push(r);
  });
  return groups.map((g) => '<div class="faqgroup"><h3>' + faqEsc(g.name) + "</h3>\n" + g.items.map((r) => '<details class="faq"><summary>' + faqEsc(r.q) + '</summary><div class="ans">' + faqAnswerHtml(r.a) + "</div></details>").join("\n") + "\n</div>").join("\n");
}
function fillFaq(html, rows) {
  if (!rows || !rows.length) return html;
  return html.replace(/(<!--FAQ-START-->)[\s\S]*?(<!--FAQ-END-->)/, (m, a, b) => a + renderFaq(rows) + b);
}
function parseFaq(list) {
  if (!Array.isArray(list) || !list.length || list.length > MAX_FAQ) return { error: "Please keep between 1 and " + MAX_FAQ + " questions." };
  const out = [];
  for (const f of list) {
    const g = clean(f && f.g, 60), q = clean(f && f.q, 200), a = String((f && f.a) || "").replace(/\r/g, "").trim().slice(0, 4000);
    if (!g || !q || !a) return { error: "Every question needs a group, a question and an answer." };
    out.push({ g, q, a });
  }
  return { list: out };
}

/* ================= PHOTO GALLERY ================= */
const MAX_PHOTOS = 400, MAX_PHOTO_BYTES = 8 * 1024 * 1024, MAX_THUMB_BYTES = 1024 * 1024;
const PHOTO_TYPES = { "image/jpeg": 1, "image/png": 1, "image/webp": 1 };
let photoReady = null;
async function pdb(env) {
  if (photoReady !== env.DB) {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS photos (id TEXT PRIMARY KEY, caption TEXT NOT NULL DEFAULT '', alt TEXT NOT NULL DEFAULT '', w INTEGER NOT NULL DEFAULT 0, h INTEGER NOT NULL DEFAULT 0, ct TEXT NOT NULL DEFAULT 'image/jpeg', created TEXT NOT NULL)").run();
    photoReady = env.DB;
  }
  return env.DB;
}
function photoRow(r) {
  return { id: r.id, caption: r.caption || "", alt: r.alt || r.caption || "", w: r.w || 0, h: r.h || 0, thumb: "/api/photos/" + r.id + "/thumb", full: "/api/photos/" + r.id + "/full" };
}
async function listPhotos(env) {
  const D = await pdb(env);
  return ((await D.prepare("SELECT id, caption, alt, w, h FROM photos ORDER BY created DESC, id").all()).results || []).map(photoRow);
}
async function addPhoto(request, env) {
  let form;
  try { form = await request.formData(); } catch (e) { return json({ error: "That upload did not arrive. Please try again." }, 400); }
  const file = form.get("file"), thumb = form.get("thumb");
  if (!file || typeof file === "string" || !file.size) return json({ error: "Please choose a picture." }, 400);
  if (!PHOTO_TYPES[file.type]) return json({ error: "Please choose a JPG, PNG or WebP picture." }, 400);
  if (file.size > MAX_PHOTO_BYTES) return json({ error: "That picture is too big (limit 8 MB)." }, 400);
  if (thumb && (typeof thumb === "string" || thumb.size > MAX_THUMB_BYTES || !PHOTO_TYPES[thumb.type])) return json({ error: "The small version of the picture was not accepted." }, 400);
  const D = await pdb(env);
  const n = (await D.prepare("SELECT COUNT(*) AS n FROM photos").first()).n;
  if (n >= MAX_PHOTOS) return json({ error: "The gallery is full (" + MAX_PHOTOS + " pictures). Please delete some first." }, 400);
  const id = crypto.randomUUID().replace(/-/g, "").slice(0, 12);
  const dim = (v) => Math.max(0, Math.min(10000, parseInt(String(form.get(v) || "0"), 10) || 0));
  await env.FLYERS.put("p:" + id, await file.arrayBuffer());
  await env.FLYERS.put("t:" + id, thumb ? await thumb.arrayBuffer() : await file.arrayBuffer());
  const caption = clean(form.get("caption"), 160);
  await D.prepare("INSERT INTO photos (id, caption, alt, w, h, ct, created) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(id, caption, caption, dim("w"), dim("h"), file.type, new Date().toISOString()).run();
  return json({ ok: true, id });
}
async function sendPhoto(id, env, kind) {
  if (!/^[a-f0-9]{12}$/.test(id)) return new Response("Not found", { status: 404 });
  const D = await pdb(env);
  const meta = await D.prepare("SELECT ct FROM photos WHERE id = ?").bind(id).first();
  if (!meta) return new Response("Not found", { status: 404 });
  const body = await env.FLYERS.get((kind === "thumb" ? "t:" : "p:") + id, { type: "arrayBuffer" });
  if (!body) return new Response("Not found", { status: 404 });
  return new Response(body, { headers: { "content-type": meta.ct, "cache-control": "public, max-age=86400", "x-content-type-options": "nosniff", "content-security-policy": "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox" } });
}

/* ================= CLUBS ================= */
/* The dance halls. Each club picks from this list, so every hall name links to the same map address. */
const HALLS = [
  { id: "wdc", short: "Spokane Valley", name: "Western Dance Center", street: "1901 N Sullivan Rd", city: "Spokane Valley, WA 99216" },
  { id: "nsdc", short: "Spokane", name: "North Spokane Dance Center", street: "7424 N Freya St", city: "Spokane, WA 99217" },
  { id: "esg", short: "Spokane Valley", name: "East Spokane Grange", street: "1621 N Park Rd", city: "Spokane Valley, WA 99212" },
  { id: "hfc", short: "Coeur d\u2019Alene", name: "Harding Family Center", street: "411 N 15th St", city: "Coeur d’Alene, ID 83814" },
  { id: "sph", short: "Sandpoint, ID", name: "Sandpoint Community Hall", street: "204 S 1st Ave", city: "Sandpoint, ID" },
  { id: "twc", short: "Clarkston, WA", name: "Twin City Square & Round Dance Center", street: "2130 5th Ave", city: "Clarkston, WA 99403", own: "twin-city-twirlers" },
];
const KINDS = [["square", "Square"], ["round", "Round"], ["line", "Line"], ["clog", "Clogging"]];
/* The clubs as they were when this feature was built. Used once, to fill an empty table. */
const SEED_LESSONS = [{"club":"diamond-squares","dow":0,"starts":"from Jan 4","time":"7–9 pm","cls":"Round dance basics","hall":"wdc","other":"","cost":"$7 / lesson","deal":""},{"club":"wild-rose-ramblers","dow":1,"starts":"from Jan 5","time":"6:30–8:30 pm","cls":"Beginner / refresher square dance","hall":"nsdc","other":"","cost":"$5 / lesson","deal":""},{"club":"hoodoo-valley-hoedowners","dow":1,"starts":"from Jan 5","time":"","cls":"Beginning square dance","hall":"sph","other":"","cost":"Ask the club","deal":""},{"club":"model-t-squares","dow":2,"starts":"from Jan 13","time":"7–8:30 pm","cls":"Beginning square dance. Plus class at 6 pm, also from Jan 13, for strong Mainstream dancers","hall":"nsdc","other":"","cost":"$5 / lesson","deal":""},{"club":"star-shooters","dow":2,"starts":"from Jan 20","time":"7–8:30 pm","cls":"Beginning square dance","hall":"wdc","other":"","cost":"Ask the club","deal":""},{"club":"valley-cross-trailers","dow":3,"starts":"from Jan 7","time":"7–8:30 pm","cls":"Beginning square dance","hall":"wdc","other":"","cost":"$7 per person per lesson or $70 for 12 weeks","deal":"First lesson is free"},{"club":"coeurly-qs","dow":3,"starts":"January","time":"6:30–8 pm","cls":"Beginning Mainstream square dance","hall":"hfc","other":"","cost":"$5 / lesson","deal":""}];
const SEED = [{"id":"coeurly-qs","name":"Coeurly Qs","kind":"square","style":"Mainstream squares","sched":"1st Saturday","halls":["hfc"],"other":"","site":""},{"id":"wild-rose-ramblers","name":"Wild Rose Ramblers","kind":"square","style":"Square dance","sched":"1st Saturday","halls":["nsdc"],"other":"","site":"https://wildroseramblers.org/"},{"id":"diamond-squares","name":"Diamond Squares","kind":"square","style":"Mainstream squares","sched":"2nd Saturday","halls":["wdc"],"other":"","site":""},{"id":"model-t-squares","name":"Model T Squares","kind":"square","style":"Mainstream squares","sched":"3rd Saturday","halls":["nsdc"],"other":"","site":""},{"id":"star-shooters","name":"Star Shooters","kind":"square","style":"Mainstream squares","sched":"4th Saturday","halls":["wdc"],"other":"","site":""},{"id":"valley-cross-trailers","name":"Valley Cross Trailers","kind":"square","style":"Plus (3rd Fri) and Mainstream (4th Fri)","sched":"Fridays","halls":["wdc"],"other":"","site":""},{"id":"octoplus","name":"Octoplus","kind":"square","style":"Plus Squares DBD Workshop/Dance","sched":"Tuesdays, year-round","halls":["esg"],"other":"","site":""},{"id":"hoodoo-valley-hoedowners","name":"Hoodoo Valley Hoedowners","kind":"square","style":"Mainstream squares","sched":"Dates vary, contact club","halls":["sph"],"other":"","site":""},{"id":"twin-city-twirlers","name":"Twin City Twirlers","kind":"square round","style":"Mainstream squares and rounds","sched":"1st & 3rd Saturdays","halls":["twc"],"other":"","site":"http://www.twincitytwirlers.com/"},{"id":"roundup-workshop","name":"Roundup Workshop","kind":"round","style":"Round dance","sched":"Tuesdays","halls":["wdc"],"other":"","site":""},{"id":"spokane-carousels","name":"Spokane Carousels","kind":"round","style":"Round dance","sched":"First three Thursdays","halls":["esg"],"other":"","site":""},{"id":"wag-arounds","name":"Wag Arounds","kind":"round","style":"Round dance, Phases 2–5","sched":"1st Sunday and 2nd Friday","halls":["wdc"],"other":"","site":""},{"id":"jamm-country-line-dancers","name":"JAMM Country Line Dancers","kind":"line","style":"Western line dancing","sched":"Mon, Tue and Fri","halls":["nsdc","wdc"],"other":"","site":"https://www.jammcountrylinedancing.com/"},{"id":"heart-beats","name":"Heart Beats","kind":"clog","style":"Clogging","sched":"Wednesday mornings","halls":[],"other":"Deer Park, WA","site":""}];

const CLUB_COLS = "id, name, kind, style, sched, halls, other, site, phone, email, note, token, pos, updated, by, lemail, lsalt, lhash, lmust, llast, lkey, lkeyat, lkeylast";
let clubsReady = null;
async function cdb(env) {
  const D = await db(env);
  if (clubsReady !== env.DB) {
    const had = await D.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'clubs'").first();
    await D.prepare("CREATE TABLE IF NOT EXISTS clubs (id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT '', style TEXT NOT NULL DEFAULT '', sched TEXT NOT NULL DEFAULT '', halls TEXT NOT NULL DEFAULT '', other TEXT NOT NULL DEFAULT '', site TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', token TEXT NOT NULL, pos INTEGER NOT NULL DEFAULT 0, updated TEXT NOT NULL DEFAULT '', by TEXT NOT NULL DEFAULT '')").run();
    const have = ((await D.prepare("PRAGMA table_info(clubs)").all()).results || []).map((c) => c.name);
    const more = { by: "TEXT NOT NULL DEFAULT ''", lemail: "TEXT NOT NULL DEFAULT ''", lsalt: "TEXT NOT NULL DEFAULT ''", lhash: "TEXT NOT NULL DEFAULT ''", lmust: "INTEGER NOT NULL DEFAULT 0", llast: "TEXT NOT NULL DEFAULT ''", lkey: "TEXT NOT NULL DEFAULT ''", lkeyat: "TEXT NOT NULL DEFAULT ''", lkeylast: "TEXT NOT NULL DEFAULT ''" };
    for (const k in more) if (have.indexOf(k) < 0) await D.prepare("ALTER TABLE clubs ADD COLUMN " + k + " " + more[k]).run();
    const hadLessons = await D.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'lessons'").first();
    await D.prepare("CREATE TABLE IF NOT EXISTS lessons (id INTEGER PRIMARY KEY AUTOINCREMENT, club TEXT NOT NULL, dow INTEGER NOT NULL, starts TEXT NOT NULL DEFAULT '', time TEXT NOT NULL DEFAULT '', cls TEXT NOT NULL, hall TEXT NOT NULL DEFAULT '', other TEXT NOT NULL DEFAULT '', cost TEXT NOT NULL DEFAULT '', deal TEXT NOT NULL DEFAULT '')").run();
    const lhave = ((await D.prepare("PRAGMA table_info(lessons)").all()).results || []).map((c) => c.name);
    if (lhave.indexOf("kind") < 0) await D.prepare("ALTER TABLE lessons ADD COLUMN kind TEXT NOT NULL DEFAULT ''").run();
    if (!hadLessons) {
      for (const l of SEED_LESSONS) {
        await D.prepare("INSERT INTO lessons (club, dow, starts, time, cls, hall, other, cost, deal, kind) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(l.club, l.dow, l.starts, l.time, l.cls, l.hall, l.other, l.cost, l.deal, lessonKind(l)).run();
      }
    }
    if (!had) {
      for (let i = 0; i < SEED.length; i++) {
        const s = SEED[i];
        await D.prepare("INSERT OR IGNORE INTO clubs (id, name, kind, style, sched, halls, other, site, token, pos, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
          .bind(s.id, s.name, s.kind, s.style, s.sched, s.halls.join(","), s.other, s.site, newToken(), i + 1, "").run();
      }
    }
    clubsReady = env.DB;
  }
  return D;
}

function newToken() {
  const b = new Uint8Array(24);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => "abcdefghijklmnopqrstuvwxyz234567"[x % 32]).join("");
}
function rowToClub(r, withKey) {
  const c = {
    id: r.id, name: r.name, kind: r.kind, style: r.style, sched: r.sched,
    halls: r.halls ? r.halls.split(",").filter(Boolean) : [],
    other: r.other, site: r.site, phone: r.phone, email: r.email, note: r.note,
  };
  if (withKey) { c.updated = r.updated; c.by = r.by || ""; c.login = r.lemail || ""; c.hasPw = !!r.lhash; c.must = !!r.lmust; c.last = r.llast || ""; c.hasKey = !!r.lkey; c.keyAt = r.lkeyat || ""; c.keyLast = r.lkeylast || ""; }
  return c;
}
async function listClubs(env, withKey) {
  const D = await cdb(env);
  const rows = (await D.prepare("SELECT " + CLUB_COLS + " FROM clubs ORDER BY pos ASC, name ASC").all()).results || [];
  return rows.map((r) => rowToClub(r, withKey));
}
async function getClubBy(env, col, val) {
  const D = await cdb(env);
  const r = await D.prepare("SELECT " + CLUB_COLS + " FROM clubs WHERE " + col + " = ?").bind(String(val)).first();
  return r ? rowToClub(r, true) : null;
}

/* ---- checking what a club typed ---- */
function clean(s, n) { return String(s == null ? "" : s).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, n); }
function cleanSite(s) {
  s = clean(s, 200);
  if (!s) return "";
  if (!/^https?:\/\//i.test(s)) s = "https://" + s;
  try {
    const u = new URL(s);
    if (!/^https?:$/.test(u.protocol) || u.hostname.indexOf(".") < 1 || /\s/.test(s)) return null;
    return u.href;
  } catch (e) { return null; }
}
function parseClub(b, isAdmin) {
  b = b && typeof b === "object" ? b : {};
  const f = {};
  f.style = clean(b.style, 60);
  if (!f.style) return { error: "Please say what kind of dancing the club does, for example Mainstream squares." };
  f.sched = clean(b.sched, 60);
  const hs = Array.isArray(b.halls) ? b.halls : [];
  f.halls = HALLS.filter((h) => hs.indexOf(h.id) > -1).map((h) => h.id);
  f.other = clean(b.other, 80);
  const site = cleanSite(b.site);
  if (site === null) return { error: "That website address does not look right. Please check it, for example mydanceclub.org" };
  f.site = site;
  f.phone = clean(b.phone, 30);
  if (f.phone && (!/^[0-9 ()+.\-x#]+$/i.test(f.phone) || f.phone.replace(/\D/g, "").length < 7)) return { error: "That phone number does not look right. Please use numbers like (509) 555-0123." };
  f.email = clean(b.email, 120);
  if (f.email && !/^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(f.email)) return { error: "That email address does not look right." };
  f.note = clean(b.note, 200);
  if (isAdmin) {
    f.name = clean(b.name, 60);
    if (!f.name) return { error: "Please give the club a name." };
    const ks = Array.isArray(b.kind) ? b.kind : String(b.kind || "").split(" ");
    f.kind = KINDS.filter((k) => ks.indexOf(k[0]) > -1).map((k) => k[0]).join(" ");
    if (!f.kind) return { error: "Please choose at least one kind of dancing (Square, Round, Line or Clogging)." };
  }
  return { f };
}
async function readJson(request) {
  const text = await request.text();
  if (text.length > 14000) return null;
  try { return JSON.parse(text); } catch (e) { return null; }
}
function slugify(s) { return clean(s, 60).toLowerCase().replace(/&/g, " and ").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "club"; }

/* ---- drawing the Clubs page ---- */
function hesc(s) { return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function dirUrl(q) { return "https://www.google.com/maps/dir/?api=1&amp;destination=" + encodeURIComponent(q).replace(/'/g, "%27"); }
const NEW_TAB_DIR = '<span class="sr"> (directions, opens in a new tab)</span>';
function dirLink(q, text, cls, title) {
  return '<a ' + (cls ? 'class="' + cls + '" ' : "") + 'href="' + dirUrl(q) + '" target="_blank" rel="noopener"' + (title ? ' title="' + hesc(title) + '"' : "") + ">" + hesc(text) + NEW_TAB_DIR + "</a>";
}
/* a hall's name is a link to its directions, except a hall owned by a club (Twin City) goes to that club's website, and except the Western Dance Center, whose name goes to the WDA calendar (its address still links to directions) */
function hallNameLink(h, ownerSite) {
  if (ownerSite) return '<a href="' + hesc(ownerSite) + '" target="_blank" rel="noopener" title="Visit the club website">' + hesc(h.name) + '<span class="sr"> (club website, opens in a new tab)</span></a>';
  if (h.id === "wdc") return '<a href="wda-calendar.html" title="See the Western Dance Association calendar">' + hesc(h.name) + '<span class="sr"> (WDA calendar)</span></a>';
  return dirLink(hallQuery(h), h.name, "", "Get directions to " + h.name);
}
function hallQuery(h) { return h.name + ", " + h.street + ", " + h.city; }
function siteLabel(u) { return u.replace(/^https?:\/\//i, "").replace(/^www\./i, "").replace(/\/+$/, ""); }
function telHref(p) {
  const d = p.replace(/[^0-9+]/g, "");
  if (d.charAt(0) === "+") return d;
  const n = d.replace(/\D/g, "");
  return n.length === 10 ? "+1" + n : n.length === 11 && n.charAt(0) === "1" ? "+" + n : n;
}
function renderClubs(clubs) {
  const byId = {};
  HALLS.forEach((h) => { byId[h.id] = h; });
  const ownerSite = (h) => { const o = h.own && clubs.find((c) => c.id === h.own); return o && o.site ? o.site : ""; };
  let cards = "";
  clubs.forEach((c) => {
    const hs = c.halls.filter((id) => byId[id]);
    let where = "";
    hs.forEach((id) => {
      const h = byId[id];
      where += '<span class="hall">' + hallNameLink(h, ownerSite(h)) +
        '<span class="addr">' + dirLink(hallQuery(h), h.street + ", " + h.city, "addrlink") + "</span></span>";
    });
    if (c.other) where += '<span class="hall">' + dirLink(c.other, c.other, "", "Get directions to " + c.other) + "</span>";
    const ci = [];
    if (c.site) ci.push('<span class="ci"><span class="lbl">Website</span><span class="val"><a href="' + hesc(c.site) + '" target="_blank" rel="noopener">' + hesc(siteLabel(c.site)) + '<span class="sr"> (opens in a new tab)</span></a></span></span>');
    if (c.phone) ci.push('<span class="ci"><span class="lbl">Phone</span><span class="val"><a href="tel:' + hesc(telHref(c.phone)) + '">' + hesc(c.phone) + "</a></span></span>");
    if (c.email) ci.push('<span class="ci"><span class="lbl">Email</span><span class="val"><a href="mailto:' + hesc(c.email) + '">' + hesc(c.email) + "</a></span></span>");
    cards += '<li class="club" id="club-' + hesc(c.id) + '" data-type="' + hesc(c.kind) + '" data-halls="' + hesc(hs.join(" ")) + '"' + (c.site ? ' data-site="' + hesc(c.site) + '"' : "") + ">\n" +
      "<h3>" + (c.site ? '<a class="cname" href="' + hesc(c.site) + '" target="_blank" rel="noopener">' + hesc(c.name) + '<span class="sr"> (website, opens in a new tab)</span></a>' : hesc(c.name)) + "</h3>\n" +
      '<p class="what">' + hesc(c.style) + (c.sched ? ' <span class="when">&middot; ' + hesc(c.sched) + "</span>" : "") + "</p>\n" +
      (where ? '<p class="where"><span class="lbl">Where</span><span class="val">' + where + "</span></p>\n" : "") +
      (c.note ? '<p class="cnote">' + hesc(c.note) + "</p>\n" : "") +
      (ci.length ? '<p class="contact">\n' + ci.join("\n") + "\n</p>\n" : "") +
      "</li>\n";
  });
  let halls = "";
  HALLS.forEach((h) => {
    const here = clubs.filter((c) => c.halls.indexOf(h.id) > -1);
    halls += "<li><h3>" + hallNameLink(h, ownerSite(h)) + '</h3><p class="addr">' + dirLink(hallQuery(h), h.street + ", " + h.city, "addrlink") + "</p>" +
      (here.length ? '<p class="hclubs"><span class="lbl">Clubs</span> ' + here.map((c) => c.site ? '<a href="' + hesc(c.site) + '" target="_blank" rel="noopener">' + hesc(c.name) + '<span class="sr"> (website, opens in a new tab)</span></a>' : '<a href="#club-' + hesc(c.id) + '">' + hesc(c.name) + "</a>").join(" &middot; ") + "</p>" : "") + "</li>\n";
  });
  return { cards: "\n" + cards, halls: "\n" + halls, count: clubs.length };
}
function fillClubsPage(html, clubs) {
  const r = renderClubs(clubs);
  return html
    .replace(/(<!--CLUBS-START-->)[\s\S]*?(<!--CLUBS-END-->)/, (m, a, b) => a + r.cards + b)
    .replace(/(<!--HALLS-START-->)[\s\S]*?(<!--HALLS-END-->)/, (m, a, b) => a + r.halls + b)
    .replace(/(<p class="sublead">)\d+( clubs across)/, (m, a, b) => a + r.count + b);
}
async function getAsset(request, env, p) {
  const u = new URL(request.url);
  u.pathname = p; u.search = "";
  let r = await env.ASSETS.fetch(new Request(u.toString(), { method: "GET" }));
  for (let i = 0; i < 2 && r.status >= 300 && r.status < 400 && r.headers.get("location"); i++) {
    r = await env.ASSETS.fetch(new Request(new URL(r.headers.get("location"), u).toString(), { method: "GET" }));
  }
  return r;
}
async function clubsPage(request, env) {
  const asset = await getAsset(request, env, "/clubs");
  if (!asset.ok) return asset;
  let html = await asset.text();
  try { html = fillClubsPage(html, await listClubs(env)); } catch (e) { console.error("Clubs page: showing the saved copy. " + e.message); }
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
}

/* ---- lessons: the beginner classes shown on the Learn page ---- */
const DOWS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const LESSON_KINDS = [["square", "Square dancing"], ["round", "Round dancing"], ["line", "Line dancing"], ["clog", "Clogging"]];
/* the kind of dance a class teaches; older classes with no kind saved are worked out from the class name */
function lessonKind(l) {
  if (l && LESSON_KINDS.some((k) => k[0] === l.kind)) return l.kind;
  const t = String((l && l.cls) || "");
  return /round|cue/i.test(t) ? "round" : /line/i.test(t) ? "line" : /clog/i.test(t) ? "clog" : "square";
}
async function listLessons(env, clubId) {
  const D = await cdb(env);
  const q = clubId
    ? D.prepare("SELECT id, club, dow, starts, time, cls, hall, other, cost, deal, kind FROM lessons WHERE club = ? ORDER BY dow ASC, id ASC").bind(clubId)
    : D.prepare("SELECT id, club, dow, starts, time, cls, hall, other, cost, deal, kind FROM lessons ORDER BY dow ASC, id ASC");
  return ((await q.all()).results || []).map((r) => ({ ...r, kind: lessonKind(r) }));
}
function parseLessons(arr) {
  if (!Array.isArray(arr) || arr.length > 8) return { error: "Please list no more than 8 classes." };
  const list = [];
  for (const b of arr) {
    if (!b || typeof b !== "object") continue;
    const cls = clean(b.cls, 100), starts = clean(b.starts, 30), time = clean(b.time, 30);
    if (!cls && !starts && !time && !clean(b.cost, 60)) continue; /* a blank row is simply skipped */
    if (!cls) return { error: "Please say what each class is, for example Beginning square dance." };
    const dow = parseInt(b.dow, 10);
    if (!(dow >= 0 && dow <= 6)) return { error: "Please choose the night of the week for each class." };
    list.push({ kind: lessonKind({ kind: b.kind, cls }), dow, starts, time, cls, hall: HALLS.some((h) => h.id === b.hall) ? b.hall : "", other: clean(b.other, 80), cost: clean(b.cost, 60), deal: clean(b.deal, 60) });
  }
  return { list };
}
async function saveLessons(env, clubId, list) {
  const D = await cdb(env);
  await D.prepare("DELETE FROM lessons WHERE club = ?").bind(clubId).run();
  for (const l of list) {
    await D.prepare("INSERT INTO lessons (club, dow, starts, time, cls, hall, other, cost, deal, kind) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(clubId, l.dow, l.starts, l.time, l.cls, l.hall, l.other, l.cost, l.deal, l.kind).run();
  }
}
/* Learn page order: night of the week, then starting date, then club name.
   The starting date is typed text ("from Jan 13", "January"), so it is read as a month and an optional day.
   A date a month or two in the past still counts as this season; classes with no readable date go last on their night. */
const MONTH_NAMES = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
function lessonStartKey(starts, today) {
  const m = String(starts || "").toLowerCase().match(/\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s*(\d{1,2})?\b/);
  if (!m) return 99999;
  const mon = MONTH_NAMES.indexOf(m[1]), day = m[2] ? Math.min(31, parseInt(m[2], 10)) : 1;
  const nowMon = parseInt(String(today || todayPacific()).slice(5, 7), 10) - 1;
  const ahead = (mon - (nowMon - 2) + 24) % 12; /* months after two months ago */
  return ahead * 100 + day;
}
function sortedLessons(lessons, names, today) {
  const nm = (id) => String((names && names[id]) || id).toLowerCase().replace(/^the\s+/, "");
  return lessons.slice().sort((a, b) =>
    (a.dow - b.dow) || (lessonStartKey(a.starts, today) - lessonStartKey(b.starts, today)) || nm(a.club).localeCompare(nm(b.club)) || ((a.id || 0) - (b.id || 0)));
}
function renderLessons(lessons, clubs) {
  const names = {}, hallById = {};
  const sites = {};
  clubs.forEach((c) => { names[c.id] = c.name; if (c.site) sites[c.id] = c.site; });
  HALLS.forEach((h) => { hallById[h.id] = h; });
  let rows = "";
  sortedLessons(lessons.filter((l) => names[l.club]), names).forEach((l) => {
    const h = hallById[l.hall];
    const where = h ? hesc(h.name) + "<br>" + dirLink(hallQuery(h), h.street + ", " + h.short, "", "Get directions to " + h.name) : l.other ? dirLink(l.other, l.other, "", "Get directions to " + l.other) : "Ask the club";
    rows += '<tr data-kind="' + lessonKind(l) + '"><td data-label="Night">' + DOWS[l.dow] + (l.starts ? ", " + hesc(l.starts) : "") + (l.time ? "<br>" + hesc(l.time) : "") + "</td>" +
      '<td data-label="Class">' + hesc(l.cls) + "</td>" +
      '<td data-label="Where">' + where + "</td>" +
      '<td data-label="Club">' + (sites[l.club] ? '<a href="' + hesc(sites[l.club]) + '" target="_blank" rel="noopener">' + hesc(names[l.club]) + '<span class="sr"> (website, opens in a new tab)</span></a>' : hesc(names[l.club])) + "</td>" +
      '<td data-label="Cost">' + (l.cost ? hesc(l.cost) : "Ask the club") + (l.deal ? "<br><b>" + hesc(l.deal) + "</b>" : "") + "</td></tr>\n";
  });
  return "\n" + (rows || '<tr><td data-label="Night" colspan="5">Class dates are being posted. Please check back soon.</td></tr>\n');
}
function fillLearnPage(html, lessons, clubs) {
  return html.replace(/(<!--LESSONS-START-->)[\s\S]*?(<!--LESSONS-END-->)/, (m, a, b) => a + renderLessons(lessons, clubs) + b);
}
async function learnPage(request, env) {
  const asset = await getAsset(request, env, "/learn");
  if (!asset.ok) return asset;
  let html = await asset.text();
  try { html = fillLearnPage(html, await listLessons(env), await listClubs(env)); } catch (e) { console.error("Learn page: showing the saved copy. " + e.message); }
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
}

/* ---- Home and FAQ pages: the start month of the next lessons and the club count come from the saved lessons and clubs,
   so they stay right without editing the page. If anything goes wrong, the page keeps the words saved in its file. ---- */
const MON3 = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const MON_NAMES = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
function nextStartLabel(lessons, today) {
  const t = Date.parse(today + "T00:00:00Z"), y0 = +today.slice(0, 4);
  let best = null;
  for (const l of lessons || []) {
    const s = String((l && l.starts) || "");
    const m = s.match(/\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s*(\d{1,2})?\b/i);
    if (!m) continue;
    const mi = MON3.indexOf(m[1].toLowerCase()), yr = s.match(/\b(20\d\d)\b/), day = m[2] ? +m[2] : 1;
    let y = yr ? +yr[1] : y0;
    const last = (yy) => (m[2] ? Date.UTC(yy, mi, day) : Date.UTC(yy, mi + 1, 0));
    if (!yr && last(y) < t - 150 * 864e5) y++;
    if (last(y) < t) continue;
    const d = Date.UTC(y, mi, day);
    if (!best || d < best.d) best = { d: d, mi: mi, y: y };
  }
  return best ? MON_NAMES[best.mi] + " " + best.y : "";
}
function fillHomeFaq(html, lessons, clubs, today) {
  const when = nextStartLabel(lessons, today);
  const put = (tag, text) => { html = html.replace(new RegExp("(<!--" + tag + "-->)[\\s\\S]*?(<!--/" + tag + "-->)"), (m, a, b) => a + text + b); };
  put("NEXTL", when ? "Next lessons begin in " + when : "New lessons start each fall and winter");
  put("NEXTL2", when ? "Lessons start in " + when : "Lessons start each fall and winter");
  put("NEXTL3", when ? "The current classes start in " + when + "." : "");
  const nClubs = (clubs || []).filter((c) => c.style !== "Event Center").length; /* the two association entries are listed on the Clubs page but are not clubs */
  if (nClubs) html = html.replace(/<b data-to="\d+" id="statClubs">\d+<\/b>/, '<b data-to="' + nClubs + '" id="statClubs">' + nClubs + "</b>");
  html = html.replace(/<b data-to="\d+" id="statHalls">\d+<\/b>/, '<b data-to="' + HALLS.length + '" id="statHalls">' + HALLS.length + "</b>");
  return html;
}
async function homeFaqPage(request, env, p) {
  const asset = await getAsset(request, env, p);
  if (!asset.ok) return asset;
  let html = await asset.text();
  try { try { html = fillFaq(html, await listFaq(env)); } catch (e) { console.error("FAQ: showing the saved copy. " + e.message); } html = fillHomeFaq(html, await listLessons(env), await listClubs(env), todayPacific()); } catch (e) { console.error("Home/FAQ page: showing the saved copy. " + e.message); }
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
}

/* ---- Calendar page: a read-only copy of the Western Dance Association calendar ----
   The WDA keeps its own calendar (its own site, passcode and events). This site only READS it
   through its public /api/data address, never writes to it, and keeps the last good copy in case it is down. */
const WDA_FALLBACK = "https://wda-calendar.adam-christman91.workers.dev";
const WDA_TYPES = {
  sqround: ["Square & Round Dance", "#f07c00"], dance: ["Square dance", "#e02424"], round: ["Round dance", "#f2b705"],
  line: ["Line dance", "#1f8fd6"], lesson: ["Lessons / class", "#2e9e4a"], special: ["Special dance / festival", "#7b2cbf"],
  meeting: ["Meeting", "#8a8a8a"], other: ["Other", "#1aa39a"],
};
const p2 = (n) => String(n).padStart(2, "0");
const wIso = (y, m, d) => y + "-" + p2(m + 1) + "-" + p2(d);
const wDim = (y, m) => new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
function wParse(s) {
  const mm = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(s || ""));
  return mm ? Date.UTC(+mm[1], +mm[2] - 1, +mm[3]) : NaN;
}
function wToday() { return new Date().toLocaleDateString("en-CA", { timeZone: "America/Los_Angeles" }); }
function wClean(v, n) { return String(v == null ? "" : v).replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, n); }
function wTime(v) { const t = /^([01]?\d|2[0-3]):([0-5]\d)$/.exec(String(v || "")); return t ? p2(+t[1]) + ":" + t[2] : ""; }

/* Which days of month m (0-11) of year y does this event fall on? Same rules as the WDA calendar page. */
function wdaDays(ev, y, m) {
  const s = wParse(ev.date), u = ev.until ? wParse(ev.until) : null, out = [], n = wDim(y, m);
  if (isNaN(s)) return out;
  const sDay = new Date(s).getUTCDate(), sWd = new Date(s).getUTCDay();
  for (let d = 1; d <= n; d++) {
    const t = Date.UTC(y, m, d);
    if (t < s || (u !== null && !isNaN(u) && t > u)) continue;
    if (ev.skip && ev.skip.includes(wIso(y, m, d))) continue;
    const r = ev.repeat || "none", same = new Date(t).getUTCDay() === sWd;
    let ok = false;
    if (r === "none") ok = t === s;
    else if (r === "weekly") ok = same;
    else if (r === "everyn") ok = Math.round((t - s) / 864e5) % Math.max(1, ev.every || 1) === 0;
    else if (r === "biweekly") ok = same && Math.round((t - s) / 864e5) % 14 === 0;
    else if (r === "nth") ok = same && Math.ceil(d / 7) === Math.ceil(sDay / 7);
    else if (r === "last") ok = same && d + 7 > n;
    else if (r === "monthday") ok = d === sDay;
    if (ok) out.push(d);
  }
  return out;
}
function wNth(y, m, wd, n) { const f = new Date(Date.UTC(y, m, 1)).getUTCDay(); return 1 + ((wd - f + 7) % 7) + (n - 1) * 7; }
function wLast(y, m, wd) { const n = wDim(y, m), l = new Date(Date.UTC(y, m, n)).getUTCDay(); return n - ((l - wd + 7) % 7); }
function wEaster(y) {
  const a = y % 19, b = Math.floor(y / 100), c = y % 100, d = Math.floor(b / 4), e = b % 4, f = Math.floor((b + 8) / 25), g = Math.floor((b - f + 1) / 3),
    h = (19 * a + b - d - g + 15) % 30, i = Math.floor(c / 4), k = c % 4, l = (32 + 2 * e + 2 * i - h - k) % 7, m = Math.floor((a + 11 * h + 22 * l) / 451),
    mo = Math.floor((h + l - 7 * m + 114) / 31), da = ((h + l - 7 * m + 114) % 31) + 1;
  return [mo - 1, da];
}
function wHolidays(y) {
  const H = {}, add = (m, d, n) => { const k = wIso(y, m, d); H[k] = H[k] ? H[k] + " · " + n : n; };
  add(0, 1, "New Year's Day"); add(0, wNth(y, 0, 1, 3), "Martin Luther King Jr. Day"); add(1, 14, "Valentine's Day"); add(1, wNth(y, 1, 1, 3), "Presidents' Day");
  add(2, 17, "St. Patrick's Day"); const [em, ed] = wEaster(y); add(em, ed, "Easter"); add(4, wNth(y, 4, 0, 2), "Mother's Day"); add(4, wLast(y, 4, 1), "Memorial Day");
  add(5, wNth(y, 5, 0, 3), "Father's Day"); add(5, 19, "Juneteenth"); add(6, 4, "Independence Day"); add(8, wNth(y, 8, 1, 1), "Labor Day");
  add(9, 31, "Halloween"); add(10, 11, "Veterans Day"); add(10, wNth(y, 10, 4, 4), "Thanksgiving"); add(11, 24, "Christmas Eve"); add(11, 25, "Christmas Day"); add(11, 31, "New Year's Eve");
  return H;
}
/* keep only what the page needs, trimmed and tidy */
function wdaSlim(j) {
  const d = j && (j.data || (Array.isArray(j.events) ? j : null));
  if (!d || !Array.isArray(d.events)) throw new Error("the calendar sent data in a shape this page does not know");
  const events = d.events.slice(0, 1500).map((e) => ({
    id: wClean(e.id, 40), title: wClean(e.title, 160), date: wClean(e.date, 10), until: wClean(e.until, 10),
    repeat: ["none", "everyn", "weekly", "biweekly", "nth", "last", "monthday"].includes(e.repeat) ? e.repeat : "none",
    every: Math.max(1, Math.min(365, parseInt(e.every) || 1)),
    skip: Array.isArray(e.skip) ? e.skip.slice(0, 400).map((x) => wClean(x, 10)) : [],
    type: WDA_TYPES[e.type] ? e.type : "other", start: wTime(e.start), end: wTime(e.end),
    caller: wClean(e.caller, 80), cuer: wClean(e.cuer, 80), place: wClean(e.place, 160), notes: wClean(e.notes, 600),
  })).filter((e) => e.title && !isNaN(wParse(e.date)));
  return { title: wClean(d.title, 120) || "Western Dance Association Event Calendar", monday: !!d.monday, holidays: d.holidays !== false, events, saved: j.saved || "" };
}
let wdaMem = null;
async function getWda(env) {
  const base = String(env.WDA_URL || WDA_FALLBACK).replace(/\/+$/, "");
  if (wdaMem && Date.now() - wdaMem.t < 60000) return wdaMem.v; /* one look every minute is plenty */
  try {
    /* Cloudflare does not let one Worker call another on workers.dev over the internet, so the calendar is
       read through a "service binding" (set in wrangler.jsonc). The public address is only a backup way. */
    const r = env.WDA && env.WDA.fetch
      ? await env.WDA.fetch(new Request(base + "/api/data", { headers: { accept: "application/json" } }))
      : await fetch(base + "/api/data", { headers: { accept: "application/json" }, cf: { cacheTtl: 120, cacheEverything: true } });
    if (!r.ok) throw new Error("the calendar answered with status " + r.status);
    const slim = wdaSlim(await r.json());
    wdaMem = { t: Date.now(), v: slim };
    try {
      const prev = await env.FLYERS.get("wda:last");
      const now = JSON.stringify(slim);
      if (prev !== now) await env.FLYERS.put("wda:last", now);
    } catch (e) { /* the saved copy is only a safety net */ }
    return slim;
  } catch (e) {
    console.error("WDA calendar: using the last saved copy. " + e.message);
    const raw = await env.FLYERS.get("wda:last");
    const s = raw ? JSON.parse(raw) : null;
    if (s && Array.isArray(s.events)) { s.stale = true; return s; }
    throw e;
  }
}
/* every occurrence between two ISO dates (inclusive), sorted */
function wdaRange(data, from, to) {
  const a = wParse(from), b = wParse(to), out = [];
  let y = new Date(a).getUTCFullYear(), m = new Date(a).getUTCMonth();
  const ey = new Date(b).getUTCFullYear(), em = new Date(b).getUTCMonth();
  for (; y < ey || (y === ey && m <= em); m++) {
    if (m > 11) { m = 0; y++; }
    for (const e of data.events) for (const d of wdaDays(e, y, m)) {
      const date = wIso(y, m, d);
      if (date >= from && date <= to) out.push({ date, id: e.id, title: e.title, type: e.type, start: e.start, end: e.end, caller: e.caller, cuer: e.cuer, place: e.place, notes: e.notes });
    }
  }
  return out.sort((x, y2) => x.date.localeCompare(y2.date) || (x.start || "99").localeCompare(y2.start || "99") || x.title.localeCompare(y2.title));
}
function wFmt(t) { if (!t) return ""; let [h, m] = t.split(":").map(Number); const ap = h >= 12 ? "pm" : "am"; h = h % 12 || 12; return m ? h + ":" + p2(m) + ap : h + ap; }
function wSpan(e) { return e.start ? wFmt(e.start) + (e.end ? "–" + wFmt(e.end) : "") : ""; }
const W_MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], W_DOW = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
function wLabel(date) { const t = wParse(date), d = new Date(t); return W_DOW[d.getUTCDay()] + ", " + W_MON[d.getUTCMonth()] + " " + d.getUTCDate(); }

async function calendarApi(request, env, url) {
  const data = await getWda(env);
  const today = wToday();
  let mo = /^(\d{4})-(\d{2})$/.exec(url.searchParams.get("month") || "") || /^(\d{4})-(\d{2})/.exec(today);
  let y = +mo[1], m = +mo[2] - 1;
  const ty = +today.slice(0, 4);
  if (m < 0 || m > 11 || y < ty - 2 || y > ty + 3) return json({ error: "That month is out of range." }, 400);
  const events = wdaRange(data, wIso(y, m, 1), wIso(y, m, wDim(y, m)));
  const hol = data.holidays ? wHolidays(y) : {};
  const holidays = {};
  for (const k in hol) if (k.slice(0, 7) === y + "-" + p2(m + 1)) holidays[k] = hol[k];
  return json({ title: data.title, month: y + "-" + p2(m + 1), today, monday: data.monday, stale: !!data.stale, events, holidays,
    types: Object.fromEntries(Object.entries(WDA_TYPES).map(([k, v]) => [k, { name: v[0], color: v[1] }])) }, 200, { "cache-control": "public, max-age=60" });
}
function icsEsc(s) { return String(s || "").replace(/\\/g, "\\\\").replace(/;/g, "\;").replace(/,/g, "\\,").replace(/\r?\n/g, "\\n"); }
function icsFold(line) {
  const out = []; let cur = "";
  for (const ch of line) { if ((cur + ch).length > 70) { out.push(cur); cur = " " + ch; } else cur += ch; }
  out.push(cur); return out.join("\r\n");
}
async function calendarIcs(request, env) {
  const data = await getWda(env), today = wToday();
  const t0 = wParse(today), from = new Date(t0 - 31 * 864e5).toISOString().slice(0, 10), to = new Date(t0 + 366 * 864e5).toISOString().slice(0, 10);
  const host = new URL(request.url).host, stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  const L = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Spokane Area Square and Round Dance Council//WDA Calendar//EN", "CALSCALE:GREGORIAN", "METHOD:PUBLISH",
    "X-WR-CALNAME:" + icsEsc(data.title), "X-WR-TIMEZONE:America/Los_Angeles", "REFRESH-INTERVAL;VALUE=DURATION:PT6H", "X-PUBLISHED-TTL:PT6H",
    "BEGIN:VTIMEZONE", "TZID:America/Los_Angeles",
    "BEGIN:DAYLIGHT", "TZOFFSETFROM:-0800", "TZOFFSETTO:-0700", "TZNAME:PDT", "DTSTART:19700308T020000", "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU", "END:DAYLIGHT",
    "BEGIN:STANDARD", "TZOFFSETFROM:-0700", "TZOFFSETTO:-0800", "TZNAME:PST", "DTSTART:19701101T020000", "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU", "END:STANDARD", "END:VTIMEZONE"];
  for (const e of wdaRange(data, from, to)) {
    const d8 = e.date.replace(/-/g, "");
    L.push("BEGIN:VEVENT", "UID:" + (e.id || "e") + "-" + d8 + "@" + host, "DTSTAMP:" + stamp, "SUMMARY:" + icsEsc(e.title));
    if (e.start) {
      L.push("DTSTART;TZID=America/Los_Angeles:" + d8 + "T" + e.start.replace(":", "") + "00");
      let endDate = d8, endT = e.end;
      if (!endT) { const [h, mi] = e.start.split(":").map(Number); endT = p2(Math.min(23, h + 2)) + ":" + p2(mi); if (h + 2 > 23) endT = "23:59"; }
      if (endT <= e.start) endDate = new Date(wParse(e.date) + 864e5).toISOString().slice(0, 10).replace(/-/g, "");
      L.push("DTEND;TZID=America/Los_Angeles:" + endDate + "T" + endT.replace(":", "") + "00");
    } else {
      L.push("DTSTART;VALUE=DATE:" + d8, "DTEND;VALUE=DATE:" + new Date(wParse(e.date) + 864e5).toISOString().slice(0, 10).replace(/-/g, ""));
    }
    if (e.place) L.push("LOCATION:" + icsEsc(e.place));
    const desc = [WDA_TYPES[e.type][0], e.caller && "Caller: " + e.caller, e.cuer && "Cuer: " + e.cuer, e.notes].filter(Boolean).join("\n");
    L.push("DESCRIPTION:" + icsEsc(desc), "CATEGORIES:" + icsEsc(WDA_TYPES[e.type][0]), "END:VEVENT");
  }
  L.push("END:VCALENDAR");
  return new Response(L.map(icsFold).join("\r\n") + "\r\n", { headers: { "content-type": "text/calendar; charset=utf-8", "cache-control": "public, max-age=900", "content-disposition": 'inline; filename="dance-calendar.ics"' } });
}
function renderUpcoming(data, today) {
  const t0 = wParse(today), to = new Date(t0 + 60 * 864e5).toISOString().slice(0, 10);
  const list = wdaRange(data, today, to).slice(0, 40);
  if (!list.length) return '\n<li>No events are listed right now. Please check back soon.</li>\n';
  return "\n" + list.map((e) => {
    const det = [e.caller && "Caller: " + e.caller, e.cuer && "Cuer: " + e.cuer, e.place].filter(Boolean).map(hesc).join(" · ");
    return '<li><b>' + hesc(wLabel(e.date)) + "</b>" + (e.start ? " · " + hesc(wSpan(e)) : "") + " — " + hesc(e.title) + (det ? '<br><span class="cdet">' + det + "</span>" : "") + "</li>\n";
  }).join("");
}
async function calendarPage(request, env) {
  const asset = await getAsset(request, env, "/wda-calendar");
  if (!asset.ok) return asset;
  let html = await asset.text();
  try { const d = await getWda(env); html = html.replace(/(<!--UPCOMING-START-->)[\s\S]*?(<!--UPCOMING-END-->)/, (m, a, b) => a + renderUpcoming(d, wToday()) + b); }
  catch (e) { console.error("Calendar page: showing the saved copy. " + e.message); }
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
}

/* ---- logins for clubs: one designated person per club, signing in with an email and password ---- */
function unurl(v) { try { return decodeURIComponent(v || ""); } catch (e) { return String(v || ""); } }
function tempPw() {
  const a = "abcdefghjkmnpqrstuvwxyz23456789";
  const c = Array.from(crypto.getRandomValues(new Uint8Array(12)), (x) => a[x % a.length]).join("");
  return c.slice(0, 4) + "-" + c.slice(4, 8) + "-" + c.slice(8);
}
async function setLogin(env, clubId, email, pw, must) {
  const D = await cdb(env);
  const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
  await D.prepare("UPDATE clubs SET lemail = ?, lsalt = ?, lhash = ?, lmust = ? WHERE id = ?").bind(email, salt, await hashPw(pw, salt), must ? 1 : 0, clubId).run();
}
function cleanEmail(s) {
  const e = clean(s, 120).toLowerCase();
  return /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(e) ? e : "";
}
/* ---- private access links: a long random key in the link, only its fingerprint is kept here ---- */
async function keyHash(key) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("club-key:" + key))));
}
function newKey() {
  const b = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode.apply(null, b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
/* checks the email and password sent with a request; returns { row } or { res } (a response to send back) */
async function clubAuth(request, env, allowMust) {
  const given = String(request.headers.get("x-club-key") || "").trim();
  if (given) {
    const ip0 = request.headers.get("cf-connecting-ip") || "unknown";
    const rk0 = "rl:key:" + ip0 + ":" + Math.floor(Date.now() / 3600000);
    const tries0 = parseInt(await env.FLYERS.get(rk0), 10) || 0;
    if (tries0 >= 30) return { res: json({ error: "Too many tries. Please wait an hour, then open your link again." }, 429) };
    const D0 = await cdb(env);
    const row0 = /^[A-Za-z0-9_-]{40,64}$/.test(given) ? await D0.prepare("SELECT " + CLUB_COLS + " FROM clubs WHERE lkey = ? AND lkey <> ''").bind(await keyHash(given)).first() : null;
    if (!row0) {
      await env.FLYERS.put(rk0, String(tries0 + 1), { expirationTtl: 3700 });
      await new Promise((r) => setTimeout(r, 700));
      return { res: json({ error: "This link no longer works. Please ask the Council webmaster for a new one.", badKey: true }, 401) };
    }
    const nowIso = new Date().toISOString();
    if (!row0.lkeylast || nowIso.slice(0, 13) !== row0.lkeylast.slice(0, 13)) await D0.prepare("UPDATE clubs SET lkeylast = ? WHERE id = ?").bind(nowIso, row0.id).run();
    return { row: row0, viaKey: true };
  }
  const email = cleanEmail(unurl(request.headers.get("x-club-email")));
  const pw = unurl(request.headers.get("x-club-password"));
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const rk = "rl:login:" + ip + ":" + Math.floor(Date.now() / 3600000);
  const tries = parseInt(await env.FLYERS.get(rk), 10) || 0;
  if (tries >= 20) return { res: json({ error: "Too many tries. Please wait an hour, or ask the Council webmaster to reset your password." }, 429) };
  const D = await cdb(env);
  const row = email ? await D.prepare("SELECT " + CLUB_COLS + " FROM clubs WHERE lemail = ?").bind(email).first() : null;
  const good = !!(row && row.lhash && (await sameText(await hashPw(pw, row.lsalt), row.lhash)));
  if (!good) {
    await env.FLYERS.put(rk, String(tries + 1), { expirationTtl: 3700 });
    await new Promise((r) => setTimeout(r, 700));
    return { res: json({ error: "That email or password is not right." }, 401) };
  }
  if (row.lmust && !allowMust) return { res: json({ error: "Please choose your own password first.", mustChange: true }, 403) };
  return { row };
}

/* ---- the club and admin handlers ---- */
function clubInfo(row, lessons, admin) {
  const c = rowToClub(row, true);
  const o = {
    club: { id: c.id, name: c.name, kind: c.kind, style: c.style, sched: c.sched, halls: c.halls, other: c.other, site: c.site, phone: c.phone, email: c.email, note: c.note },
    halls: HALLS.map((h) => ({ id: h.id, name: h.name, address: h.street + ", " + h.city })),
    kinds: KINDS, dows: DOWS,
    lessonKinds: LESSON_KINDS,
    lessons: lessons.map((l) => ({ kind: lessonKind(l), dow: l.dow, starts: l.starts, time: l.time, cls: l.cls, hall: l.hall, other: l.other, cost: l.cost, deal: l.deal })),
  };
  if (admin) { o.login = { email: c.login, hasPw: c.hasPw, must: c.must, last: c.last }; o.link = { has: c.hasKey, at: c.keyAt, last: c.keyLast }; }
  return o;
}
async function saveClub(env, id, f, isAdmin, who) {
  const D = await cdb(env);
  const now = new Date().toISOString();
  if (isAdmin) {
    await D.prepare("UPDATE clubs SET name = ?, kind = ?, style = ?, sched = ?, halls = ?, other = ?, site = ?, phone = ?, email = ?, note = ?, updated = ?, by = ? WHERE id = ?")
      .bind(f.name, f.kind, f.style, f.sched, f.halls.join(","), f.other, f.site, f.phone, f.email, f.note, now, who || "", id).run();
  } else {
    await D.prepare("UPDATE clubs SET style = ?, sched = ?, halls = ?, other = ?, site = ?, phone = ?, email = ?, note = ?, updated = ?, by = ? WHERE id = ?")
      .bind(f.style, f.sched, f.halls.join(","), f.other, f.site, f.phone, f.email, f.note, now, "The club", id).run();
  }
}
const MAX_CLUB_FLYERS = 12; /* flyers one club may have up at the same time */
async function clubRoutes(request, env, path) {
  const method = request.method;
  if (path === "/api/clubs" && method === "GET") {
    return json((await listClubs(env)).map((c) => ({ id: c.id, name: c.name, site: c.site })), 200, { "cache-control": "no-store" });
  }
  /* ----- a club signed in with its own email and password ----- */
  if (path.indexOf("/api/club/") === 0) {
    const sub = path.slice(10);
    const known = ["login", "me", "password", "lessons", "flyers"].indexOf(sub.split("/")[0]) > -1;
    if (!known) return null;
    const au = await clubAuth(request, env, sub === "login" || sub === "password" || (sub === "me" && method === "GET"));
    if (au.res) return au.res;
    const row = au.row, D = await cdb(env);
    if (sub === "login" && method === "POST") {
      await D.prepare("UPDATE clubs SET llast = ? WHERE id = ?").bind(new Date().toISOString(), row.id).run();
      return json({ ok: true, name: row.name, mustChange: !!row.lmust });
    }
    if (sub === "me" && method === "GET") {
      if (row.lmust) return json({ mustChange: true, name: row.name }, 200, { "cache-control": "no-store" });
      return json(clubInfo(row, await listLessons(env, row.id), false), 200, { "cache-control": "no-store" });
    }
    if (sub === "password" && method === "POST") {
      if (au.viaKey) return json({ error: "You signed in with a private link, so there is no password to change." }, 400);
      const b = await readJson(request);
      const next = String((b && b.next) || "");
      if (next.length < 12 || next.length > 100) return json({ error: "Please choose a password with at least 12 letters or numbers." }, 400);
      if (next === unurl(request.headers.get("x-club-password"))) return json({ error: "That is the same as your current password. Please choose a new one." }, 400);
      await setLogin(env, row.id, row.lemail, next, false);
      return json({ ok: true });
    }
    if (sub === "me" && method === "POST") {
      const p = parseClub(await readJson(request), false);
      if (p.error) return json({ error: p.error }, 400);
      await saveClub(env, row.id, p.f, false);
      return json({ ok: true, id: row.id });
    }
    if (sub === "lessons" && method === "POST") {
      const b = await readJson(request);
      const p = parseLessons(b && b.lessons);
      if (p.error) return json({ error: p.error }, 400);
      await saveLessons(env, row.id, p.list);
      await D.prepare("UPDATE clubs SET updated = ?, by = ? WHERE id = ?").bind(new Date().toISOString(), "The club", row.id).run();
      return json({ ok: true });
    }
    if (sub === "flyers" && method === "GET") return json(await listFlyers(env, "live", row.id), 200, { "cache-control": "no-store" });
    if (sub === "flyers" && method === "POST") {
      if ((await listFlyers(env, "live", row.id)).length >= MAX_CLUB_FLYERS) return json({ error: "Your club already has " + MAX_CLUB_FLYERS + " flyers up. Please delete an old one first." }, 429);
      let form;
      try { form = await request.formData(); } catch (e) { return json({ error: "Could not read the form." }, 400); }
      return saveFlyer(form, env, "live", row.id);
    }
    const fm = sub.match(/^flyers\/([a-z0-9]+)$/);
    if (fm && method === "DELETE") {
      const mine = await (await db(env)).prepare("SELECT id FROM flyers WHERE id = ? AND club = ?").bind(fm[1], row.id).first();
      if (!mine) return json({ error: "That flyer was not found." }, 404);
      await D.prepare("DELETE FROM flyers WHERE id = ?").bind(fm[1]).run();
      await env.FLYERS.delete("f:" + fm[1]); await env.FLYERS.delete("v:" + fm[1]);
      return json({ ok: true });
    }
    return null;
  }
  /* ----- the Council's tools (password header checked here) ----- */
  if (path.indexOf("/api/admin/clubs") === 0) {
    const bad = await checkAuth(request, env); if (bad) return bad;
    const D = await cdb(env);
    if (path === "/api/admin/clubs" && method === "GET") return json(await listClubs(env, true), 200, { "cache-control": "no-store" });
    if (path === "/api/admin/clubs" && method === "POST") {
      const p = parseClub(await readJson(request), true);
      if (p.error) return json({ error: p.error }, 400);
      const base = slugify(p.f.name);
      let id = base, n = 2;
      while (await D.prepare("SELECT id FROM clubs WHERE id = ?").bind(id).first()) id = base + "-" + n++;
      const last = await D.prepare("SELECT MAX(pos) AS m FROM clubs").first();
      await D.prepare("INSERT INTO clubs (id, name, kind, style, sched, halls, other, site, phone, email, note, token, pos, updated, by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(id, p.f.name, p.f.kind, p.f.style, p.f.sched, p.f.halls.join(","), p.f.other, p.f.site, p.f.phone, p.f.email, p.f.note, newToken(), ((last && last.m) || 0) + 1, new Date().toISOString(), whoIs(request)).run();
      return json({ ok: true, id });
    }
    const m = path.match(/^\/api\/admin\/clubs\/([a-z0-9-]+)(\/lessons|\/login|\/link)?$/);
    if (m) {
      const row = await D.prepare("SELECT " + CLUB_COLS + " FROM clubs WHERE id = ?").bind(m[1]).first();
      if (!row) return json({ error: "That club was not found." }, 404);
      const part = m[2] || "";
      if (!part && method === "GET") return json(clubInfo(row, await listLessons(env, row.id), true), 200, { "cache-control": "no-store" });
      if (!part && method === "PUT") {
        const p = parseClub(await readJson(request), true);
        if (p.error) return json({ error: p.error }, 400);
        await saveClub(env, row.id, p.f, true, whoIs(request));
        return json({ ok: true, id: row.id });
      }
      if (!part && method === "DELETE") {
        await D.prepare("DELETE FROM clubs WHERE id = ?").bind(row.id).run();
        await D.prepare("DELETE FROM lessons WHERE club = ?").bind(row.id).run();
        return json({ ok: true });
      }
      if (part === "/lessons" && method === "PUT") {
        const b = await readJson(request);
        const p = parseLessons(b && b.lessons);
        if (p.error) return json({ error: p.error }, 400);
        await saveLessons(env, row.id, p.list);
        await D.prepare("UPDATE clubs SET updated = ?, by = ? WHERE id = ?").bind(new Date().toISOString(), whoIs(request), row.id).run();
        return json({ ok: true });
      }
      if (part === "/link" && method === "POST") {
        const key = newKey();
        const now = new Date().toISOString();
        await D.prepare("UPDATE clubs SET lkey = ?, lkeyat = ?, lkeylast = '' WHERE id = ?").bind(await keyHash(key), now, row.id).run();
        return json({ ok: true, link: new URL(request.url).origin + "/club#k=" + key, at: now });
      }
      if (part === "/link" && method === "DELETE") {
        await D.prepare("UPDATE clubs SET lkey = '', lkeyat = '', lkeylast = '' WHERE id = ?").bind(row.id).run();
        return json({ ok: true });
      }
      if (part === "/login" && method === "POST") {
        const b = await readJson(request);
        const email = (b && b.email) ? cleanEmail(b.email) : row.lemail;
        if (!email) return json({ error: "Please type the email address of the person who will sign in for this club." }, 400);
        const other = await D.prepare("SELECT name FROM clubs WHERE lemail = ? AND id <> ?").bind(email, row.id).first();
        if (other) return json({ error: "That email is already the login for " + other.name + ". Each club needs its own email address." }, 400);
        const temp = tempPw();
        await setLogin(env, row.id, email, temp, true);
        return json({ ok: true, email, temp });
      }
      if (part === "/login" && method === "DELETE") {
        await D.prepare("UPDATE clubs SET lemail = '', lsalt = '', lhash = '', lmust = 0 WHERE id = ?").bind(row.id).run();
        return json({ ok: true });
      }
    }
  }
  return null;
}

const UPLOAD_JS = `var PDFJS="https://cdn.jsdelivr.net/npm/pdfjs-dist@6.2.108/build/";
function pdfToPicture(file){
return import(PDFJS+"pdf.min.mjs").then(function(lib){
return fetch(PDFJS+"pdf.worker.min.mjs").then(function(r){if(!r.ok)throw new Error("worker");return r.text();}).then(function(code){
lib.GlobalWorkerOptions.workerSrc=URL.createObjectURL(new Blob([code],{type:"text/javascript"}));
return file.arrayBuffer();
}).then(function(buf){return lib.getDocument({data:buf}).promise;}).then(function(doc){return doc.getPage(1);}).then(function(page){
var v1=page.getViewport({scale:1}),sc=Math.min(4,3000/Math.max(v1.width,v1.height)),vp=page.getViewport({scale:sc});
var c=document.createElement("canvas");c.width=Math.round(vp.width);c.height=Math.round(vp.height);
var x=c.getContext("2d");x.fillStyle="#fff";x.fillRect(0,0,c.width,c.height);
return page.render({canvasContext:x,viewport:vp}).promise.then(function(){
return new Promise(function(res,rej){var q=0.9;(function go(){c.toBlob(function(b){if(!b){rej(new Error("blob"));return;}if(b.size>5000000&&q>0.6){q-=0.1;go();return;}res(new File([b],"flyer.jpg",{type:"image/jpeg"}));},"image/jpeg",q);})();});
});
});
});
}
function shrink(file){
return new Promise(function(res){
if(!/^image\\/(jpeg|png|webp)$/.test(file.type)||(file.size<12000000)){res(file);return;}
var img=new Image(),u=URL.createObjectURL(file);
img.onload=function(){
var max=4000,s=Math.min(1,max/Math.max(img.width,img.height)),c=document.createElement("canvas");
c.width=Math.round(img.width*s);c.height=Math.round(img.height*s);
var x=c.getContext("2d");x.fillStyle="#fff";x.fillRect(0,0,c.width,c.height);x.drawImage(img,0,0,c.width,c.height);
var fin=function(b){URL.revokeObjectURL(u);res(b&&b.size<file.size?new File([b],"flyer.jpg",{type:"image/jpeg"}):file);};c.toBlob(function(b){if(b&&b.size>20000000)c.toBlob(fin,"image/jpeg",0.8);else fin(b);},"image/jpeg",0.9);
};
img.onerror=function(){URL.revokeObjectURL(u);res(file);};
img.src=u;
});
}
`;

/* The look of the private pages (admin and club edit): same colors, letters and square inked buttons as the public site. */
const FONTS_LINK = '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Alegreya:wght@500;700;800&family=Alegreya+SC:wght@500;700&family=Alegreya+Sans:wght@400;500;700;800&display=swap">';
const PRIVATE_CSS = `
:root{--bg:#faf6ef;--surface:#fffdf8;--wash:#eee4f9;--ink:#26112f;--muted:#4b3a58;--violet:#66289f;--rule:#3b1a4a;--line:#cdbbe0;--shade:#cdb6ea;--deep:#2a1233;--lilac:#d9c4f0;--ok-bg:#e6f4e9;--ok:#14502a;--err-bg:#fbe9ee;--err:#8a1030;--bad:#9b1030;
--serif:Alegreya,"Iowan Old Style","Palatino Linotype",Palatino,Georgia,serif;--caps:"Alegreya SC",Alegreya,Georgia,serif;--sans:"Alegreya Sans","Gill Sans","Trebuchet MS",system-ui,-apple-system,"Segoe UI",sans-serif;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#150d1b;--surface:#20142a;--wash:#2a1a38;--ink:#f6eefb;--muted:#d1c2df;--violet:#cfaef5;--rule:#cfaef5;--line:#4a345e;--shade:#3b2652;--deep:#0e0813;--lilac:#cfaef5;--ok-bg:#16301f;--ok:#b9ecc9;--err-bg:#3a1520;--err:#ffc2d0;--bad:#ff9db4;color-scheme:dark}}
*{box-sizing:border-box}
body{margin:0;font:500 20px/1.55 var(--sans);background:var(--bg);color:var(--ink);-webkit-font-smoothing:antialiased}
header{background:var(--bg);border-bottom:6px double var(--rule);padding:14px 20px 12px}
.hd{max-width:760px;margin:0 auto;display:flex;align-items:center;gap:16px}
.hd img{height:56px;width:auto;flex:none;mix-blend-mode:multiply}
@media (prefers-color-scheme:dark){.hd img{mix-blend-mode:normal;background:#fffdf8;padding:2px;border-radius:3px}}
header h1{margin:0;font:800 1.75rem/1.1 var(--serif);color:var(--ink)}
header p{margin:3px 0 0;color:var(--muted);font-size:1rem;line-height:1.35}
.pill{display:inline-block;font:700 .8rem var(--caps);letter-spacing:.08em;color:var(--violet);border:1.5px solid var(--violet);padding:0 8px;margin-left:8px;vertical-align:middle;border-radius:2px}
main{max-width:760px;margin:0 auto;padding:26px 18px 64px}
.card{background:var(--surface);border:2px solid var(--rule);border-radius:0;padding:24px;margin-bottom:26px;box-shadow:inset 0 0 0 5px var(--surface),inset 0 0 0 6.5px var(--line),6px 6px 0 var(--shade)}
h2{font:800 1.5rem/1.15 var(--serif);margin:0 0 12px;color:var(--ink)}
label,.lab{display:block;font:700 1.02rem var(--caps);letter-spacing:.04em;margin:16px 0 4px;color:var(--ink)}
label small,.lab small,small{font:500 .95rem var(--sans);letter-spacing:0;color:var(--muted)}
input,select,textarea{width:100%;font:inherit;padding:11px 13px;border:2px solid var(--rule);border-radius:2px;background:var(--bg);color:var(--ink)}
input[type=checkbox]{width:22px;height:22px;accent-color:var(--violet)}
input:focus,select:focus,textarea:focus,button:focus-visible,a:focus-visible{outline:3px solid var(--violet);outline-offset:2px}
button,a.btn,a.clubbtn{font:700 1.08rem var(--caps);letter-spacing:.05em;cursor:pointer;display:inline-block;border:2px solid var(--rule);border-radius:2px;padding:11px 24px 10px;background:var(--violet);color:#fffdf8;text-decoration:none;box-shadow:4px 4px 0 var(--rule);transition:transform .08s,box-shadow .08s}
@media (prefers-color-scheme:dark){button,a.btn,a.clubbtn{color:#1c0f25}}
button:hover,a.btn:hover,a.clubbtn:hover{transform:translate(2px,2px);box-shadow:2px 2px 0 var(--rule)}
button:active{transform:translate(4px,4px);box-shadow:none}
button:disabled{opacity:.55;cursor:wait;transform:none}
button.light,a.btn.light{background:var(--surface);color:var(--ink)}
button.ok{background:#1f6b3a;color:#fff}
button.del{background:var(--surface);color:var(--bad);border-color:var(--bad);box-shadow:4px 4px 0 var(--bad)}
button.small,a.small,a.clubedit{font-size:.95rem;padding:6px 14px 5px;box-shadow:3px 3px 0 var(--rule);margin-top:0}
a.clubedit{display:inline-block;border:2px solid var(--rule);border-radius:2px;background:var(--surface);color:var(--ink);text-decoration:none;font-weight:700;font-family:var(--caps);letter-spacing:.05em}
.pwrow{display:flex;gap:10px;align-items:stretch}.pwrow input{flex:1;min-width:0}.pwrow button{flex:none;padding:0 20px}
.row{display:grid;grid-template-columns:1fr 1fr;gap:14px}
@media(max-width:560px){.row{grid-template-columns:1fr}}
.msg{margin-top:14px;padding:11px 14px;border:2px solid;border-radius:2px;font-weight:700}
.msg.ok{background:var(--ok-bg);color:var(--ok);border-color:var(--ok)}.msg.err{background:var(--err-bg);color:var(--err);border-color:var(--err)}
dialog#edDlg{border:2px solid var(--rule);background:var(--surface);color:var(--ink);padding:22px 24px;width:min(34em,94vw);max-height:92vh;overflow:auto;box-shadow:8px 8px 0 var(--rule)}
dialog#edDlg::backdrop{background:rgba(38,17,47,.55)}
dialog#edDlg h2{margin-top:0}
.item{display:flex;gap:14px;align-items:center;padding:12px 0;border-top:1px solid var(--line);flex-wrap:wrap}
.item:first-child{border-top:0}
.item img,.item .pdfbox{width:58px;height:76px;object-fit:cover;border:2px solid var(--rule);flex:none;background:var(--wash)}
.pdfbox{display:flex;align-items:center;justify-content:center;font:700 .85rem var(--caps);color:var(--violet)}
.item .t{flex:1;min-width:0}.item b{display:block;font:700 1.15rem var(--serif);overflow-wrap:anywhere}.item span{color:var(--muted);font-size:1rem}
.hint{color:var(--muted);font-size:1rem;margin:8px 0 0}
.pitem{align-items:flex-start}
.pitem .t span{display:block}
.pitem .acts{display:flex;flex-direction:column;gap:10px;flex:none}
.pitem .note{background:var(--wash);border-left:4px solid var(--violet);padding:8px 12px;margin-top:6px;font-size:1rem;overflow-wrap:anywhere}
@media(max-width:560px){.pitem .acts{flex-direction:row;width:100%}.pitem .acts button{flex:1}}
.badge{display:inline-block;background:var(--violet);color:#fffdf8;border-radius:2px;padding:0 10px;font:700 1rem var(--caps);vertical-align:middle;margin-left:6px}
@media (prefers-color-scheme:dark){.badge{color:#1c0f25}}
.chk{display:flex;gap:12px;align-items:flex-start;font:500 1.05rem var(--sans);letter-spacing:0;margin:8px 0;padding:10px 12px;border:2px solid var(--line);border-radius:2px;cursor:pointer;background:var(--bg)}
.chk input{margin:3px 0 0;flex:none}
.chk span small{display:block}
.linkbox{display:flex;gap:10px}.linkbox input{flex:1;min-width:0}
a{color:var(--violet)}
code{font-size:.95em;background:var(--wash);padding:1px 6px;border-radius:2px}
textarea.box{margin-top:12px;font-size:.95rem}
[hidden]{display:none!important}
`;

const CLUB_HTML = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Club page | Spokane Area Council</title>
${FONTS_LINK}
<style>${PRIVATE_CSS}
.lrow{border:2px solid var(--line);padding:2px 16px 16px;margin:14px 0;background:var(--bg)}
.lrow h3{font:800 1.15rem var(--serif);margin:14px 0 0}
.who{display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin:0 0 20px}
.who p{margin:0}
textarea{min-height:90px}
</style></head><body>
<header><div class="hd"><img src="/logo-header.webp" alt=""><div><h1 id="h1">Club page</h1><p>Spokane Area Square &amp; Folk Dance Association. Changes show on the website right away.</p></div></div></header>
<main>
<div class="msg err" id="fatal" hidden></div>

<section class="card" id="loginCard" hidden>
<h2>Club login</h2>
<p class="hint" style="margin-top:0">For the person your club chose to keep its information up to date.</p>
<form id="lf">
<label for="le">Email</label>
<input type="email" id="le" autocomplete="username" autocapitalize="off" required>
<label for="lp">Password</label>
<div class="pwrow"><input type="password" id="lp" autocomplete="current-password" required><button type="button" class="light" id="lshow" aria-pressed="false">Show</button></div>
<p style="margin:16px 0 0"><button type="submit" id="lgo">Sign in</button></p>
<div class="msg err" id="lmsg" hidden></div>
</form>
<p class="hint">Forgot your password? Ask the Council webmaster to reset it for you.</p>
</section>

<section class="card" id="mustCard" hidden>
<h2>Welcome! Please choose your own password</h2>
<p class="hint" style="margin-top:0">The password you were given is only for your first sign in. Choose a new one that only you will know.</p>
<label for="mp1">New password <small>(at least 12 letters or numbers)</small></label>
<input type="password" id="mp1" autocomplete="new-password">
<label for="mp2">Type it again</label>
<input type="password" id="mp2" autocomplete="new-password">
<p style="margin:16px 0 0"><button type="button" id="mgo">Save my password</button></p>
<div class="msg err" id="mmsg" hidden></div>
</section>

<div id="portal" hidden>
<div class="who" id="signed" hidden><p>Signed in as <b id="signedName"></b></p><button type="button" class="light small" id="signout">Sign out</button></div>

<form class="card" id="f">
<h2 id="h2">Your club</h2>
<div id="adminOnly" hidden>
<label for="name">Club name</label><input type="text" id="name" maxlength="60">
<span class="lab">Kinds of dancing <small>(used by the filter buttons)</small></span><div id="kinds"></div>
</div>
<label for="style">What kind of dancing? <small>(for example, Mainstream squares)</small></label>
<input type="text" id="style" maxlength="60" required>
<label for="sched">When? <small>(for example, 2nd Saturday, or Tuesdays)</small></label>
<input type="text" id="sched" maxlength="60">
<span class="lab">Where does your club dance?</span>
<div id="halls"></div>
<label for="other">Somewhere else? <small>(optional: type the place and address)</small></label>
<input type="text" id="other" maxlength="80">
<label for="site">Website <small>(optional)</small></label>
<input type="text" id="site" maxlength="200" inputmode="url" autocapitalize="off" placeholder="myclub.org">
<label for="phone">Phone <small>(optional)</small></label>
<input type="tel" id="phone" maxlength="30" placeholder="(509) 555-0123">
<label for="email">Email <small>(optional)</small></label>
<input type="email" id="email" maxlength="120" autocapitalize="off">
<label for="note">A short note <small>(optional, up to 200 letters, for example: New dancers welcome, first night free)</small></label>
<textarea id="note" maxlength="200" rows="2"></textarea>
<p class="hint"><b>Everything you type here is shown to the public</b> on the Clubs page. Leave a box empty to hide it.</p>
<p style="margin:18px 0 0"><button type="submit" id="save">Save club information</button></p>
<div class="msg" id="msg" hidden></div>
<p class="hint" id="seeIt" hidden><a href="/clubs" id="seeLink">See it on the Clubs page</a></p>
</form>

<section class="card" id="lessonsCard">
<h2>Beginner lessons</h2>
<p class="hint" style="margin-top:0">These classes are shown in the table on the Learn to Dance page. Add one box for each class your club teaches. If your club has no beginner class right now, remove them all and save.</p>
<div id="lessons"></div>
<p style="margin:14px 0 0"><button type="button" class="light" id="addLesson">Add a class</button> <button type="button" id="saveLessons">Save classes</button></p>
<div class="msg" id="lmsg2" hidden></div>
<p class="hint" id="seeLearn" hidden><a href="/learn">See it on the Learn page</a></p>
</section>

<section class="card" id="flyerCard">
<h2>Post a flyer for your club</h2>
<form id="ff">
<label for="fl_title">Title <small>(for example, Spring Fling Dance)</small></label>
<input type="text" id="fl_title" maxlength="80" required>
<div class="row">
<div><label for="fl_type">Type</label><select id="fl_type"><option>Dance</option><option>Lessons</option><option>Special event</option></select></div>
<div><label for="fl_date">Event date</label><input type="date" id="fl_date" required></div>
</div>
<label for="fl_end">Last day <small>(only if the event lasts more than one day)</small></label>
<input type="date" id="fl_end">
<label for="fl_where">Where <small>(optional)</small></label>
<input type="text" id="fl_where" maxlength="100">
<label for="fl_file">Flyer picture or PDF</label>
<input type="file" id="fl_file" accept="image/*,application/pdf" required>
<p class="hint">Pictures and PDFs can be up to 24 MB. Your flyer goes on the Flyers page right away with your club's name, and comes down by itself the day after the event.</p>
<p style="margin:16px 0 0"><button type="submit" id="fl_post">Post flyer</button></p>
<div class="msg" id="flMsg" hidden></div>
</form>
<h2 style="margin-top:26px">Your flyers on the website now</h2>
<div id="flList"><p class="hint">Loading...</p></div>
</section>

<section class="card" id="pwCard">
<h2>Change my password</h2>
<label for="cp1">New password <small>(at least 12 letters or numbers)</small></label>
<input type="password" id="cp1" autocomplete="new-password">
<label for="cp2">Type it again</label>
<input type="password" id="cp2" autocomplete="new-password">
<p style="margin:16px 0 0"><button type="button" class="light" id="cpgo">Change my password</button></p>
<div class="msg" id="cpmsg" hidden></div>
</section>

<section class="card" id="adminBox" hidden>
<h2>Admin tools</h2>
<span class="lab" style="margin-top:0">Private access link <small>(the easy way)</small></span>
<p class="hint" style="margin-top:0">Send this club a link. Anyone who opens it can update the club's information, with no password. Making a new link stops the old one from working.</p>
<p class="hint" id="linkState" style="margin-top:0"></p>
<p style="margin:10px 0 0"><button type="button" id="mkLink">Create access link</button> <button type="button" class="del" id="rmLink" hidden>Turn off link</button></p>
<div class="msg ok" id="linkBox" hidden>
<p style="margin:0 0 8px">The link is shown only now, so copy the message below and send it. If you lose it, make a new link.</p>
<textarea id="linkMsg" class="box" rows="9" readonly></textarea>
<p style="margin:10px 0 0"><button type="button" class="light" id="copyLink">Copy this message</button></p>
</div>
<hr style="border:0;border-top:1px solid var(--line);margin:22px 0">
<span class="lab" style="margin-top:0">Password login <small>(older way)</small></span>
<p class="hint" id="loginState" style="margin-top:0"></p>
<label for="lemailA">Email of the person who will sign in for this club</label>
<input type="email" id="lemailA" autocapitalize="off">
<p style="margin:14px 0 0"><button type="button" id="mkLogin">Create login (or new temporary password)</button> <button type="button" class="del" id="rmLogin">Remove login</button></p>
<div class="msg ok" id="tempBox" hidden>
<p style="margin:0 0 8px">Temporary password: <b id="tempPw"></b>. It is shown only now. It works once: the person must choose their own password the first time they sign in.</p>
<textarea id="invite" class="box" rows="10" readonly></textarea>
<p style="margin:10px 0 0"><button type="button" class="light" id="copyInvite">Copy this message</button></p>
</div>
<hr style="border:0;border-top:1px solid var(--line);margin:22px 0">
<p style="margin:0"><button type="button" class="del" id="del">Delete this club</button> <a class="btn light" href="/admin">Back to admin</a></p>
</section>
</div>
</main>
<script>
(function(){
var $=function(i){return document.getElementById(i);};
var q=new URLSearchParams(location.search),cid=q.get("id")||"",isNew=q.get("new")==="1";
var admin=!!(cid||isNew);
var pw=sessionStorage.getItem("fpw")||"";
var ce=sessionStorage.getItem("cem")||"",cp=sessionStorage.getItem("cpw")||"";
var ck="";
if(!admin){
try{var hm=location.hash.match(/[#&]k=([A-Za-z0-9_-]{40,64})/);
if(hm){localStorage.setItem("ckey",hm[1]);history.replaceState(null,"",location.pathname+location.search);}
ck=localStorage.getItem("ckey")||"";}catch(e){var hm2=location.hash.match(/[#&]k=([A-Za-z0-9_-]{40,64})/);ck=hm2?hm2[1]:"";}
}
var club=null,info=null;
function esc(s){return String(s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c];});}
function show(el,t,cls){el.hidden=false;el.textContent=t;el.className="msg "+cls;}
function api(path,method,body){
var h={};
if(admin)h["x-admin-password"]=pw;else if(ck)h["x-club-key"]=ck;else{h["x-club-email"]=encodeURIComponent(ce);h["x-club-password"]=encodeURIComponent(cp);}
var isForm=typeof FormData!=="undefined"&&body instanceof FormData;
if(body&&!isForm)h["content-type"]="application/json";
return fetch(path,{method:method||"GET",headers:h,body:body?(isForm?body:JSON.stringify(body)):undefined}).then(function(r){return r.json().catch(function(){return {};}).then(function(d){if(!r.ok){var e=new Error(d.error||"Something went wrong. Please try again.");e.status=r.status;e.data=d;throw e;}return d;});});
}
function fatal(t){$("fatal").hidden=false;$("fatal").textContent=t;["loginCard","mustCard","portal"].forEach(function(i){$(i).hidden=true;});}
function showOnly(id){["loginCard","mustCard","portal"].forEach(function(i){$(i).hidden=i!==id;});}
${UPLOAD_JS}

/* ---------- club information ---------- */
function checked(n){return Array.prototype.map.call(document.querySelectorAll('input[name="'+n+'"]:checked'),function(x){return x.value;});}
function hallOptions(sel){return '<option value="">Somewhere else, or ask the club</option>'+info.halls.map(function(h){return '<option value="'+esc(h.id)+'"'+(sel===h.id?' selected':'')+'>'+esc(h.name)+'</option>';}).join("");}
function lessonRow(l,i){
var kinds=(info.lessonKinds||[["square","Square dancing"]]).map(function(k){return '<option value="'+esc(k[0])+'"'+((l.kind||"square")===k[0]?' selected':'')+'>'+esc(k[1])+'</option>';}).join("");
var dows=info.dows.map(function(d,k){return '<option value="'+k+'"'+(+l.dow===k?' selected':'')+'>'+d+'</option>';}).join("");
return '<div class="lrow" data-i="'+i+'"><h3>Class '+(i+1)+'</h3>'+
'<div class="row"><div><label for="ld'+i+'">Night</label><select id="ld'+i+'" class="l-dow">'+dows+'</select></div><div><label for="ls'+i+'">Starting <small>(for example: from Jan 13)</small></label><input id="ls'+i+'" class="l-starts" maxlength="30" value="'+esc(l.starts||"")+'"></div></div>'+
'<div class="row"><div><label for="lt'+i+'">Time <small>(for example: 7&ndash;8:30 pm)</small></label><input id="lt'+i+'" class="l-time" maxlength="30" value="'+esc(l.time||"")+'"></div><div><label for="lc'+i+'">Cost <small>(for example: $5 / lesson)</small></label><input id="lc'+i+'" class="l-cost" maxlength="60" value="'+esc(l.cost||"")+'"></div></div>'+
'<label for="lq'+i+'">Kind of dancing <small>(this is what the Learn page filter uses)</small></label><select id="lq'+i+'" class="l-kind">'+kinds+'</select>'+
'<label for="lk'+i+'">Class <small>(for example: Beginning square dance)</small></label><input id="lk'+i+'" class="l-cls" maxlength="100" value="'+esc(l.cls||"")+'">'+
'<label for="lh'+i+'">Where</label><select id="lh'+i+'" class="l-hall">'+hallOptions(l.hall||"")+'</select>'+
'<input class="l-other" maxlength="80" aria-label="Another place, if it is not in the list" placeholder="Not in the list? Type the place and address" value="'+esc(l.other||"")+'" style="margin-top:8px">'+
'<label for="lx'+i+'">Special offer <small>(optional, shown in bold, for example: First lesson is free)</small></label><input id="lx'+i+'" class="l-deal" maxlength="60" value="'+esc(l.deal||"")+'">'+
'<p style="margin:14px 0 0"><button type="button" class="del small l-del">Remove this class</button></p></div>';
}
function collectLessons(){
return Array.prototype.map.call(document.querySelectorAll("#lessons .lrow"),function(r){var g=function(c){return r.querySelector(c).value;};
return {kind:g(".l-kind"),dow:g(".l-dow"),starts:g(".l-starts"),time:g(".l-time"),cost:g(".l-cost"),cls:g(".l-cls"),hall:g(".l-hall"),other:g(".l-other"),deal:g(".l-deal")};});
}
function drawLessons(list){
$("lessons").innerHTML=list.length?list.map(lessonRow).join(""):'<p class="hint">No classes listed yet. Press "Add a class" to add one.</p>';
}
function fill(d){
info=d;club=d.club;
$("h1").textContent=club.name||"New club";
$("h2").textContent=admin?(isNew?"Add a club":"Edit this club"):"Your club";
$("name").value=club.name||"";$("style").value=club.style||"";$("sched").value=club.sched||"";$("other").value=club.other||"";
$("site").value=club.site||"";$("phone").value=club.phone||"";$("email").value=club.email||"";$("note").value=club.note||"";
$("halls").innerHTML=d.halls.map(function(h){return '<label class="chk"><input type="checkbox" name="hall" value="'+esc(h.id)+'"'+(club.halls.indexOf(h.id)>-1?' checked':'')+'><span>'+esc(h.name)+'<small>'+esc(h.address)+'</small></span></label>';}).join("");
drawLessons(d.lessons||[]);
$("lessonsCard").hidden=isNew;
$("flyerCard").hidden=admin;$("pwCard").hidden=admin||!!ck;
if(admin){
$("adminOnly").hidden=false;$("name").required=true;
var ks=(club.kind||"").split(" ");
$("kinds").innerHTML=d.kinds.map(function(k){return '<label class="chk"><input type="checkbox" name="kind" value="'+k[0]+'"'+(ks.indexOf(k[0])>-1?' checked':'')+'><span>'+esc(k[1])+'</span></label>';}).join("");
$("adminBox").hidden=isNew;
if(!isNew){drawLogin(d.login);drawLink(d.link);}
}else{
$("signed").hidden=false;$("signedName").textContent=club.name;
loadFlyers();
}
showOnly("portal");
}
$("f").addEventListener("submit",function(e){
e.preventDefault();
var b=$("save");b.disabled=true;$("msg").hidden=true;
var body={style:$("style").value,sched:$("sched").value,halls:checked("hall"),other:$("other").value,site:$("site").value,phone:$("phone").value,email:$("email").value,note:$("note").value};
if(admin){body.name=$("name").value;body.kind=checked("kind");}
var p=admin?(isNew?api("/api/admin/clubs","POST",body):api("/api/admin/clubs/"+encodeURIComponent(cid),"PUT",body)):api("/api/club/me","POST",body);
p.then(function(d){
if(admin&&isNew){location.href="/club-edit?id="+encodeURIComponent(d.id);return;}
show($("msg"),"Saved. The change is on the website now.","ok");
$("seeIt").hidden=false;$("seeLink").href="/clubs#club-"+encodeURIComponent(d.id);
if(admin)$("h1").textContent=$("name").value;
}).catch(function(er){show($("msg"),er.message,"err");}).then(function(){b.disabled=false;});
});

/* ---------- lessons ---------- */
$("addLesson").addEventListener("click",function(){
var list=collectLessons();
if(list.length>=8){show($("lmsg2"),"Eight classes is the most that fits. Please remove one first.","err");return;}
list.push({kind:String(club.kind||"square").split(" ")[0],dow:0,starts:"",time:"",cost:"",cls:"",hall:(club.halls&&club.halls[0])||"",other:"",deal:""});
drawLessons(list);
var rows=document.querySelectorAll("#lessons .lrow");rows[rows.length-1].querySelector("select").focus();
});
$("lessons").addEventListener("click",function(e){
var b=e.target.closest(".l-del");if(!b)return;
var list=collectLessons();list.splice(+b.closest(".lrow").getAttribute("data-i"),1);drawLessons(list);
});
$("saveLessons").addEventListener("click",function(){
var b=this;b.disabled=true;$("lmsg2").hidden=true;
var body={lessons:collectLessons()};
(admin?api("/api/admin/clubs/"+encodeURIComponent(cid)+"/lessons","PUT",body):api("/api/club/lessons","POST",body)).then(function(){
show($("lmsg2"),"Saved. The Learn page is updated now.","ok");$("seeLearn").hidden=false;
}).catch(function(er){show($("lmsg2"),er.message,"err");}).then(function(){b.disabled=false;});
});

/* ---------- flyers (club mode) ---------- */
function nice(d){var p=d.split("-");return new Date(+p[0],+p[1]-1,+p[2]).toLocaleDateString("en-US",{weekday:"short",month:"short",day:"numeric",year:"numeric"});}
function loadFlyers(){
return api("/api/club/flyers").then(function(list){
$("flList").innerHTML=list.length?list.map(function(f){
var th=(f.pdf&&!f.preview)?'<div class="pdfbox">PDF</div>':'<img src="'+esc(f.preview||f.file)+'" alt="">';
return '<div class="item">'+th+'<div class="t"><b>'+esc(f.title)+'</b><span>'+esc(f.type)+' &middot; '+nice(f.date)+(f.end?' to '+nice(f.end):'')+'</span></div><button class="del small" type="button" data-id="'+esc(f.id)+'" data-t="'+esc(f.title)+'">Delete</button></div>';
}).join(""):'<p class="hint">No flyers from your club are up right now.</p>';
}).catch(function(){});
}
$("flList").addEventListener("click",function(e){
var b=e.target.closest("button.del");if(!b)return;
if(!confirm("Take down '"+b.getAttribute("data-t")+"'?"))return;
b.disabled=true;
api("/api/club/flyers/"+encodeURIComponent(b.getAttribute("data-id")),"DELETE").then(loadFlyers).catch(function(er){alert(er.message);b.disabled=false;});
});
$("ff").addEventListener("submit",function(e){
e.preventDefault();
var f=$("fl_file").files[0];if(!f)return;
var btn=$("fl_post");btn.disabled=true;btn.textContent="Posting...";$("flMsg").hidden=true;
(f.type==="application/pdf"?pdfToPicture(f).then(function(pv){return {file:f,preview:pv};},function(){return {file:f,preview:null};}):shrink(f).then(function(x){return {file:x,preview:null};})).then(function(o){
var fd=new FormData();
if(o.preview)fd.append("preview",o.preview,"preview.jpg");
fd.append("title",$("fl_title").value);fd.append("type",$("fl_type").value);fd.append("date",$("fl_date").value);
fd.append("end",$("fl_end").value);fd.append("where",$("fl_where").value);fd.append("file",o.file,o.file.name||"flyer");
return api("/api/club/flyers","POST",fd);
}).then(function(){
show($("flMsg"),"Done! Your flyer is on the Flyers page. It can take up to a minute to show.","ok");
$("ff").reset();return loadFlyers();
}).catch(function(er){show($("flMsg"),er.message,"err");}).then(function(){btn.disabled=false;btn.textContent="Post flyer";});
});

/* ---------- sign in, password ---------- */
function signOut(){if(ck&&!confirm("Sign out on this device? To come back you will need to open your private link again."))return;try{localStorage.removeItem("ckey");}catch(e){}ck="";sessionStorage.removeItem("cem");sessionStorage.removeItem("cpw");ce="";cp="";$("lp").value="";$("fatal").hidden=true;showOnly("loginCard");}
function enter(){
api("/api/club/me").then(function(d){
if(d.mustChange){showOnly("mustCard");return;}
fill(d);
}).catch(function(er){
if(ck&&(er.status===401||er.status===429)){if(er.status===401){try{localStorage.removeItem("ckey");}catch(e2){}ck="";}showOnly("loginCard");show($("lmsg"),er.message,"err");}
else if(er.status===401||er.status===429){sessionStorage.removeItem("cem");sessionStorage.removeItem("cpw");ce="";cp="";showOnly("loginCard");show($("lmsg"),er.message,"err");}
else fatal(er.message);
});
}
$("lf").addEventListener("submit",function(e){
e.preventDefault();
ce=$("le").value.trim().toLowerCase();cp=$("lp").value;
var b=$("lgo");b.disabled=true;$("lmsg").hidden=true;
api("/api/club/login","POST").then(function(){
sessionStorage.setItem("cem",ce);sessionStorage.setItem("cpw",cp);enter();
}).catch(function(er){show($("lmsg"),er.message,"err");}).then(function(){b.disabled=false;});
});
$("lshow").addEventListener("click",function(){var h=$("lp").type==="password";$("lp").type=h?"text":"password";this.textContent=h?"Hide":"Show";this.setAttribute("aria-pressed",h?"true":"false");});
$("signout").addEventListener("click",signOut);
function changePw(a,b,msg,done){
if(a!==b){show(msg,"The two passwords are not the same.","err");return;}
api("/api/club/password","POST",{next:a}).then(function(){cp=a;sessionStorage.setItem("cpw",a);done();}).catch(function(er){show(msg,er.message,"err");});
}
$("mgo").addEventListener("click",function(){changePw($("mp1").value,$("mp2").value,$("mmsg"),function(){$("mp1").value="";$("mp2").value="";enter();});});
$("cpgo").addEventListener("click",function(){changePw($("cp1").value,$("cp2").value,$("cpmsg"),function(){$("cp1").value="";$("cp2").value="";show($("cpmsg"),"Done. Your password is changed. Please remember it.","ok");});});

/* ---------- admin tools ---------- */
function drawLink(l){
l=l||{};
$("linkState").textContent=l.has?("A link is active, made "+nice((l.at||"").slice(0,10))+(l.last?". Last used "+nice(l.last.slice(0,10))+".":". Not used yet.")):"No link yet.";
$("mkLink").textContent=l.has?"Make a new link (stops the old one)":"Create access link";
$("rmLink").hidden=!l.has;
}
function drawLogin(l){
l=l||{};
$("loginState").textContent=l.email?("Login email: "+l.email+(l.hasPw?(l.must?" (has not signed in yet, still on the temporary password)":(l.last?" (last signed in "+nice(l.last.slice(0,10))+")":"")):"")):"No login yet. Type the email of the person who will keep this club up to date.";
$("lemailA").value=l.email||"";
$("rmLogin").hidden=!l.email;
}
if(admin){
$("mkLogin").addEventListener("click",function(){
var b=this,em=$("lemailA").value.trim();
if(!em){show($("fatal"),"Please type the person's email address first.","err");return;}
$("fatal").hidden=true;b.disabled=true;
api("/api/admin/clubs/"+encodeURIComponent(cid)+"/login","POST",{email:em}).then(function(d){
$("tempPw").textContent=d.temp;
$("invite").value="Hello! Here is the login for "+club.name+" on the Spokane Area Council website, so your club can keep its information up to date.\\n\\nSign in at: "+location.origin+"/club\\nEmail: "+d.email+"\\nTemporary password: "+d.temp+"\\n\\nThe first time you sign in you will choose your own password. After that you can update your club's information and beginner lessons, and post flyers for your club's events.";
$("tempBox").hidden=false;
drawLogin({email:d.email,hasPw:true,must:true});
}).catch(function(er){alert(er.message);}).then(function(){b.disabled=false;});
});
$("copyInvite").addEventListener("click",function(){var t=$("invite");t.select();var done=function(){$("copyInvite").textContent="Copied!";setTimeout(function(){$("copyInvite").textContent="Copy this message";},1800);};
if(navigator.clipboard)navigator.clipboard.writeText(t.value).then(done,function(){document.execCommand("copy");done();});else{document.execCommand("copy");done();}});
$("mkLink").addEventListener("click",function(){
var b=this;
if(!$("rmLink").hidden&&!confirm("Make a new link? The old link will stop working right away."))return;
$("fatal").hidden=true;b.disabled=true;
api("/api/admin/clubs/"+encodeURIComponent(cid)+"/link","POST").then(function(d){
$("linkMsg").value="Hello! Here is a private link for "+club.name+" on the Spokane Area Council website, so your club can keep its information up to date.\\n\\n"+d.link+"\\n\\nOpen it to update your club's details, your beginner lessons and your flyers. There is no password. Anyone who has this link can change your club's information, so please do not post it or forward it. Save this message or bookmark the page so you can come back any time.\\n\\nThank you!";
$("linkBox").hidden=false;drawLink({has:true,at:new Date().toISOString(),last:""});
}).catch(function(er){alert(er.message);}).then(function(){b.disabled=false;});
});
$("copyLink").addEventListener("click",function(){var t=$("linkMsg");t.select();var done=function(){$("copyLink").textContent="Copied!";setTimeout(function(){$("copyLink").textContent="Copy this message";},1800);};
if(navigator.clipboard)navigator.clipboard.writeText(t.value).then(done,function(){document.execCommand("copy");done();});else{document.execCommand("copy");done();}});
$("rmLink").addEventListener("click",function(){
if(!confirm("Turn off the link? Nobody will be able to use it until you make a new one."))return;
api("/api/admin/clubs/"+encodeURIComponent(cid)+"/link","DELETE").then(function(){$("linkBox").hidden=true;drawLink({});}).catch(function(er){alert(er.message);});
});
$("rmLogin").addEventListener("click",function(){
if(!confirm("Remove the login for this club? Nobody will be able to sign in for it until you create a new one."))return;
api("/api/admin/clubs/"+encodeURIComponent(cid)+"/login","DELETE").then(function(){$("tempBox").hidden=true;drawLogin({});}).catch(function(er){alert(er.message);});
});
$("del").addEventListener("click",function(){
if(!confirm("Delete '"+(club&&club.name)+"' from the website? This cannot be undone."))return;
api("/api/admin/clubs/"+encodeURIComponent(cid),"DELETE").then(function(){location.href="/admin";}).catch(function(er){alert(er.message);});
});
}

/* ---------- start ---------- */
if(admin){
if(!pw){fatal("Please open this page from the admin page, so it knows the Council password.");var a=document.createElement("p");a.innerHTML='<a href="/admin">Go to the admin page</a>';$("fatal").appendChild(a);}
else if(isNew){info={halls:HALLS_LIST,kinds:KINDS_LIST,dows:DOWS_LIST};fill({club:{name:"",kind:"square",style:"",sched:"",halls:[],other:"",site:"",phone:"",email:"",note:""},halls:HALLS_LIST,kinds:KINDS_LIST,dows:DOWS_LIST,lessons:[]});}
else api("/api/admin/clubs/"+encodeURIComponent(cid)).then(fill).catch(function(er){fatal(er.message);});
}else if(ck||(ce&&cp)){enter();}
else showOnly("loginCard");
})();
</script>
</body></html>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (path === "/admin") {
      return new Response(ADMIN_HTML, {
        headers: { "content-type": "text/html; charset=utf-8", "x-robots-tag": "noindex, nofollow", "cache-control": "no-store" },
      });
    }

    if (path === "/club-edit" || path === "/club") {
      const page = CLUB_HTML.replace(/HALLS_LIST/g, () => JSON.stringify(HALLS.map((h) => ({ id: h.id, name: h.name, address: h.street + ", " + h.city })))).replace(/KINDS_LIST/g, () => JSON.stringify(KINDS)).replace(/DOWS_LIST/g, () => JSON.stringify(DOWS));
      return new Response(page, { headers: { "content-type": "text/html; charset=utf-8", "x-robots-tag": "noindex, nofollow", "cache-control": "no-store", "referrer-policy": "no-referrer" } });
    }
    if ((path === "/clubs" || path === "/clubs.html") && (request.method === "GET" || request.method === "HEAD")) return clubsPage(request, env);
    if ((path === "/" || path === "/index.html") && (request.method === "GET" || request.method === "HEAD")) return homeFaqPage(request, env, "/");
    if ((path === "/faq" || path === "/faq.html") && (request.method === "GET" || request.method === "HEAD")) return homeFaqPage(request, env, "/faq");
    if ((path === "/learn" || path === "/learn.html") && (request.method === "GET" || request.method === "HEAD")) return learnPage(request, env);
    if ((path === "/wda-calendar" || path === "/wda-calendar.html") && (request.method === "GET" || request.method === "HEAD")) return calendarPage(request, env);
    if (path === "/council-board-members" && (request.method === "GET" || request.method === "HEAD")) return Response.redirect(new URL("/council", url).toString(), 301);
    if ((path === "/dances" || path === "/dances.html") && (request.method === "GET" || request.method === "HEAD")) return Response.redirect(new URL("/calendar", url).toString(), 301);
    if (path === "/api/calendar" && request.method === "GET") {
      try { return await calendarApi(request, env, url); } catch (e) { return json({ error: "The calendar is not available right now.", detail: String(e && e.message || e).slice(0, 200) }, 503, { "cache-control": "no-store" }); }
    }
    if (path === "/calendar.ics" && request.method === "GET") {
      try { return await calendarIcs(request, env); } catch (e) { return new Response("The calendar is not available right now.", { status: 503 }); }
    }

    if (path === "/api/flyers" && request.method === "GET") {
      return json(await listFlyers(env), 200, { "cache-control": "no-store" });
    }
    let m = path.match(/^\/api\/flyers\/([a-z0-9]+)\/(file|preview)$/);
    if (m && request.method === "GET") {
      const admin = request.headers.get("x-admin-password") ? (await checkAuth(request, env)) === null : false;
      return sendFile(m[1], env, m[2], url.searchParams.get("download") === "1", admin);
    }
    if (path === "/api/config" && request.method === "GET") {
      return json({ turnstile: env.TURNSTILE_SECRET && env.TURNSTILE_SITEKEY ? env.TURNSTILE_SITEKEY : "" }, 200, { "cache-control": "no-store" });
    }
    if (path === "/api/submit" && request.method === "POST") return submitFlyer(request, env);
    if (path === "/api/contact" && request.method === "POST") return submitContact(request, env);

    if (path === "/api/admin/me" && request.method === "GET") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      const own = await ownPasswords(env);
      /* note when each person last opened the admin page (the time shown is the visit BEFORE this one) */
      const seen = {};
      try {
        const D = await pwTable(env);
        ((await D.prepare("SELECT name, at FROM admin_seen").all()).results || []).forEach((r) => { seen[r.name] = r.at; });
        await D.prepare("INSERT INTO admin_seen (name, at) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET at = excluded.at").bind(whoIs(request), new Date().toISOString()).run();
      } catch (e) { /* the list still works without it */ }
      return json({ name: whoIs(request), main: whoIs(request) === MAIN, people: adminPeople(env).map((p) => ({ name: p.name, main: p.main, own: !p.main && !!own[p.name], last: seen[p.name] || "" })) }, 200, { "cache-control": "no-store" });
    }
    if (path === "/api/admin/password" && request.method === "POST") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      const who = whoIs(request);
      if (who === MAIN) return json({ error: "The main login is changed in Cloudflare (the ADMIN_PASSWORD secret), not here." }, 400);
      const b = await readJson(request);
      const next = String((b && b.next) || "");
      if (next.length < 12 || next.length > 100) return json({ error: "Please choose a password with at least 12 letters or numbers." }, 400);
      if (next === (request.headers.get("x-admin-password") || "")) return json({ error: "That is the same as your current password. Please choose a new one." }, 400);
      const D = await pwTable(env);
      const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
      await D.prepare("INSERT INTO admin_pw (name, salt, hash, changed) VALUES (?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET salt = excluded.salt, hash = excluded.hash, changed = excluded.changed")
        .bind(who, salt, await hashPw(next, salt), new Date().toISOString()).run();
      return json({ ok: true });
    }
    if (path === "/api/admin/password/reset" && request.method === "POST") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      if (whoIs(request) !== MAIN) return json({ error: "Only the main login can reset someone else's password." }, 403);
      const b = await readJson(request);
      const D = await pwTable(env);
      await D.prepare("DELETE FROM admin_pw WHERE name = ?").bind(String((b && b.name) || "")).run();
      return json({ ok: true });
    }
    if (path === "/api/admin/flyers" && request.method === "GET") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      return json({ live: await listFlyers(env, "live"), pending: await listFlyers(env, "pending") }, 200, { "cache-control": "no-store" });
    }
    if (path === "/api/admin/flyers" && request.method === "POST") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      return addFlyer(request, env);
    }
    m = path.match(/^\/api\/admin\/flyers\/([a-z0-9]+)\/approve$/);
    if (m && request.method === "POST") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      const D = await db(env);
      await D.prepare("UPDATE flyers SET status = 'live' WHERE id = ? AND status = 'pending'").bind(m[1]).run();
      return json({ ok: true });
    }
    if (path === "/api/admin/backup" && request.method === "GET") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      try {
        const b = await buildBackup(env);
        return new Response(b.body, { headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "content-disposition": 'attachment; filename="council-website-backup-' + todayPacific() + '.json"' } });
      } catch (e) { return json({ error: "Could not make the backup: " + e.message }, 500); }
    }
    if (path === "/api/admin/backup-email" && request.method === "POST") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      try { await emailBackup(env); } catch (e) { return json({ error: e.message }, 500); }
      return json({ ok: true });
    }
    if (path === "/api/admin/test-email" && request.method === "POST") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      try {
        const n = await countPending(env);
        await sendEmail(env, "Test email from the Council website", "This is a test. Email from the Spokane Area Council website is working.\n\nFlyers waiting for approval right now: " + n + "\n" + adminLink(env));
      } catch (e) { return json({ error: e.message }, 500); }
      return json({ ok: true });
    }
    m = path.match(/^\/api\/admin\/flyers\/([a-z0-9]+)$/);
    if (m && request.method === "PUT") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      return updateFlyer(request, env, m[1]);
    }
    if (m && request.method === "DELETE") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      const D = await db(env);
      await D.prepare("DELETE FROM flyers WHERE id = ?").bind(m[1]).run();
      await env.FLYERS.delete("f:" + m[1]);
      await env.FLYERS.delete("v:" + m[1]);
      return json({ ok: true });
    }
    if (path === "/api/admin/faq" && (request.method === "GET" || request.method === "PUT")) {
      const bad = await checkAuth(request, env); if (bad) return bad;
      if (request.method === "GET") return json(await listFaq(env), 200, { "cache-control": "no-store" });
      let b; try { b = JSON.parse(await request.text()); } catch (e) { b = null; }
      const p = parseFaq(b && b.faq); if (p.error) return json({ error: p.error }, 400);
      const D = await fdb(env);
      const stmts = [D.prepare("DELETE FROM faq")].concat(p.list.map((f, i) => D.prepare("INSERT INTO faq (grp, q, a, pos) VALUES (?, ?, ?, ?)").bind(f.g, f.q, f.a, i)));
      await D.batch(stmts);
      return json({ ok: true });
    }
    if (path === "/api/photos" && request.method === "GET") {
      return json(await listPhotos(env), 200, { "cache-control": "public, max-age=30" });
    }
    let pm = path.match(/^\/api\/photos\/([a-f0-9]+)\/(full|thumb)$/);
    if (pm && request.method === "GET") return sendPhoto(pm[1], env, pm[2]);
    if (path === "/api/admin/photos" && request.method === "POST") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      return addPhoto(request, env);
    }
    pm = path.match(/^\/api\/admin\/photos\/([a-f0-9]+)$/);
    if (pm && request.method === "PUT") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      const b = await readJson(request); if (!b) return json({ error: "Please try again." }, 400);
      const D = await pdb(env); const cap = clean(b.caption, 160);
      await D.prepare("UPDATE photos SET caption = ?, alt = ? WHERE id = ?").bind(cap, cap, pm[1]).run();
      return json({ ok: true });
    }
    if (pm && request.method === "DELETE") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      const D = await pdb(env);
      await D.prepare("DELETE FROM photos WHERE id = ?").bind(pm[1]).run();
      await env.FLYERS.delete("p:" + pm[1]);
      await env.FLYERS.delete("t:" + pm[1]);
      return json({ ok: true });
    }
    if (path === "/api/clubs" || path.indexOf("/api/club/") === 0 || path.indexOf("/api/admin/clubs") === 0) {
      const res = await clubRoutes(request, env, path);
      if (res) return res;
    }
    if (path.indexOf("/api/") === 0) return json({ error: "Not found" }, 404);

    /* everything else is a page or picture from the site files; an unknown address gets the friendly "page not found" page */
    const asset = await env.ASSETS.fetch(request);
    if (asset.status !== 404 || (request.method !== "GET" && request.method !== "HEAD")) return asset;
    try {
      const nf = await getAsset(request, env, "/404");
      if (nf.ok) return new Response(request.method === "HEAD" ? null : nf.body, { status: 404, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" } });
    } catch (e) { console.error("Not-found page: " + e.message); }
    return asset;
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(dailyCheck(env).catch((e) => console.error("Daily flyer email failed: " + e.message)));
    if (pacificHour() === 20 && pacificWeekday() === "Sun") ctx.waitUntil(emailBackup(env).catch((e) => console.error("Weekly backup email failed: " + e.message)));
  },
};

const ADMIN_HTML = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Admin | Spokane Area Council</title>
${FONTS_LINK}
<style>${PRIVATE_CSS}
html{scroll-behavior:smooth}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
.card{scroll-margin-top:calc(var(--nh,60px) + 16px)}
#clubsList .item .t span,#pwPeople .item .t span{display:block}
nav.tabs{position:sticky;top:0;z-index:20;display:flex;flex-wrap:wrap;gap:8px;margin:-26px -18px 18px;padding:10px 18px;background:var(--bg);border-bottom:2px solid var(--rule)}
nav.tabs select{display:none;width:100%;font:700 1rem var(--caps);letter-spacing:.04em;color:var(--ink);background:var(--surface);border:2px solid var(--rule);border-radius:2px;padding:9px 12px 8px;box-shadow:3px 3px 0 var(--rule)}
@media (max-width:700px){nav.tabs a{display:none}nav.tabs select{display:block}}
nav.tabs a{flex:none;font:700 1rem var(--caps);letter-spacing:.04em;color:var(--ink);text-decoration:none;background:var(--surface);border:2px solid var(--rule);border-radius:2px;padding:6px 14px 5px;box-shadow:3px 3px 0 var(--rule)}
nav.tabs a:hover{background:var(--wash)}
nav.tabs a[aria-current="true"]{background:var(--rule);color:var(--bg)}
nav.tabs a[hidden]{display:none}
nav.tabs .badge{margin-left:2px;padding:0 7px}
.totop{position:fixed;right:16px;bottom:16px;z-index:30;font:700 1.05rem var(--caps);letter-spacing:.05em;background:var(--violet);color:#fffdf8;border:2px solid var(--rule);border-radius:2px;padding:10px 16px 9px;box-shadow:4px 4px 0 var(--rule);cursor:pointer;margin:0}
.totop[hidden]{display:none}
@media (prefers-color-scheme:dark){.totop{color:#150d1b}nav.tabs a[aria-current="true"]{color:#150d1b}}
@media print{nav.tabs,.totop{display:none}}
</style></head><body>
<header><div class="hd"><img src="/logo-header.webp" alt=""><div><h1>Council admin <span class="pill">Private</span></h1><p>Spokane Area Council. Flyers and club information.</p><p id="who" hidden></p></div></div></header>
<main>
<section class="card" id="login">
<h2>Enter the Council password</h2>
<label for="pw">Password</label>
<div class="pwrow"><input id="pw" type="password" autocomplete="current-password"><button type="button" class="light" id="showpw" aria-pressed="false">Show</button></div>
<p style="margin:16px 0 0"><button id="go" type="button">Unlock</button></p>
<div class="msg err" id="loginMsg" hidden></div>
</section>

<div id="app" hidden>
<nav class="tabs" id="tabs" aria-label="Jump to a section">
<a href="#pendCard" id="tPend" hidden>Approvals <span class="badge" id="tPendN"></span></a>
<a href="#addCard">Add flyer</a>
<a href="#liveCard">Live flyers</a>
<a href="#galCard">Gallery</a>
<a href="#faqCard">FAQ</a>
<a href="#clubsCard">Clubs</a>
<a href="#emailCard">Daily email</a>
<a href="#backupCard">Backup</a>
<a href="#loginCard">My login</a>
<select id="tabSel" aria-label="Jump to a section"></select>
</nav>
<section class="card" id="pendCard" hidden>
<h2>Waiting for your approval <span class="badge" id="pendN">0</span></h2>
<div id="pend"></div>
<p class="hint"><b>Approve</b> puts the flyer on the Flyers page. <b>Reject</b> deletes it. Visitors cannot see these until you approve them.</p>
</section>

<section class="card" id="addCard">
<h2>Add a flyer</h2>
<form id="f">
<label for="title">Title <small>(for example, Summer Festival &amp; Salmon BBQ)</small></label>
<input id="title" maxlength="80" required>
<div class="row">
<div><label for="type">Type</label>
<select id="type"><option>Dance</option><option>Lessons</option><option>Special event</option></select></div>
<div><label for="date">Event date</label><input id="date" type="date" required></div>
</div>
<label for="end">Last day <small>(only if the event lasts more than one day, otherwise leave empty)</small></label>
<input id="end" type="date">
<label for="where">Where <small>(optional)</small></label>
<input id="where" maxlength="100" placeholder="Western Dance Center">
<label for="slot">Also show on the Special Events page <small>(optional)</small></label>
<select id="slot"><option value="">No, only on the Flyers page</option>${SLOTS.map((s) => '<option value="' + s[0] + '">Under: ' + s[1].replace(/&/g, "&amp;") + "</option>").join("")}</select>
<label for="file">Flyer picture or PDF</label>
<input id="file" type="file" accept="image/*,application/pdf" required>
<p class="hint">Files can be up to 24 MB. Visitors can open and download your file. For a PDF, a picture of its first page is made so it shows on the website.</p>
<p style="margin:18px 0 0"><button id="post" type="submit">Post flyer</button></p>
<div class="msg" id="msg" hidden></div>
</form>
<p class="hint"><b>The flyer disappears from the website by itself the day after the event.</b></p>
</section>

<section class="card" id="liveCard">
<h2>Flyers on the website now</h2>
<div id="list"><p class="hint">Loading...</p></div>
<p class="hint">Tap Edit to change a flyer's details or picture. Tap Delete to take a flyer down early.</p>
</section>
<dialog id="edDlg" aria-labelledby="edH">
<form id="edF" method="dialog">
<h2 id="edH">Edit flyer</h2>
<label for="edTitle">Title</label>
<input id="edTitle" maxlength="80" required>
<div class="row">
<div><label for="edType">Type</label><select id="edType"><option>Dance</option><option>Lessons</option><option>Special event</option></select></div>
<div><label for="edDate">Event date</label><input id="edDate" type="date" required></div>
</div>
<label for="edEnd">Last day <small>(only if more than one day, otherwise leave empty)</small></label>
<input id="edEnd" type="date">
<label for="edWhere">Where <small>(optional)</small></label>
<input id="edWhere" maxlength="100">
<label for="edClub">Hosted by club <small>(optional)</small></label>
<select id="edClub"><option value="">No club</option></select>
<label for="edSlot">Also show on the Special Events page <small>(optional)</small></label>
<select id="edSlot"><option value="">No, only on the Flyers page</option>${SLOTS.map((s) => '<option value="' + s[0] + '">Under: ' + s[1].replace(/&/g, "&amp;") + "</option>").join("")}</select>
<label for="edFile">Replace the picture or PDF <small>(only if you want to swap it; otherwise leave empty)</small></label>
<input id="edFile" type="file" accept="image/*,application/pdf">
<p style="margin:18px 0 0"><button id="edSave" type="submit">Save changes</button> <button id="edCancel" class="light" type="button">Cancel</button></p>
<div class="msg" id="edMsg" hidden></div>
</form>
</dialog>
<section class="card" id="galCard">
<h2>Photo gallery</h2>
<p class="hint" style="margin-top:0">Add pictures to the Gallery page. You can pick several at once, and they are resized for you.</p>
<label for="gFiles">Pictures</label>
<input id="gFiles" type="file" accept="image/*" multiple>
<label for="gCap">Caption <small>(optional, shown under the picture)</small></label>
<input id="gCap" type="text" maxlength="160">
<p style="margin:14px 0 0"><button id="gAdd" type="button">Add pictures</button></p>
<div class="msg" id="gMsg" hidden></div>
<div id="gList"><p class="hint">Loading...</p></div>
<p class="hint">Change a caption and tap Save, or tap Delete to take a picture down. New pictures appear first on the page.</p>
</section>

<section class="card" id="faqCard">
<h2>FAQ page</h2>
<p class="hint" style="margin-top:0">Edit the questions and answers on the FAQ page. Questions with the same group name are shown together under that heading. Press <b>Save FAQ</b> when you are done.</p>
<div id="faqList"><p class="hint">Loading...</p></div>
<p style="margin:14px 0 0"><button id="faqAdd" class="light" type="button">Add a question</button> <button id="faqSave" type="button">Save FAQ</button></p>
<div class="msg" id="faqMsg" hidden></div>
<p class="hint"><b>Formatting:</b> leave a blank line between paragraphs. Put two stars around words to make them bold, like **this**. Make a link like [Learn to dance](learn.html) or [our website](https://example.org). Type {NEXT_LESSONS} where you want the sentence about when the current classes start (it fills itself in from the Learn page).</p>
</section>

<section class="card" id="clubsCard">
<h2>Clubs</h2>
<div id="clubsList"><p class="hint">Loading...</p></div>
<p style="margin:16px 0 0"><a class="clubbtn" href="/club-edit?new=1">Add a club</a></p>
<p class="hint">Each club has one person who signs in at <b>/club</b> to keep the club's information, beginner lessons and flyers up to date. Their changes show on the website right away. <b>Edit</b> lets you change anything for any club and set up that person's login.</p>
</section>
<section class="card" id="emailCard">
<h2>Daily email</h2>
<p class="hint" style="margin-top:0">At 8 pm every day, an email is sent only if flyers are waiting for approval.</p>
<p style="margin:14px 0 0"><button class="light" id="testmail" type="button">Send me a test email</button></p>
<div class="msg" id="mailMsg" hidden></div>
</section>
<section class="card" id="backupCard">
<h2>Backup</h2>
<p class="hint" style="margin-top:0">Every Sunday at 8 pm, the Council email addresses get a backup file with all the club, lesson, FAQ, photo and flyer information. It does not include passwords, private links, flyer files or the gallery photos themselves. You can also make one right now.</p>
<p style="margin:14px 0 0"><button class="light" id="bkmail" type="button">Email me a backup now</button> <button class="light" id="bkdl" type="button">Download a backup</button></p>
<div class="msg" id="bkMsg" hidden></div>
</section>
<section class="card" id="loginCard">
<h2>Your login</h2>
<div id="pwMine" hidden>
<p class="hint" style="margin-top:0">You can choose your own password. Once you do, <b>only you</b> will know it.</p>
<label for="pwNew">New password <small>(at least 12 letters or numbers)</small></label>
<input id="pwNew" type="password" autocomplete="new-password">
<label for="pwNew2">Type it again</label>
<input id="pwNew2" type="password" autocomplete="new-password">
<p style="margin:14px 0 0"><button class="light" id="pwSave" type="button">Change my password</button></p>
</div>
<div id="pwMain" hidden>
<p class="hint" style="margin-top:0">You are signed in with the <b>main login</b>. It is changed in Cloudflare (the <code>ADMIN_PASSWORD</code> secret), and it always works. It can reset anyone else's password.</p>
<div id="pwPeople"></div>
</div>
<div class="msg" id="pwMsg" hidden></div>
</section>
<p><button class="light" id="out" type="button">Lock this page</button></p>
</div>
</main>
<button type="button" class="totop" id="toTop" aria-label="Back to the top" hidden><span aria-hidden="true">&uarr;</span> Top</button>
<script>
(function(){
var pw=sessionStorage.getItem("fpw")||"";
var $=function(i){return document.getElementById(i);};
function show(el,text,cls){el.hidden=false;el.textContent=text;if(cls)el.className="msg "+cls;}
function esc(s){return String(s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c];});}
function api(path,opts){opts=opts||{};opts.headers=Object.assign({"x-admin-password":pw},opts.headers||{});return fetch(path,opts).then(function(r){return r.json().catch(function(){return {};}).then(function(d){if(!r.ok)throw new Error(d.error||"Something went wrong.");return d;});});}
function nice(d){var p=d.split("-");return new Date(+p[0],+p[1]-1,+p[2]).toLocaleDateString("en-US",{weekday:"short",month:"short",day:"numeric",year:"numeric"});}
function blobUrl(path){return fetch(path,{headers:{"x-admin-password":pw}}).then(function(r){if(!r.ok)throw new Error("x");return r.blob();}).then(function(b){return URL.createObjectURL(b);});}
var FL={},CL=[];
function noFlyers(){if(!$("list").querySelector(".item"))$("list").innerHTML='<p class="hint">No flyers yet.</p>';}
function setPend(){var n=$("pend").querySelectorAll(".pitem").length;$("pendN").textContent=n;$("pendCard").hidden=!n;}
function load(){
return api("/api/admin/flyers").then(function(d){
var rows=d.live||[],pend=d.pending||[];
FL={};rows.concat(pend).forEach(function(f){FL[f.id]=f;});
$("login").hidden=true;$("app").hidden=false;
if(!rows.length){$("list").innerHTML='<p class="hint">No flyers yet.</p>';}else{
$("list").innerHTML=rows.map(function(f){
var th=(f.pdf&&!f.preview)?'<div class="pdfbox">PDF</div>':'<img src="'+esc(f.preview||f.file)+'" alt="">';
return '<div class="item">'+th+'<div class="t"><b>'+esc(f.title)+'</b><span>'+esc(f.type)+' &middot; '+nice(f.date)+(f.end?' to '+nice(f.end):'')+'</span></div><button class="light small edit" type="button" data-id="'+esc(f.id)+'">Edit</button><button class="del" type="button" data-id="'+esc(f.id)+'" data-t="'+esc(f.title)+'">Delete</button></div>';
}).join("");}
$("pend").innerHTML=pend.map(function(f){
var th=(f.pdf&&!f.preview)?'<div class="pdfbox">PDF</div>':'<img alt="" data-src="'+esc(f.preview||f.file)+'">';
return '<div class="item pitem" data-id="'+esc(f.id)+'" data-file="'+esc(f.file)+'" data-t="'+esc(f.title)+'">'+th+'<div class="t"><b>'+esc(f.title)+'</b><span>'+esc(f.type)+' &middot; '+nice(f.date)+(f.end?' to '+nice(f.end):'')+'</span>'+(f.where?'<span>Where: '+esc(f.where)+'</span>':'')+'<span>From: '+esc(f.name)+' &middot; <a href="mailto:'+esc(f.email)+'">'+esc(f.email)+'</a></span>'+(f.note?'<div class="note">'+esc(f.note)+'</div>':'')+'<button class="light small view" type="button">View full size</button> <button class="light small edit" type="button">Edit details</button></div><div class="acts"><button class="ok approve" type="button">Approve</button><button class="del reject" type="button">Reject</button></div></div>';
}).join("");
setPend();
Array.prototype.forEach.call($("pend").querySelectorAll("img[data-src]"),function(im){blobUrl(im.getAttribute("data-src")).then(function(u){im.src=u;}).catch(function(){});});
});
}
function when(iso){var d=new Date(iso);return isNaN(d)?"":d.toLocaleString("en-US",{weekday:"short",month:"short",day:"numeric",year:"numeric",hour:"numeric",minute:"2-digit"});}
function loadMe(){
return api("/api/admin/me").then(function(d){
$("who").hidden=false;$("who").textContent="Signed in as "+d.name+". People with a login: "+d.people.map(function(p){return p.name;}).join(", ")+".";
$("pwMine").hidden=d.main;$("pwMain").hidden=!d.main;
$("pwPeople").innerHTML=d.main?d.people.filter(function(p){return !p.main;}).map(function(p){
return '<div class="item"><div class="t"><b>'+esc(p.name)+'</b><span>'+(p.own?'Chose their own password':'Using the password you gave them')+'</span><span>'+(p.last?'Last signed in: '+when(p.last):'Has not signed in since sign-ins started being recorded')+'</span></div>'+(p.own?'<button class="light small" type="button" data-reset="'+esc(p.name)+'">Reset</button>':'')+'</div>';
}).join("")||'<p class="hint">No one else has a login yet.</p>':"";
}).catch(function(){});
}
$("pwSave").addEventListener("click",function(){
var a=$("pwNew").value,b=$("pwNew2").value,m=$("pwMsg");
if(a!==b){show(m,"The two passwords are not the same.","err");return;}
var btn=this;btn.disabled=true;
api("/api/admin/password",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({next:a})}).then(function(){
pw=a;sessionStorage.setItem("fpw",a);$("pwNew").value="";$("pwNew2").value="";show(m,"Done. Your password is changed. Please remember it: the Council cannot see it.","ok");return loadMe();
}).catch(function(er){show(m,er.message,"err");}).then(function(){btn.disabled=false;});
});
$("pwPeople").addEventListener("click",function(e){
var b=e.target.closest("button[data-reset]");if(!b)return;
var n=b.getAttribute("data-reset");
if(!confirm("Reset "+n+"'s password? They will have to use the password you originally gave them."))return;
b.disabled=true;
api("/api/admin/password/reset",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({name:n})}).then(function(){show($("pwMsg"),n+" is back on the password you gave them.","ok");return loadMe();}).catch(function(er){show($("pwMsg"),er.message,"err");b.disabled=false;});
});
function loadClubs(){
return api("/api/admin/clubs").then(function(list){
CL=list;
$("clubsList").innerHTML=list.length?list.map(function(c){
var st=c.login?(c.hasPw?(c.must?'Login set up, not signed in yet':(c.last?'Last signed in '+when(c.last):'Login set up')):'No login'):'No login yet';
return '<div class="item"><div class="t"><b>'+esc(c.name)+'</b><span>'+esc(c.style)+(c.sched?' &middot; '+esc(c.sched):'')+(c.updated?' &middot; changed '+nice(c.updated.slice(0,10))+(c.by?' by '+esc(c.by):''):'')+'</span><span>'+esc(st)+(c.login?' &middot; '+esc(c.login):'')+'</span></div><a class="clubedit" href="/club-edit?id='+encodeURIComponent(c.id)+'">Edit</a></div>';
}).join(""):'<p class="hint">No clubs yet.</p>';
});
}
function photoPrep(file){return new Promise(function(res,rej){var u=URL.createObjectURL(file),img=new Image();
img.onload=function(){
function mk(max,q){var s=Math.min(1,max/Math.max(img.width,img.height)),c=document.createElement("canvas");c.width=Math.round(img.width*s);c.height=Math.round(img.height*s);var x=c.getContext("2d");x.fillStyle="#fff";x.fillRect(0,0,c.width,c.height);x.drawImage(img,0,0,c.width,c.height);return new Promise(function(r2){c.toBlob(function(b){r2({b:b,w:c.width,h:c.height});},"image/jpeg",q);});}
mk(2400,0.88).then(function(f){return mk(640,0.8).then(function(t){URL.revokeObjectURL(u);res({full:f,thumb:t});});});
};
img.onerror=function(){URL.revokeObjectURL(u);rej(new Error("Could not read "+file.name+" as a picture."));};
img.src=u;});}
function drawPhotos(list){
$("gList").innerHTML=list.length?list.map(function(p){return '<div class="item" data-id="'+esc(p.id)+'"><img src="'+esc(p.thumb)+'" alt=""><div class="t"><input class="gc" maxlength="160" value="'+esc(p.caption)+'" aria-label="Caption" placeholder="Caption (optional)"></div><button class="light small gsave" type="button">Save</button><button class="light small gdel" type="button">Delete</button></div>';}).join(""):'<p class="hint">No pictures yet.</p>';
}
function loadPhotos(){return fetch("/api/photos").then(function(r){return r.json();}).then(drawPhotos).catch(function(){$("gList").innerHTML='<p class="hint">Could not load the pictures.</p>';});}
$("gAdd").addEventListener("click",function(){
var files=Array.prototype.slice.call($("gFiles").files||[]);
if(!files.length){show($("gMsg"),"Please choose one or more pictures first.","err");return;}
var cap=$("gCap").value,done=0,bad=[];$("gAdd").disabled=true;
function next(){
if(!files.length){
$("gAdd").disabled=false;$("gFiles").value="";$("gCap").value="";
show($("gMsg"),done+(done===1?" picture added.":" pictures added.")+(bad.length?" Could not add: "+bad.join(", ")+".":""),bad.length?"err":"ok");
return loadPhotos();}
var f=files.shift();show($("gMsg"),"Adding picture "+(done+bad.length+1)+"...","ok");
return photoPrep(f).then(function(p){
var fd=new FormData();fd.append("file",new File([p.full.b],"photo.jpg",{type:"image/jpeg"}));fd.append("thumb",new File([p.thumb.b],"thumb.jpg",{type:"image/jpeg"}));fd.append("w",p.full.w);fd.append("h",p.full.h);fd.append("caption",cap);
return api("/api/admin/photos",{method:"POST",body:fd});
}).then(function(){done++;}).catch(function(){bad.push(f.name);}).then(next);
}
next();
});
$("gList").addEventListener("click",function(e){
var row=e.target.closest(".item");if(!row)return;var id=row.getAttribute("data-id");
if(e.target.closest(".gsave")){var b=e.target.closest(".gsave");b.disabled=true;api("/api/admin/photos/"+id,{method:"PUT",headers:{"content-type":"application/json"},body:JSON.stringify({caption:row.querySelector(".gc").value})}).then(function(){b.textContent="Saved";setTimeout(function(){b.textContent="Save";b.disabled=false;},1200);}).catch(function(er){alert(er.message);b.disabled=false;});}
if(e.target.closest(".gdel")){if(!confirm("Delete this picture from the gallery?"))return;api("/api/admin/photos/"+id,{method:"DELETE"}).then(function(){row.remove();if(!$("gList").querySelector(".item"))drawPhotos([]);}).catch(function(er){alert(er.message);});}
});
var faqRows=[];
function faqDraw(){
var groups=[];faqRows.forEach(function(r){if(r.g&&groups.indexOf(r.g)<0)groups.push(r.g);});
$("faqList").innerHTML='<datalist id="faqGroups">'+groups.map(function(g){return '<option value="'+esc(g)+'">';}).join("")+'</datalist>'+faqRows.map(function(r,i){
return '<div class="item faqrow" data-i="'+i+'" style="display:block"><div class="row"><div><label for="fg'+i+'">Group</label><input id="fg'+i+'" class="fg" list="faqGroups" maxlength="60" value="'+esc(r.g)+'"></div><div><label for="fq'+i+'">Question</label><input id="fq'+i+'" class="fq" maxlength="200" value="'+esc(r.q)+'"></div></div>'+
'<label for="fa'+i+'">Answer</label><textarea id="fa'+i+'" class="fa" rows="5" maxlength="4000">'+esc(r.a)+'</textarea>'+
'<p style="margin:8px 0 0"><button class="light small fup" type="button"'+(i===0?' disabled':'')+'>Move up</button> <button class="light small fdn" type="button"'+(i===faqRows.length-1?' disabled':'')+'>Move down</button> <button class="light small del fdel" type="button">Delete</button></p></div>';}).join("");
}
function faqCollect(){var rows=document.querySelectorAll("#faqList .faqrow");return Array.prototype.map.call(rows,function(r){return {g:r.querySelector(".fg").value,q:r.querySelector(".fq").value,a:r.querySelector(".fa").value};});}
function loadFaq(){return api("/api/admin/faq").then(function(d){faqRows=d;faqDraw();}).catch(function(){$("faqList").innerHTML='<p class="hint">Could not load the FAQ.</p>';});}
$("faqAdd").addEventListener("click",function(){faqRows=faqCollect();faqRows.push({g:faqRows.length?faqRows[faqRows.length-1].g:"General",q:"",a:""});faqDraw();var q=document.querySelectorAll("#faqList .fq");q[q.length-1].focus();});
$("faqList").addEventListener("click",function(e){
var row=e.target.closest(".faqrow");if(!row)return;var i=+row.getAttribute("data-i");faqRows=faqCollect();
if(e.target.closest(".fup")&&i>0){var t=faqRows[i];faqRows[i]=faqRows[i-1];faqRows[i-1]=t;faqDraw();}
else if(e.target.closest(".fdn")&&i<faqRows.length-1){var t2=faqRows[i];faqRows[i]=faqRows[i+1];faqRows[i+1]=t2;faqDraw();}
else if(e.target.closest(".fdel")){if(!confirm("Delete this question?"))return;faqRows.splice(i,1);faqDraw();}
});
$("faqSave").addEventListener("click",function(){
var rows=faqCollect(),b=$("faqSave");b.disabled=true;
api("/api/admin/faq",{method:"PUT",headers:{"content-type":"application/json"},body:JSON.stringify({faq:rows})}).then(function(){show($("faqMsg"),"Saved. The FAQ page is updated.","ok");faqRows=rows;b.disabled=false;}).catch(function(er){show($("faqMsg"),er.message,"err");b.disabled=false;});
});
function unlock(){
$("loginMsg").hidden=true;
load().then(loadClubs).then(loadMe).then(loadPhotos).then(loadFaq).catch(function(e){sessionStorage.removeItem("fpw");$("login").hidden=false;$("app").hidden=true;show($("loginMsg"),e.message,"err");});
}
$("go").addEventListener("click",function(){pw=$("pw").value;sessionStorage.setItem("fpw",pw);unlock();});
$("showpw").addEventListener("click",function(){var h=$("pw").type==="password";$("pw").type=h?"text":"password";this.textContent=h?"Hide":"Show";this.setAttribute("aria-pressed",h?"true":"false");});
$("pw").addEventListener("keydown",function(e){if(e.key==="Enter"){e.preventDefault();$("go").click();}});
$("out").addEventListener("click",function(){sessionStorage.removeItem("fpw");pw="";location.reload();});
$("list").addEventListener("click",function(e){
var b=e.target.closest("button.del");if(!b)return;
if(!confirm("Delete \\""+b.getAttribute("data-t")+"\\" from the website?"))return;
b.disabled=true;
api("/api/admin/flyers/"+b.getAttribute("data-id"),{method:"DELETE"}).then(function(){var row=b.closest(".item");if(row)row.remove();noFlyers();}).catch(function(er){alert(er.message);b.disabled=false;});
});
$("pend").addEventListener("click",function(e){
var row=e.target.closest(".pitem");if(!row)return;
var id=row.getAttribute("data-id"),t=row.getAttribute("data-t");
if(e.target.closest("button.view")){
var w=window.open("","_blank");
blobUrl(row.getAttribute("data-file")).then(function(u){if(w)w.location=u;else location.href=u;}).catch(function(){if(w)w.close();alert("Could not open the file.");});
return;}
if(e.target.closest("button.approve")){
var ab=e.target.closest("button");ab.disabled=true;
api("/api/admin/flyers/"+id+"/approve",{method:"POST"}).then(function(){return load();}).catch(function(er){alert(er.message);ab.disabled=false;});
return;}
if(e.target.closest("button.reject")){
if(!confirm("Reject and delete \\""+t+"\\"? The sender is not notified."))return;
var rb=e.target.closest("button");rb.disabled=true;
api("/api/admin/flyers/"+id,{method:"DELETE"}).then(function(){row.remove();setPend();}).catch(function(er){alert(er.message);rb.disabled=false;});
}
});
$("testmail").addEventListener("click",function(){
var b=this;b.disabled=true;$("mailMsg").hidden=true;
api("/api/admin/test-email",{method:"POST"}).then(function(){show($("mailMsg"),"Sent! Check your inbox (and spam folder) for the test email.","ok");}).catch(function(er){show($("mailMsg"),er.message,"err");}).then(function(){b.disabled=false;});
});
$("bkmail").addEventListener("click",function(){
var b=this;b.disabled=true;$("bkMsg").hidden=true;
api("/api/admin/backup-email",{method:"POST"}).then(function(){show($("bkMsg"),"Sent! Check your inbox (and spam folder) for the backup email.","ok");}).catch(function(er){show($("bkMsg"),er.message,"err");}).then(function(){b.disabled=false;});
});
$("bkdl").addEventListener("click",function(){
var b=this;b.disabled=true;$("bkMsg").hidden=true;
blobUrl("/api/admin/backup").then(function(u){var a=document.createElement("a");a.href=u;a.download="council-website-backup.json";document.body.appendChild(a);a.click();a.remove();show($("bkMsg"),"Backup downloaded. Keep it somewhere safe.","ok");}).catch(function(){show($("bkMsg"),"Could not make the backup.","err");}).then(function(){b.disabled=false;});
});
${UPLOAD_JS}$("f").addEventListener("submit",function(e){
e.preventDefault();
var f=$("file").files[0];if(!f)return;
var btn=$("post");btn.disabled=true;btn.textContent="Posting...";$("msg").hidden=true;
(f.type==="application/pdf"?pdfToPicture(f).then(function(pv){return {file:f,preview:pv};},function(){return {file:f,preview:null};}):shrink(f).then(function(x){return {file:x,preview:null};})).then(function(o){
var file=o.file;
var fd=new FormData();
if(o.preview)fd.append("preview",o.preview,"preview.jpg");
fd.append("title",$("title").value);fd.append("type",$("type").value);fd.append("date",$("date").value);
fd.append("end",$("end").value);fd.append("where",$("where").value);fd.append("slot",$("slot").value);fd.append("file",file,file.name||"flyer");
return api("/api/admin/flyers",{method:"POST",body:fd});
}).then(function(){
show($("msg"),"Done! The flyer is now on the Flyers page. It can take up to a minute to show.","ok");
$("f").reset();return load();
}).catch(function(er){show($("msg"),er.message,"err");}).then(function(){btn.disabled=false;btn.textContent="Post flyer";});
});
(function(){
var tabs=Array.prototype.slice.call(document.querySelectorAll("#tabs a"));
var pc=$("pendCard"),pn=$("pendN");
var sel=$("tabSel");
function buildSel(){var keep=sel.value;sel.innerHTML="";tabs.forEach(function(a){if(a.hidden)return;var o=document.createElement("option");o.value=a.getAttribute("href").slice(1);o.textContent=a.textContent.replace(/\\s+/g," ").trim();sel.appendChild(o);});if(keep)sel.value=keep;}
function syncPend(){$("tPend").hidden=pc.hidden;$("tPendN").textContent=pn.textContent;buildSel();}
new MutationObserver(syncPend).observe(pc,{attributes:true,attributeFilter:["hidden"]});
new MutationObserver(syncPend).observe(pn,{childList:true,characterData:true,subtree:true});
syncPend();
function setNh(){var h=$("tabs").offsetHeight;document.documentElement.style.setProperty("--nh",h+"px");return h;}
if(window.ResizeObserver)new ResizeObserver(setNh).observe($("tabs"));
function onScroll(){
var y=window.pageYOffset||document.documentElement.scrollTop,appOn=!$("app").hidden;
var nh=setNh();
$("toTop").hidden=!(appOn&&y>500);
var cur=null;
tabs.forEach(function(a){var t=$(a.getAttribute("href").slice(1));if(t&&!t.hidden&&t.getBoundingClientRect().top<=nh+24)cur=a;});
tabs.forEach(function(a){if(a===cur)a.setAttribute("aria-current","true");else a.removeAttribute("aria-current");});
if(cur){var v=cur.getAttribute("href").slice(1);if(sel.value!==v)sel.value=v;}
}
window.addEventListener("scroll",onScroll,{passive:true});window.addEventListener("resize",onScroll);
$("toTop").addEventListener("click",function(){window.scrollTo({top:0});$("toTop").blur();});
tabs.forEach(function(a){a.addEventListener("click",function(e){var t=$(a.getAttribute("href").slice(1));if(!t)return;e.preventDefault();setNh();t.scrollIntoView();if(t.id!=="pendCard")history.replaceState(null,"",location.pathname);});});
sel.addEventListener("change",function(){var t=$(sel.value);if(t){setNh();t.scrollIntoView();if(t.id!=="pendCard")history.replaceState(null,"",location.pathname);}sel.blur();});
onScroll();
})();
var edId=null;
function openEdit(id){
var f=FL[id];if(!f){alert("That flyer is not in the list any more. Please refresh the page.");return;}
edId=id;$("edMsg").hidden=true;
$("edTitle").value=f.title;$("edType").value=f.type;$("edDate").value=f.date;$("edEnd").value=f.end||"";$("edWhere").value=f.where||"";$("edFile").value="";
$("edClub").innerHTML='<option value="">No club</option>'+CL.map(function(c){return '<option value="'+esc(c.id)+'">'+esc(c.name)+'</option>';}).join("");
$("edClub").value=f.clubId||"";$("edSlot").value=f.slot||"";
if($("edDlg").showModal)$("edDlg").showModal();else $("edDlg").setAttribute("open","");
}
$("list").addEventListener("click",function(e){var b=e.target.closest("button.edit");if(b)openEdit(b.getAttribute("data-id"));});
$("pend").addEventListener("click",function(e){var b=e.target.closest("button.edit");var row=e.target.closest(".pitem");if(b&&row)openEdit(row.getAttribute("data-id"));});
$("edCancel").addEventListener("click",function(){$("edDlg").close();});
$("edF").addEventListener("submit",function(e){
e.preventDefault();
var f=$("edFile").files[0],btn=$("edSave");btn.disabled=true;btn.textContent="Saving...";$("edMsg").hidden=true;
(!f?Promise.resolve({file:null,preview:null}):(f.type==="application/pdf"?pdfToPicture(f).then(function(pv){return {file:f,preview:pv};},function(){return {file:f,preview:null};}):shrink(f).then(function(x){return {file:x,preview:null};}))).then(function(o){
var fd=new FormData();
fd.append("title",$("edTitle").value);fd.append("type",$("edType").value);fd.append("date",$("edDate").value);
fd.append("end",$("edEnd").value);fd.append("where",$("edWhere").value);fd.append("club",$("edClub").value);fd.append("slot",$("edSlot").value);
if(o.file){fd.append("file",o.file,o.file.name||"flyer");if(o.preview)fd.append("preview",o.preview,"preview.jpg");}
return api("/api/admin/flyers/"+edId,{method:"PUT",body:fd});
}).then(function(){$("edDlg").close();return load();}).catch(function(er){show($("edMsg"),er.message,"err");}).then(function(){btn.disabled=false;btn.textContent="Save changes";});
});
if(pw)unlock();
})();
</script>
</body></html>`;
