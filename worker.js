/* Spokane Area Council: flyer helper (Cloudflare Worker).
   - /admin               private page: upload flyers, approve or reject submitted flyers
   - /api/flyers          list of current flyers, used by the Flyers page
   - /api/flyers/ID/file  one flyer picture or PDF
   - /api/submit          public "send us a flyer" form (goes to a waiting list first)
   - /clubs               the Clubs page, filled in from the club list kept in the database
   - /club-edit           where a club (with its private link) or the Council edits club information
   - every day at 8 pm Spokane time: an email if any flyers are waiting for approval
   Flyers are removed automatically the day after the event.
   All other addresses are served from the public folder as usual. */

const TYPES = ["Dance", "Lessons", "Special event"];
const FILE_TYPES = { "image/jpeg": 1, "image/png": 1, "image/webp": 1, "image/gif": 1, "application/pdf": 1 };
const MAX_BYTES = 5 * 1024 * 1024;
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

const COLS = "id, title, type, date, end, last, place, ct, prev, status, sname, semail, note, created";
let tableReady = null; /* remembers which database was already prepared */
async function db(env) {
  if (tableReady !== env.DB) {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS flyers (id TEXT PRIMARY KEY, title TEXT NOT NULL, type TEXT NOT NULL, date TEXT NOT NULL, end TEXT NOT NULL DEFAULT '', last TEXT NOT NULL, place TEXT NOT NULL DEFAULT '', ct TEXT NOT NULL, prev INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'live', sname TEXT NOT NULL DEFAULT '', semail TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '')").run();
    /* older databases get the new columns added once */
    const have = ((await env.DB.prepare("PRAGMA table_info(flyers)").all()).results || []).map((c) => c.name);
    const wanted = { status: "TEXT NOT NULL DEFAULT 'live'", sname: "TEXT NOT NULL DEFAULT ''", semail: "TEXT NOT NULL DEFAULT ''", note: "TEXT NOT NULL DEFAULT ''" };
    for (const k in wanted) if (have.indexOf(k) < 0) await env.DB.prepare("ALTER TABLE flyers ADD COLUMN " + k + " " + wanted[k]).run();
    tableReady = env.DB;
  }
  return env.DB;
}

async function listFlyers(env, status) {
  status = status || "live";
  const D = await db(env);
  const today = todayPacific();
  await D.prepare("DELETE FROM flyers WHERE last < ?").bind(today).run(); /* tidy up finished events */
  const rows = (await D.prepare("SELECT " + COLS + " FROM flyers WHERE last >= ? AND status = ? ORDER BY date ASC, title ASC").bind(today, status).all()).results || [];
  return rows.map((m) => {
    const o = {
      id: m.id, title: m.title, type: m.type, date: m.date, end: m.end || "", last: m.last,
      where: m.place || "", pdf: m.ct === "application/pdf", file: "/api/flyers/" + m.id + "/file",
      preview: m.prev ? "/api/flyers/" + m.id + "/preview" : "",
      download: "/api/flyers/" + m.id + "/file?download=1",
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

async function saveFlyer(form, env, status) {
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
  if (file.size > MAX_BYTES) return json({ error: "That file is over 5 MB. Try a smaller picture." }, 400);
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
  const hasPrev = file.type === "application/pdf" && preview && typeof preview !== "string" && preview.size > 0 && preview.size <= 3 * 1024 * 1024 && preview.type === "image/jpeg";
  const exp = expiryFor(last);
  const D = await db(env);
  if (hasPrev) await env.FLYERS.put("v:" + id, await preview.arrayBuffer(), { expiration: exp });
  await env.FLYERS.put("f:" + id, await file.arrayBuffer(), { expiration: exp });
  try {
    await D.prepare("INSERT INTO flyers (id, title, type, date, end, last, place, ct, prev, created, status, sname, semail, note) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .bind(id, title, type, date, end, last, where, file.type, hasPrev ? 1 : 0, new Date().toISOString(), status, sname, semail, note).run();
  } catch (e) {
    await env.FLYERS.delete("f:" + id); await env.FLYERS.delete("v:" + id);
    return json({ error: "Could not save the flyer. Please try again." }, 500);
  }
  return json({ ok: true, id });
}

async function addFlyer(request, env) {
  let form;
  try { form = await request.formData(); } catch (e) { return json({ error: "Could not read the form." }, 400); }
  return saveFlyer(form, env, "live");
}

/* the public "send us a flyer" form: flyers wait for approval before anyone can see them */
async function submitFlyer(request, env) {
  if (Number(request.headers.get("content-length") || 0) > 9 * 1024 * 1024) return json({ error: "That file is over 5 MB. Try a smaller picture." }, 413);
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
async function sendEmail(env, subject, text) {
  if (!env.RESEND_API_KEY || !env.NOTIFY_EMAIL) throw new Error("Email is not set up yet. Add the secrets RESEND_API_KEY and NOTIFY_EMAIL.");
  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { authorization: "Bearer " + env.RESEND_API_KEY, "content-type": "application/json" },
    body: JSON.stringify({ from: "Spokane Council Website <onboarding@resend.dev>", to: [env.NOTIFY_EMAIL], subject, text }),
  });
  if (!r.ok) throw new Error("The email service said: " + (await r.text()).slice(0, 300));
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


/* ================= CLUBS ================= */
/* The dance halls. Each club picks from this list, so every hall name links to the same map address. */
const HALLS = [
  { id: "wdc", name: "Western Dance Center", street: "1901 N Sullivan Rd", city: "Spokane Valley, WA 99216" },
  { id: "nsdc", name: "North Spokane Dance Center", street: "7424 N Freya St", city: "Spokane, WA 99217" },
  { id: "esg", name: "East Spokane Grange", street: "1621 N Park Rd", city: "Spokane Valley, WA 99212" },
  { id: "hfc", name: "Harding Family Center", street: "411 N 15th St", city: "Coeur d’Alene, ID 83814" },
  { id: "sph", name: "Sandpoint Community Hall", street: "204 S 1st Ave", city: "Sandpoint, ID" },
  { id: "twc", name: "Twin City Square & Round Dance Center", street: "2130 5th Ave", city: "Clarkston, WA 99403" },
];
const KINDS = [["square", "Square"], ["round", "Round"], ["line", "Line"], ["clog", "Clogging"]];
/* The clubs as they were when this feature was built. Used once, to fill an empty table. */
const SEED = [{"id":"coeurly-qs","name":"Coeurly Qs","kind":"square","style":"Mainstream squares","sched":"1st Saturday","halls":["hfc"],"other":"","site":""},{"id":"wild-rose-ramblers","name":"Wild Rose Ramblers","kind":"square","style":"Square dance","sched":"1st Saturday","halls":["nsdc"],"other":"","site":"https://wildroseramblers.org/"},{"id":"diamond-squares","name":"Diamond Squares","kind":"square","style":"Mainstream squares","sched":"2nd Saturday","halls":["wdc"],"other":"","site":""},{"id":"model-t-squares","name":"Model T Squares","kind":"square","style":"Mainstream squares","sched":"3rd Saturday","halls":["nsdc"],"other":"","site":""},{"id":"star-shooters","name":"Star Shooters","kind":"square","style":"Mainstream squares","sched":"4th Saturday","halls":["wdc"],"other":"","site":""},{"id":"valley-cross-trailers","name":"Valley Cross Trailers","kind":"square","style":"Plus (3rd Fri) and Mainstream (4th Fri)","sched":"Fridays","halls":["wdc"],"other":"","site":""},{"id":"octoplus","name":"Octoplus","kind":"square","style":"Plus Squares DBD Workshop/Dance","sched":"Tuesdays, year-round","halls":["esg"],"other":"","site":""},{"id":"hoodoo-valley-hoedowners","name":"Hoodoo Valley Hoedowners","kind":"square","style":"Mainstream squares","sched":"Dates vary, contact club","halls":["sph"],"other":"","site":""},{"id":"twin-city-twirlers","name":"Twin City Twirlers","kind":"square round","style":"Mainstream squares and rounds","sched":"1st & 3rd Saturdays","halls":["twc"],"other":"","site":"http://www.twincitytwirlers.com/"},{"id":"roundup-workshop","name":"Roundup Workshop","kind":"round","style":"Round dance","sched":"Tuesdays","halls":["wdc"],"other":"","site":""},{"id":"spokane-carousels","name":"Spokane Carousels","kind":"round","style":"Round dance","sched":"First three Thursdays","halls":["esg"],"other":"","site":""},{"id":"wag-arounds","name":"Wag Arounds","kind":"round","style":"Round dance, Phases 2–5","sched":"1st Sunday and 2nd Friday","halls":["wdc"],"other":"","site":""},{"id":"jamm-country-line-dancers","name":"JAMM Country Line Dancers","kind":"line","style":"Western line dancing","sched":"Mon, Tue and Fri","halls":["nsdc","wdc"],"other":"","site":"https://www.jammcountrylinedancing.com/"},{"id":"heart-beats","name":"Heart Beats","kind":"clog","style":"Clogging","sched":"Wednesday mornings","halls":[],"other":"Deer Park, WA","site":""}];

const CLUB_COLS = "id, name, kind, style, sched, halls, other, site, phone, email, note, token, pos, updated, by";
let clubsReady = null;
async function cdb(env) {
  const D = await db(env);
  if (clubsReady !== env.DB) {
    const had = await D.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'clubs'").first();
    await D.prepare("CREATE TABLE IF NOT EXISTS clubs (id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT '', style TEXT NOT NULL DEFAULT '', sched TEXT NOT NULL DEFAULT '', halls TEXT NOT NULL DEFAULT '', other TEXT NOT NULL DEFAULT '', site TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', token TEXT NOT NULL, pos INTEGER NOT NULL DEFAULT 0, updated TEXT NOT NULL DEFAULT '', by TEXT NOT NULL DEFAULT '')").run();
    const have = ((await D.prepare("PRAGMA table_info(clubs)").all()).results || []).map((c) => c.name);
    if (have.indexOf("by") < 0) await D.prepare("ALTER TABLE clubs ADD COLUMN by TEXT NOT NULL DEFAULT ''").run();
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
  if (withKey) { c.token = r.token; c.updated = r.updated; c.by = r.by || ""; }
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
  if (text.length > 6000) return null;
  try { return JSON.parse(text); } catch (e) { return null; }
}
function slugify(s) { return clean(s, 60).toLowerCase().replace(/&/g, " and ").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "club"; }

async function clubByKey(request, env) {
  const url = new URL(request.url);
  const key = clean(request.headers.get("x-club-key") || url.searchParams.get("key") || "", 60);
  const c = key.length >= 20 ? await getClubBy(env, "token", key) : null;
  if (!c || !(await sameText(key, c.token))) {
    await new Promise((r) => setTimeout(r, 700));
    return null;
  }
  return c;
}

/* ---- drawing the Clubs page ---- */
function hesc(s) { return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function dirUrl(q) { return "https://www.google.com/maps/dir/?api=1&amp;destination=" + encodeURIComponent(q).replace(/'/g, "%27"); }
const NEW_TAB_DIR = '<span class="sr"> (directions, opens in a new tab)</span>';
function dirLink(q, text, cls, title) {
  return '<a ' + (cls ? 'class="' + cls + '" ' : "") + 'href="' + dirUrl(q) + '" target="_blank" rel="noopener"' + (title ? ' title="' + hesc(title) + '"' : "") + ">" + hesc(text) + NEW_TAB_DIR + "</a>";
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
  let cards = "";
  clubs.forEach((c) => {
    const hs = c.halls.filter((id) => byId[id]);
    let where = "";
    hs.forEach((id) => {
      const h = byId[id];
      where += '<span class="hall">' + dirLink(hallQuery(h), h.name, "", "Get directions to " + h.name) +
        '<span class="addr">' + dirLink(hallQuery(h), h.street + ", " + h.city, "addrlink") + "</span></span>";
    });
    if (c.other) where += '<span class="hall">' + dirLink(c.other, c.other, "", "Get directions to " + c.other) + "</span>";
    const ci = [];
    if (c.site) ci.push('<span class="ci"><span class="lbl">Website</span><span class="val"><a href="' + hesc(c.site) + '" target="_blank" rel="noopener">' + hesc(siteLabel(c.site)) + '<span class="sr"> (opens in a new tab)</span></a></span></span>');
    if (c.phone) ci.push('<span class="ci"><span class="lbl">Phone</span><span class="val"><a href="tel:' + hesc(telHref(c.phone)) + '">' + hesc(c.phone) + "</a></span></span>");
    if (c.email) ci.push('<span class="ci"><span class="lbl">Email</span><span class="val"><a href="mailto:' + hesc(c.email) + '">' + hesc(c.email) + "</a></span></span>");
    cards += '<li class="club" id="club-' + hesc(c.id) + '" data-type="' + hesc(c.kind) + '" data-halls="' + hesc(hs.join(" ")) + '"' + (c.site ? ' data-site="' + hesc(c.site) + '"' : "") + ">\n" +
      "<h3>" + hesc(c.name) + "</h3>\n" +
      '<p class="what">' + hesc(c.style) + (c.sched ? ' <span class="when">&middot; ' + hesc(c.sched) + "</span>" : "") + "</p>\n" +
      (where ? '<p class="where"><span class="lbl">Where</span><span class="val">' + where + "</span></p>\n" : "") +
      (c.note ? '<p class="cnote">' + hesc(c.note) + "</p>\n" : "") +
      (ci.length ? '<p class="contact">\n' + ci.join("\n") + "\n</p>\n" : "") +
      "</li>\n";
  });
  let halls = "";
  HALLS.forEach((h) => {
    const here = clubs.filter((c) => c.halls.indexOf(h.id) > -1);
    halls += "<li><h3>" + dirLink(hallQuery(h), h.name, "", "Get directions to " + h.name) + '</h3><p class="addr">' + dirLink(hallQuery(h), h.street + ", " + h.city, "addrlink") + "</p>" +
      (here.length ? '<p class="hclubs"><span class="lbl">Clubs</span> ' + here.map((c) => '<a href="#club-' + hesc(c.id) + '">' + hesc(c.name) + "</a>").join(" &middot; ") + "</p>" : "") + "</li>\n";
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

/* ---- the club and admin handlers ---- */
function clubInfo(c, withKey) {
  const o = { club: c, halls: HALLS.map((h) => ({ id: h.id, name: h.name, address: h.street + ", " + h.city })), kinds: KINDS };
  if (!withKey) delete c.token;
  delete c.updated;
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
async function clubRoutes(request, env, path) {
  const method = request.method;
  if (path === "/api/clubs" && method === "GET") {
    return json((await listClubs(env)).map((c) => ({ id: c.id, name: c.name, site: c.site })), 200, { "cache-control": "no-store" });
  }
  if (path === "/api/club/me") {
    const c = await clubByKey(request, env);
    if (!c) return json({ error: "This link is not right or is out of date. Please ask the Council for a new one." }, 404);
    if (method === "GET") { c.token = ""; return json(clubInfo(c, false), 200, { "cache-control": "no-store" }); }
    if (method === "POST") {
      const p = parseClub(await readJson(request), false);
      if (p.error) return json({ error: p.error }, 400);
      await saveClub(env, c.id, p.f, false, "");
      return json({ ok: true, id: c.id });
    }
  }
  if (path.indexOf("/api/admin/clubs") === 0) {
    const bad = await checkAuth(request, env); if (bad) return bad;
    if (path === "/api/admin/clubs" && method === "GET") return json(await listClubs(env, true), 200, { "cache-control": "no-store" });
    if (path === "/api/admin/clubs" && method === "POST") {
      const p = parseClub(await readJson(request), true);
      if (p.error) return json({ error: p.error }, 400);
      const D = await cdb(env);
      const base = slugify(p.f.name);
      let id = base, n = 2;
      while (await D.prepare("SELECT id FROM clubs WHERE id = ?").bind(id).first()) id = base + "-" + n++;
      const last = await D.prepare("SELECT MAX(pos) AS m FROM clubs").first();
      await D.prepare("INSERT INTO clubs (id, name, kind, style, sched, halls, other, site, phone, email, note, token, pos, updated, by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(id, p.f.name, p.f.kind, p.f.style, p.f.sched, p.f.halls.join(","), p.f.other, p.f.site, p.f.phone, p.f.email, p.f.note, newToken(), ((last && last.m) || 0) + 1, new Date().toISOString(), whoIs(request)).run();
      return json({ ok: true, id });
    }
    const m = path.match(/^\/api\/admin\/clubs\/([a-z0-9-]+)(\/newkey)?$/);
    if (m) {
      const c = await getClubBy(env, "id", m[1]);
      if (!c) return json({ error: "That club was not found." }, 404);
      if (m[2] && method === "POST") {
        const t = newToken();
        const D = await cdb(env);
        await D.prepare("UPDATE clubs SET token = ? WHERE id = ?").bind(t, c.id).run();
        return json({ ok: true, token: t });
      }
      if (!m[2] && method === "GET") return json(clubInfo(c, true), 200, { "cache-control": "no-store" });
      if (!m[2] && method === "PUT") {
        const p = parseClub(await readJson(request), true);
        if (p.error) return json({ error: p.error }, 400);
        await saveClub(env, c.id, p.f, true, whoIs(request));
        return json({ ok: true, id: c.id });
      }
      if (!m[2] && method === "DELETE") {
        const D = await cdb(env);
        await D.prepare("DELETE FROM clubs WHERE id = ?").bind(c.id).run();
        return json({ ok: true });
      }
    }
  }
  return null;
}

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
code{font-size:.95em;background:var(--wash);padding:1px 6px;border-radius:2px}
textarea.box{margin-top:12px;font-size:.95rem}
[hidden]{display:none!important}
`;

const CLUB_HTML = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Edit club information | Spokane Area Council</title>
${FONTS_LINK}
<style>${PRIVATE_CSS}</style></head><body>
<header><div class="hd"><img src="/logo-header.webp" alt=""><div><h1 id="h1">Club information</h1><p>Spokane Area Square &amp; Folk Dance Association. Changes show on the website right away.</p></div></div></header>
<main>
<div class="msg err" id="fatal" hidden></div>
<form class="card" id="f" hidden>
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
<p style="margin:18px 0 0"><button type="submit" id="save">Save changes</button></p>
<div class="msg" id="msg" hidden></div>
<p class="hint" id="seeIt" hidden><a href="/clubs" id="seeLink">See it on the Clubs page</a></p>
</form>
<section class="card" id="adminBox" hidden>
<h2>Admin tools</h2>
<span class="lab" style="margin-top:0">This club's private edit link <small>(send it to the club)</small></span>
<div class="linkbox"><input type="text" id="elink" readonly><button type="button" class="light" id="copy">Copy</button></div>
<div class="row"><button type="button" class="light" id="newkey">Make a new link</button><button type="button" class="del" id="del">Delete this club</button><a class="btn light" href="/admin">Back to admin</a></div>
<p class="hint">A new link stops the old one from working. Use it if a link was sent to the wrong person.</p>
</section>
</main>
<script>
(function(){
var $=function(i){return document.getElementById(i);};
var q=new URLSearchParams(location.search),key=q.get("key")||"",cid=q.get("id")||"",isNew=q.get("new")==="1";
var pw=sessionStorage.getItem("fpw")||"";
var admin=!key&&(!!cid||isNew);
function esc(s){return String(s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c];});}
function api(path,method,body){
var h={"content-type":"application/json"};if(admin)h["x-admin-password"]=pw;else h["x-club-key"]=key;
return fetch(path,{method:method||"GET",headers:h,body:body?JSON.stringify(body):undefined}).then(function(r){return r.json().catch(function(){return {};}).then(function(d){if(!r.ok)throw new Error(d.error||"Something went wrong. Please try again.");return d;});});
}
function fatal(t){$("fatal").hidden=false;$("fatal").textContent=t;$("f").hidden=true;}
var club=null;
function fill(d){
club=d.club;
$("h1").textContent=club.name||"New club";
$("h2").textContent=admin?(isNew?"Add a club":"Edit this club"):"Your club";
$("name").value=club.name||"";$("style").value=club.style||"";$("sched").value=club.sched||"";$("other").value=club.other||"";
$("site").value=club.site||"";$("phone").value=club.phone||"";$("email").value=club.email||"";$("note").value=club.note||"";
$("halls").innerHTML=d.halls.map(function(h){return '<label class="chk"><input type="checkbox" name="hall" value="'+esc(h.id)+'"'+(club.halls.indexOf(h.id)>-1?' checked':'')+'><span>'+esc(h.name)+'<small>'+esc(h.address)+'</small></span></label>';}).join("");
if(admin){
$("adminOnly").hidden=false;$("name").required=true;
var ks=(club.kind||"").split(" ");
$("kinds").innerHTML=d.kinds.map(function(k){return '<label class="chk"><input type="checkbox" name="kind" value="'+k[0]+'"'+(ks.indexOf(k[0])>-1?' checked':'')+'><span>'+esc(k[1])+'</span></label>';}).join("");
if(!isNew){$("adminBox").hidden=false;$("elink").value=location.origin+"/club-edit?key="+club.token;}
}
$("f").hidden=false;
}
function checked(n){return Array.prototype.map.call(document.querySelectorAll('input[name="'+n+'"]:checked'),function(x){return x.value;});}
$("f").addEventListener("submit",function(e){
e.preventDefault();
var b=$("save");b.disabled=true;$("msg").hidden=true;
var body={style:$("style").value,sched:$("sched").value,halls:checked("hall"),other:$("other").value,site:$("site").value,phone:$("phone").value,email:$("email").value,note:$("note").value};
if(admin){body.name=$("name").value;body.kind=checked("kind");}
var p=admin?(isNew?api("/api/admin/clubs","POST",body):api("/api/admin/clubs/"+encodeURIComponent(cid),"PUT",body)):api("/api/club/me","POST",body);
p.then(function(d){
if(admin&&isNew){location.href="/club-edit?id="+encodeURIComponent(d.id);return;}
$("msg").className="msg ok";$("msg").hidden=false;$("msg").textContent="Saved. The change is on the website now.";
$("seeIt").hidden=false;$("seeLink").href="/clubs#club-"+encodeURIComponent(d.id);
if(admin)$("h1").textContent=$("name").value;
}).catch(function(er){$("msg").className="msg err";$("msg").hidden=false;$("msg").textContent=er.message;}).then(function(){b.disabled=false;});
});
if(admin){
$("copy").addEventListener("click",function(){var i=$("elink");i.select();var done=function(){$("copy").textContent="Copied!";setTimeout(function(){$("copy").textContent="Copy";},1800);};
if(navigator.clipboard)navigator.clipboard.writeText(i.value).then(done,function(){document.execCommand("copy");done();});else{document.execCommand("copy");done();}});
$("newkey").addEventListener("click",function(){
if(!confirm("Make a new link? The old link will stop working."))return;
api("/api/admin/clubs/"+encodeURIComponent(cid)+"/newkey","POST").then(function(d){$("elink").value=location.origin+"/club-edit?key="+d.token;}).catch(function(er){alert(er.message);});
});
$("del").addEventListener("click",function(){
if(!confirm("Delete \\""+(club&&club.name)+"\\" from the website? This cannot be undone."))return;
api("/api/admin/clubs/"+encodeURIComponent(cid),"DELETE").then(function(){location.href="/admin";}).catch(function(er){alert(er.message);});
});
}
if(admin){
if(!pw){fatal("Please open this page from the admin page, so it knows the Council password.");var a=document.createElement("p");a.innerHTML='<a href="/admin">Go to the admin page</a>';$("fatal").appendChild(a);}
else if(isNew){fill({club:{name:"",kind:"square",style:"",sched:"",halls:[],other:"",site:"",phone:"",email:"",note:"",token:""},halls:HALLS_LIST,kinds:KINDS_LIST});}
else api("/api/admin/clubs/"+encodeURIComponent(cid)).then(fill).catch(function(er){fatal(er.message);});
}else if(key){api("/api/club/me").then(fill).catch(function(er){fatal(er.message);});}
else fatal("This page needs the private link the Council sent to your club.");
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

    if (path === "/club-edit") {
      const page = CLUB_HTML.replace("HALLS_LIST", () => JSON.stringify(HALLS.map((h) => ({ id: h.id, name: h.name, address: h.street + ", " + h.city })))).replace("KINDS_LIST", () => JSON.stringify(KINDS));
      return new Response(page, { headers: { "content-type": "text/html; charset=utf-8", "x-robots-tag": "noindex, nofollow", "cache-control": "no-store", "referrer-policy": "no-referrer" } });
    }
    if ((path === "/clubs" || path === "/clubs.html") && (request.method === "GET" || request.method === "HEAD")) return clubsPage(request, env);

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

    if (path === "/api/admin/me" && request.method === "GET") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      const own = await ownPasswords(env);
      return json({ name: whoIs(request), main: whoIs(request) === MAIN, people: adminPeople(env).map((p) => ({ name: p.name, main: p.main, own: !p.main && !!own[p.name] })) }, 200, { "cache-control": "no-store" });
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
    if (path === "/api/admin/test-email" && request.method === "POST") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      try {
        const n = await countPending(env);
        await sendEmail(env, "Test email from the Council website", "This is a test. Email from the Spokane Area Council website is working.\n\nFlyers waiting for approval right now: " + n + "\n" + adminLink(env));
      } catch (e) { return json({ error: e.message }, 500); }
      return json({ ok: true });
    }
    m = path.match(/^\/api\/admin\/flyers\/([a-z0-9]+)$/);
    if (m && request.method === "DELETE") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      const D = await db(env);
      await D.prepare("DELETE FROM flyers WHERE id = ?").bind(m[1]).run();
      await env.FLYERS.delete("f:" + m[1]);
      await env.FLYERS.delete("v:" + m[1]);
      return json({ ok: true });
    }
    if (path === "/api/clubs" || path.indexOf("/api/club/") === 0 || path.indexOf("/api/admin/clubs") === 0) {
      const res = await clubRoutes(request, env, path);
      if (res) return res;
    }
    if (path.indexOf("/api/") === 0) return json({ error: "Not found" }, 404);

    return env.ASSETS.fetch(request);
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(dailyCheck(env).catch((e) => console.error("Daily flyer email failed: " + e.message)));
  },
};

const ADMIN_HTML = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Admin | Spokane Area Council</title>
${FONTS_LINK}
<style>${PRIVATE_CSS}</style></head><body>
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
<section class="card" id="pendCard" hidden>
<h2>Waiting for your approval <span class="badge" id="pendN">0</span></h2>
<div id="pend"></div>
<p class="hint"><b>Approve</b> puts the flyer on the Flyers page. <b>Reject</b> deletes it. Visitors cannot see these until you approve them.</p>
</section>

<section class="card">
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
<label for="file">Flyer picture or PDF</label>
<input id="file" type="file" accept="image/*,application/pdf" required>
<p class="hint">Pictures from your phone are shrunk automatically. Visitors can download your file. For a PDF, a picture of its first page is made so it shows on the website. PDFs must be under 5 MB.</p>
<p style="margin:18px 0 0"><button id="post" type="submit">Post flyer</button></p>
<div class="msg" id="msg" hidden></div>
</form>
<p class="hint"><b>The flyer disappears from the website by itself the day after the event.</b></p>
</section>

<section class="card">
<h2>Flyers on the website now</h2>
<div id="list"><p class="hint">Loading...</p></div>
<p class="hint">Tap Delete to take a flyer down early.</p>
</section>
<section class="card">
<h2>Clubs</h2>
<div id="clubsList"><p class="hint">Loading...</p></div>
<p style="margin:16px 0 0"><a class="clubbtn" href="/club-edit?new=1">Add a club</a> <button class="light" id="allLinks" type="button">Show all edit links</button></p>
<textarea id="linksBox" class="box" rows="8" readonly hidden></textarea>
<p class="hint">Each club has its own private link for editing its own information. Their changes show on the website right away. <b>Edit</b> lets you change anything for any club.</p>
</section>
<section class="card">
<h2>Daily email</h2>
<p class="hint" style="margin-top:0">At 8 pm every day, an email is sent only if flyers are waiting for approval.</p>
<p style="margin:14px 0 0"><button class="light" id="testmail" type="button">Send me a test email</button></p>
<div class="msg" id="mailMsg" hidden></div>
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
<script>
(function(){
var pw=sessionStorage.getItem("fpw")||"";
var $=function(i){return document.getElementById(i);};
function show(el,text,cls){el.hidden=false;el.textContent=text;if(cls)el.className="msg "+cls;}
function esc(s){return String(s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c];});}
function api(path,opts){opts=opts||{};opts.headers=Object.assign({"x-admin-password":pw},opts.headers||{});return fetch(path,opts).then(function(r){return r.json().catch(function(){return {};}).then(function(d){if(!r.ok)throw new Error(d.error||"Something went wrong.");return d;});});}
function nice(d){var p=d.split("-");return new Date(+p[0],+p[1]-1,+p[2]).toLocaleDateString("en-US",{weekday:"short",month:"short",day:"numeric",year:"numeric"});}
function blobUrl(path){return fetch(path,{headers:{"x-admin-password":pw}}).then(function(r){if(!r.ok)throw new Error("x");return r.blob();}).then(function(b){return URL.createObjectURL(b);});}
function noFlyers(){if(!$("list").querySelector(".item"))$("list").innerHTML='<p class="hint">No flyers yet.</p>';}
function setPend(){var n=$("pend").querySelectorAll(".pitem").length;$("pendN").textContent=n;$("pendCard").hidden=!n;}
function load(){
return api("/api/admin/flyers").then(function(d){
var rows=d.live||[],pend=d.pending||[];
$("login").hidden=true;$("app").hidden=false;
if(!rows.length){$("list").innerHTML='<p class="hint">No flyers yet.</p>';}else{
$("list").innerHTML=rows.map(function(f){
var th=(f.pdf&&!f.preview)?'<div class="pdfbox">PDF</div>':'<img src="'+esc(f.preview||f.file)+'" alt="">';
return '<div class="item">'+th+'<div class="t"><b>'+esc(f.title)+'</b><span>'+esc(f.type)+' &middot; '+nice(f.date)+(f.end?' to '+nice(f.end):'')+'</span></div><button class="del" type="button" data-id="'+esc(f.id)+'" data-t="'+esc(f.title)+'">Delete</button></div>';
}).join("");}
$("pend").innerHTML=pend.map(function(f){
var th=(f.pdf&&!f.preview)?'<div class="pdfbox">PDF</div>':'<img alt="" data-src="'+esc(f.preview||f.file)+'">';
return '<div class="item pitem" data-id="'+esc(f.id)+'" data-file="'+esc(f.file)+'" data-t="'+esc(f.title)+'">'+th+'<div class="t"><b>'+esc(f.title)+'</b><span>'+esc(f.type)+' &middot; '+nice(f.date)+(f.end?' to '+nice(f.end):'')+'</span>'+(f.where?'<span>Where: '+esc(f.where)+'</span>':'')+'<span>From: '+esc(f.name)+' &middot; <a href="mailto:'+esc(f.email)+'">'+esc(f.email)+'</a></span>'+(f.note?'<div class="note">'+esc(f.note)+'</div>':'')+'<button class="light small view" type="button">View full size</button></div><div class="acts"><button class="ok approve" type="button">Approve</button><button class="del reject" type="button">Reject</button></div></div>';
}).join("");
setPend();
Array.prototype.forEach.call($("pend").querySelectorAll("img[data-src]"),function(im){blobUrl(im.getAttribute("data-src")).then(function(u){im.src=u;}).catch(function(){});});
});
}
function loadMe(){
return api("/api/admin/me").then(function(d){
$("who").hidden=false;$("who").textContent="Signed in as "+d.name+". People with a login: "+d.people.map(function(p){return p.name;}).join(", ")+".";
$("pwMine").hidden=d.main;$("pwMain").hidden=!d.main;
$("pwPeople").innerHTML=d.main?d.people.filter(function(p){return !p.main;}).map(function(p){
return '<div class="item"><div class="t"><b>'+esc(p.name)+'</b><span>'+(p.own?'Chose their own password':'Using the password you gave them')+'</span></div>'+(p.own?'<button class="light small" type="button" data-reset="'+esc(p.name)+'">Reset</button>':'')+'</div>';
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
window.__clubs=list;
$("clubsList").innerHTML=list.length?list.map(function(c){
return '<div class="item"><div class="t"><b>'+esc(c.name)+'</b><span>'+esc(c.style)+(c.sched?' &middot; '+esc(c.sched):'')+(c.updated?' &middot; changed '+nice(c.updated.slice(0,10))+(c.by?' by '+esc(c.by):''):'')+'</span></div><a class="clubedit" href="/club-edit?id='+encodeURIComponent(c.id)+'">Edit</a><button class="light small" type="button" data-copy="'+esc(c.token)+'">Copy link</button></div>';
}).join(""):'<p class="hint">No clubs yet.</p>';
});
}
$("clubsList").addEventListener("click",function(e){
var b=e.target.closest("button[data-copy]");if(!b)return;
var url=location.origin+"/club-edit?key="+b.getAttribute("data-copy");
var done=function(){b.textContent="Copied!";setTimeout(function(){b.textContent="Copy link";},1800);};
if(navigator.clipboard)navigator.clipboard.writeText(url).then(done,function(){prompt("Copy this link:",url);});else prompt("Copy this link:",url);
});
$("allLinks").addEventListener("click",function(){
var box=$("linksBox");box.hidden=!box.hidden;
if(!box.hidden){box.value=(window.__clubs||[]).map(function(c){return c.name+"\\n"+location.origin+"/club-edit?key="+c.token;}).join("\\n\\n");box.select();}
});
function unlock(){
$("loginMsg").hidden=true;
load().then(loadClubs).then(loadMe).catch(function(e){sessionStorage.removeItem("fpw");$("login").hidden=false;$("app").hidden=true;show($("loginMsg"),e.message,"err");});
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
var PDFJS="https://cdn.jsdelivr.net/npm/pdfjs-dist@6.2.108/build/";
function pdfToPicture(file){
return import(PDFJS+"pdf.min.mjs").then(function(lib){
return fetch(PDFJS+"pdf.worker.min.mjs").then(function(r){if(!r.ok)throw new Error("worker");return r.text();}).then(function(code){
lib.GlobalWorkerOptions.workerSrc=URL.createObjectURL(new Blob([code],{type:"text/javascript"}));
return file.arrayBuffer();
}).then(function(buf){return lib.getDocument({data:buf}).promise;}).then(function(doc){return doc.getPage(1);}).then(function(page){
var v1=page.getViewport({scale:1}),sc=Math.min(3,1600/Math.max(v1.width,v1.height)),vp=page.getViewport({scale:sc});
var c=document.createElement("canvas");c.width=Math.round(vp.width);c.height=Math.round(vp.height);
var x=c.getContext("2d");x.fillStyle="#fff";x.fillRect(0,0,c.width,c.height);
return page.render({canvasContext:x,viewport:vp}).promise.then(function(){
return new Promise(function(res,rej){c.toBlob(function(b){b?res(new File([b],"flyer.jpg",{type:"image/jpeg"})):rej(new Error("blob"));},"image/jpeg",0.88);});
});
});
});
}
function shrink(file){
return new Promise(function(res){
if(!/^image\\/(jpeg|png|webp)$/.test(file.type)||(file.size<1400000)){res(file);return;}
var img=new Image(),u=URL.createObjectURL(file);
img.onload=function(){
var max=1800,s=Math.min(1,max/Math.max(img.width,img.height)),c=document.createElement("canvas");
c.width=Math.round(img.width*s);c.height=Math.round(img.height*s);
var x=c.getContext("2d");x.fillStyle="#fff";x.fillRect(0,0,c.width,c.height);x.drawImage(img,0,0,c.width,c.height);
c.toBlob(function(b){URL.revokeObjectURL(u);res(b&&b.size<file.size?new File([b],"flyer.jpg",{type:"image/jpeg"}):file);},"image/jpeg",0.86);
};
img.onerror=function(){URL.revokeObjectURL(u);res(file);};
img.src=u;
});
}
$("f").addEventListener("submit",function(e){
e.preventDefault();
var f=$("file").files[0];if(!f)return;
var btn=$("post");btn.disabled=true;btn.textContent="Posting...";$("msg").hidden=true;
(f.type==="application/pdf"?pdfToPicture(f).then(function(pv){return {file:f,preview:pv};},function(){return {file:f,preview:null};}):shrink(f).then(function(x){return {file:x,preview:null};})).then(function(o){
var file=o.file;
var fd=new FormData();
if(o.preview)fd.append("preview",o.preview,"preview.jpg");
fd.append("title",$("title").value);fd.append("type",$("type").value);fd.append("date",$("date").value);
fd.append("end",$("end").value);fd.append("where",$("where").value);fd.append("file",file,file.name||"flyer");
return api("/api/admin/flyers",{method:"POST",body:fd});
}).then(function(){
show($("msg"),"Done! The flyer is now on the Flyers page. It can take up to a minute to show.","ok");
$("f").reset();return load();
}).catch(function(er){show($("msg"),er.message,"err");}).then(function(){btn.disabled=false;btn.textContent="Post flyer";});
});
if(pw)unlock();
})();
</script>
</body></html>`;
