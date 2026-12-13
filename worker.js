/* Spokane Area Council: flyer helper (Cloudflare Worker).
   - /admin               private page: upload flyers, approve or reject submitted flyers
   - /api/flyers          list of current flyers, used by the Flyers page
   - /api/flyers/ID/file  one flyer picture or PDF
   - /api/submit          public "send us a flyer" form (goes to a waiting list first)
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

/* returns null when the password is right, or a Response to send back */
async function checkAuth(request, env) {
  if (!env.ADMIN_PASSWORD) return json({ error: "The Council password has not been set up yet." }, 503);
  const given = request.headers.get("x-admin-password") || "";
  if (await sameText(given, env.ADMIN_PASSWORD)) return null;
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (path === "/admin") {
      return new Response(ADMIN_HTML, {
        headers: { "content-type": "text/html; charset=utf-8", "x-robots-tag": "noindex, nofollow", "cache-control": "no-store" },
      });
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
<title>Flyers | Spokane Area Council</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Fredoka:wght@500;600;700&family=Nunito:wght@400;600;700;800&display=swap">
<style>
*{box-sizing:border-box}
body{margin:0;font-family:Nunito,system-ui,sans-serif;background:#f3eaff;color:#1a1325;line-height:1.5;font-size:18px}
header{background:linear-gradient(135deg,#8a3ffc,#4a1fb0);color:#fff;padding:22px 20px}
header h1{margin:0;font-family:Fredoka,Nunito,sans-serif;font-weight:600;font-size:1.7rem}
header p{margin:4px 0 0;color:#e6d8ff;font-size:1rem}
main{max-width:720px;margin:0 auto;padding:22px 18px 60px}
.card{background:#fff;border:2px solid #e3d3fb;border-radius:18px;padding:22px;margin-bottom:22px;box-shadow:0 10px 26px -14px rgba(74,31,176,.4)}
h2{font-family:Fredoka,Nunito,sans-serif;font-weight:600;font-size:1.35rem;margin:0 0 12px}
label{display:block;font-weight:800;margin:14px 0 4px}
label small{font-weight:600;color:#3a2e52}
input,select{width:100%;font:inherit;padding:12px 14px;border:2px solid #cdb8f3;border-radius:12px;background:#fff;color:#1a1325}
input:focus,select:focus{outline:3px solid #b99bf5;border-color:#7a2fe0}
button{font:inherit;font-weight:800;cursor:pointer;border:0;border-radius:999px;padding:14px 26px;background:#7a2fe0;color:#fff;font-size:1.05rem}
button:disabled{opacity:.55;cursor:wait}
button.light{background:#e8dcff;color:#3a1a8a}
.pwrow{display:flex;gap:10px;align-items:stretch}.pwrow input{flex:1;min-width:0}.pwrow button{padding:0 20px;flex:none}
button.del{background:#fff;color:#b00020;border:2px solid #f0b5bf;padding:8px 16px;font-size:.95rem}
.row{display:grid;grid-template-columns:1fr 1fr;gap:14px}
@media(max-width:560px){.row{grid-template-columns:1fr}}
.msg{margin-top:14px;padding:12px 14px;border-radius:12px;font-weight:700}
.msg.ok{background:#e3f7ea;color:#0d5a2a}.msg.err{background:#fde8ec;color:#8a1030}
.item{display:flex;gap:14px;align-items:center;padding:12px 0;border-top:1px solid #e3d3fb}
.item:first-child{border-top:0}
.item img,.item .pdfbox{width:58px;height:76px;object-fit:cover;border-radius:8px;border:1px solid #e3d3fb;flex:none;background:#f3eaff}
.pdfbox{display:flex;align-items:center;justify-content:center;font-weight:800;color:#4a1fb0;font-size:.8rem}
.item .t{flex:1;min-width:0}.item b{display:block;overflow-wrap:anywhere}.item span{color:#3a2e52;font-size:.95rem}
.hint{color:#3a2e52;font-size:.97rem;margin:8px 0 0}
button.ok{background:#0d7a3a;padding:8px 18px;font-size:.95rem}
button.small{padding:7px 14px;font-size:.9rem;margin-top:6px}
.pitem{flex-wrap:wrap;align-items:flex-start}
.pitem .t span{display:block}
.pitem .acts{display:flex;flex-direction:column;gap:8px;flex:none}
.pitem .note{background:#f3eaff;border-radius:10px;padding:8px 12px;margin-top:6px;font-size:.95rem;overflow-wrap:anywhere}
@media(max-width:560px){.pitem .acts{flex-direction:row;width:100%}.pitem .acts button{flex:1}}
.badge{display:inline-block;background:#d93b00;color:#fff;border-radius:999px;padding:2px 12px;font-size:1rem;vertical-align:middle;margin-left:6px}
[hidden]{display:none!important}
</style></head><body>
<header><h1>Flyers</h1><p>Spokane Area Council. Private page for posting and approving flyers.</p></header>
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
<h2>Daily email</h2>
<p class="hint" style="margin-top:0">At 8 pm every day, an email is sent only if flyers are waiting for approval.</p>
<p style="margin:14px 0 0"><button class="light" id="testmail" type="button">Send me a test email</button></p>
<div class="msg" id="mailMsg" hidden></div>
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
function unlock(){
$("loginMsg").hidden=true;
load().catch(function(e){sessionStorage.removeItem("fpw");$("login").hidden=false;$("app").hidden=true;show($("loginMsg"),e.message,"err");});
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
