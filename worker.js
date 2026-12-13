/* Spokane Area Council: flyer upload helper (Cloudflare Worker).
   - /admin               private upload page (needs the Council password)
   - /api/flyers          list of current flyers, used by the Flyers page
   - /api/flyers/ID/file  one flyer picture or PDF
   Flyers are removed automatically the day after the event.
   All other addresses are served from the public folder as usual. */

const TYPES = ["Dance", "Lessons", "Special event"];
const FILE_TYPES = { "image/jpeg": 1, "image/png": 1, "image/webp": 1, "image/gif": 1, "application/pdf": 1 };
const MAX_BYTES = 5 * 1024 * 1024;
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

const COLS = "id, title, type, date, end, last, place, ct, prev";
let tableReady = false;
async function db(env) {
  if (!tableReady) {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS flyers (id TEXT PRIMARY KEY, title TEXT NOT NULL, type TEXT NOT NULL, date TEXT NOT NULL, end TEXT NOT NULL DEFAULT '', last TEXT NOT NULL, place TEXT NOT NULL DEFAULT '', ct TEXT NOT NULL, prev INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL)").run();
    tableReady = true;
  }
  return env.DB;
}

async function listFlyers(env) {
  const D = await db(env);
  const today = todayPacific();
  await D.prepare("DELETE FROM flyers WHERE last < ?").bind(today).run(); /* tidy up finished events */
  const rows = (await D.prepare("SELECT " + COLS + " FROM flyers WHERE last >= ? ORDER BY date ASC, title ASC").bind(today).all()).results || [];
  return rows.map((m) => ({
    id: m.id, title: m.title, type: m.type, date: m.date, end: m.end || "", last: m.last,
    where: m.place || "", pdf: m.ct === "application/pdf", file: "/api/flyers/" + m.id + "/file",
    preview: m.prev ? "/api/flyers/" + m.id + "/preview" : "",
    download: "/api/flyers/" + m.id + "/file?download=1",
  }));
}

async function addFlyer(request, env) {
  let form;
  try { form = await request.formData(); } catch (e) { return json({ error: "Could not read the form." }, 400); }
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
  const id = crypto.randomUUID().replace(/-/g, "").slice(0, 10);
  const hasPrev = file.type === "application/pdf" && preview && typeof preview !== "string" && preview.size > 0 && preview.size <= 3 * 1024 * 1024 && preview.type === "image/jpeg";
  const exp = expiryFor(last);
  const D = await db(env);
  if (hasPrev) await env.FLYERS.put("v:" + id, await preview.arrayBuffer(), { expiration: exp });
  await env.FLYERS.put("f:" + id, await file.arrayBuffer(), { expiration: exp });
  try {
    await D.prepare("INSERT INTO flyers (id, title, type, date, end, last, place, ct, prev, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .bind(id, title, type, date, end, last, where, file.type, hasPrev ? 1 : 0, new Date().toISOString()).run();
  } catch (e) {
    await env.FLYERS.delete("f:" + id); await env.FLYERS.delete("v:" + id);
    return json({ error: "Could not save the flyer. Please try again." }, 500);
  }
  return json({ ok: true, id });
}

const EXT = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp", "image/gif": "gif", "application/pdf": "pdf" };

async function sendFile(id, env, kind, download) {
  if (!/^[a-f0-9]{6,20}$/.test(id)) return new Response("Not found", { status: 404 });
  const D = await db(env);
  const meta = await D.prepare("SELECT title, ct, last, prev FROM flyers WHERE id = ?").bind(id).first();
  if (!meta || meta.last < todayPacific()) return new Response("Not found", { status: 404 });
  let ct = meta.ct;
  const key = kind === "preview" ? "v:" + id : "f:" + id;
  if (kind === "preview") { if (!meta.prev) return new Response("Not found", { status: 404 }); ct = "image/jpeg"; }
  const body = await env.FLYERS.get(key, { type: "arrayBuffer" });
  if (!body) return new Response("Not found", { status: 404 });
  const headers = { "content-type": ct, "cache-control": "public, max-age=60", "x-content-type-options": "nosniff" };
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
    if (m && request.method === "GET") return sendFile(m[1], env, m[2], url.searchParams.get("download") === "1");

    if (path === "/api/admin/flyers" && request.method === "GET") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      return json(await listFlyers(env), 200, { "cache-control": "no-store" });
    }
    if (path === "/api/admin/flyers" && request.method === "POST") {
      const bad = await checkAuth(request, env); if (bad) return bad;
      return addFlyer(request, env);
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
};

const ADMIN_HTML = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Flyer upload | Spokane Area Council</title>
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
[hidden]{display:none!important}
</style></head><body>
<header><h1>Flyer upload</h1><p>Spokane Area Council. Private page for posting flyers.</p></header>
<main>
<section class="card" id="login">
<h2>Enter the Council password</h2>
<label for="pw">Password</label>
<div class="pwrow"><input id="pw" type="password" autocomplete="current-password"><button type="button" class="light" id="showpw" aria-pressed="false">Show</button></div>
<p style="margin:16px 0 0"><button id="go" type="button">Unlock</button></p>
<div class="msg err" id="loginMsg" hidden></div>
</section>

<div id="app" hidden>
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
function load(){
return api("/api/admin/flyers").then(function(rows){
$("login").hidden=true;$("app").hidden=false;
if(!rows.length){$("list").innerHTML='<p class="hint">No flyers yet.</p>';return;}
$("list").innerHTML=rows.map(function(f){
var th=(f.pdf&&!f.preview)?'<div class="pdfbox">PDF</div>':'<img src="'+esc(f.preview||f.file)+'" alt="">';
return '<div class="item">'+th+'<div class="t"><b>'+esc(f.title)+'</b><span>'+esc(f.type)+' &middot; '+nice(f.date)+(f.end?' to '+nice(f.end):'')+'</span></div><button class="del" type="button" data-id="'+esc(f.id)+'" data-t="'+esc(f.title)+'">Delete</button></div>';
}).join("");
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
api("/api/admin/flyers/"+b.getAttribute("data-id"),{method:"DELETE"}).then(function(){var row=b.closest(".item");if(row)row.remove();if(!$("list").querySelector(".item"))$("list").innerHTML='<p class="hint">No flyers yet.</p>';}).catch(function(er){alert(er.message);b.disabled=false;});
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
