
// server.js — SocialPro Two-File ULTRA + Full UI (JSON storage, no env)
// Start: npm i && npm start  → http://localhost:4000
// NOTE: Two files only: server.js + package.json

import fs from 'fs';
import path from 'path';
import http from 'http';
import crypto from 'crypto';
import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import multer from 'multer';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { Server as IOServer } from 'socket.io';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ---------------- CONFIG (no env) ----------------
const PORT = 4000;
const JWT_SECRET = 'ULTRA_JSON_STORAGE_SECRET_CHANGE_IF_YOU_WANT';
const DATA_FILE = path.join(__dirname, 'data.json');
const UPLOAD_DIR = path.join(__dirname, 'uploads');

// ---------------- App & IO -----------------------
const app = express();
const server = http.createServer(app);
const io = new IOServer(server, { cors: { origin: '*', credentials: true } });
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '20mb' }));
app.use(cookieParser());
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);
app.use('/uploads', express.static(UPLOAD_DIR));

// ---------------- JSON "DB" ----------------------
const blank = () => ({
  users: [], posts: [], media: [], comments: [], likes: [], follows: [],
  blocks: [], saved: [], threads: [], participants: [], messages: [],
  notifications: [], reports: []
});
function readDB(){ try{return JSON.parse(fs.readFileSync(DATA_FILE,'utf8'));}catch{return blank();} }
let DB = readDB();
async function saveDB(){ const tmp = DATA_FILE+'.tmp'; await fs.promises.writeFile(tmp, JSON.stringify(DB,null,2),'utf8'); await fs.promises.rename(tmp, DATA_FILE); }

// ---------------- Helpers -----------------------
const uid = (n=16)=>crypto.randomBytes(n).toString('hex');
const now = ()=>new Date().toISOString();
const sign = (sub)=>jwt.sign({sub}, JWT_SECRET, {expiresIn:'7d'});
const auth=(req,res,next)=>{ const t=req.cookies?.access||(req.headers.authorization?.split(' ')[1]); if(!t) return res.status(401).json({error:'unauthorized'}); try{ req.userId=jwt.verify(t, JWT_SECRET).sub; next(); } catch { return res.status(401).json({error:'invalid token'});} };
const storage = multer.diskStorage({ destination:(_,__,cb)=>cb(null,UPLOAD_DIR), filename:(_,f,cb)=>cb(null,uid()+path.extname(f.originalname||'')) });
const upload = multer({ storage });
const userPublic = u => { if(!u) return null; const { passwordHash, ...rest } = u; return rest; };
const isBlocked = (a,b)=> DB.blocks.some(x=> (x.blockerId===a&&x.blockedId===b)||(x.blockerId===b&&x.blockedId===a));
const canSeePost = (viewerId,p)=>{
  if(!p) return false;
  if(p.expiresAt && new Date(p.expiresAt) <= new Date()) return false;
  if(p.visibility==='PUBLIC') return true;
  if(p.visibility==='PRIVATE') return viewerId===p.authorId;
  if(p.visibility==='FOLLOWERS') return DB.follows.some(f=>f.followerId===viewerId&&f.followeeId===p.authorId&&f.status==='ACCEPTED') || viewerId===p.authorId;
  return false;
};
function notify(userId, kind, actorId, entityType, entityId, meta={}){
  DB.notifications.unshift({ id: uid(), userId, kind, actorId, entityType, entityId, readAt:null, createdAt: now(), metadata: meta });
}

// ---------------- AUTH --------------------------
app.post('/auth/register', async (req,res)=>{
  const { handle, name, email, password, birthdate } = req.body;
  if(!handle||!name||!password) return res.status(400).json({error:'missing'});
  if(DB.users.some(u=>u.handle===handle || (email&&u.email===email))) return res.status(400).json({error:'exists'});
  const id = uid();
  const hash = await bcrypt.hash(password,10);
  const isMinor = birthdate ? (new Date().getFullYear() - new Date(birthdate).getFullYear() < 16) : false;
  const user = { id, handle, name, email:email||null, passwordHash:hash, bio:'', avatarUrl:null, bannerUrl:null, isPrivate:isMinor?1:0, isMinor:isMinor?1:0, locale:'fr', createdAt: now(), updatedAt: now() };
  DB.users.push(user); await saveDB();
  res.cookie('access', sign(id), { httpOnly:true, sameSite:'lax' });
  res.json({ user: userPublic(user) });
});

app.post('/auth/login', async (req,res)=>{
  const { email, password } = req.body;
  const u = DB.users.find(x=>x.email===email);
  if(!u) return res.status(401).json({error:'invalid'});
  if(!await bcrypt.compare(password, u.passwordHash)) return res.status(401).json({error:'invalid'});
  res.cookie('access', sign(u.id), { httpOnly:true, sameSite:'lax' });
  res.json({ user: userPublic(u) });
});
app.post('/auth/logout', (req,res)=>{ res.clearCookie('access'); res.json({ok:true}); });

// ---------------- USERS -------------------------
app.get('/users/@/:handle', (req,res)=>{
  const u = DB.users.find(x=>x.handle===req.params.handle);
  if(!u) return res.json(null);
  const posts = DB.posts.filter(p=>p.authorId===u.id && (!p.expiresAt || new Date(p.expiresAt)>new Date()))
                        .sort((a,b)=> new Date(b.createdAt)-new Date(a.createdAt)).slice(0,50);
  const outPosts = posts.map(p=>({ ...p, media: DB.media.filter(m=>m.postId===p.id), likes: DB.likes.filter(l=>l.postId===p.id) }));
  res.json({ profile: userPublic(u), posts: outPosts });
});

app.patch('/users/me', auth, async (req,res)=>{
  const u = DB.users.find(x=>x.id===req.userId); if(!u) return res.status(404).json({error:'not found'});
  const { name, bio, isPrivate, avatarUrl, bannerUrl, locale } = req.body;
  if(name!==undefined)u.name=name; if(bio!==undefined)u.bio=bio; if(isPrivate!==undefined)u.isPrivate=isPrivate?1:0; if(avatarUrl!==undefined)u.avatarUrl=avatarUrl; if(bannerUrl!==undefined)u.bannerUrl=bannerUrl; if(locale!==undefined)u.locale=locale;
  u.updatedAt=now(); await saveDB(); res.json(userPublic(u));
});
app.get('/users/search', (req,res)=>{
  const q = String(req.query.q||'').toLowerCase();
  res.json(DB.users.filter(u=>u.handle.toLowerCase().includes(q) || (u.name||'').toLowerCase().includes(q)).slice(0,30).map(userPublic));
});

// ---------------- FOLLOWS / BLOCKS -------------
app.post('/follows/request', auth, async (req,res)=>{
  const { followeeId } = req.body;
  if(isBlocked(req.userId, followeeId)) return res.status(403).json({ error:'blocked' });
  const ex = DB.follows.find(f=>f.followerId===req.userId && f.followeeId===followeeId);
  if(ex) ex.status='PENDING'; else DB.follows.push({ followerId:req.userId, followeeId, status:'PENDING', createdAt: now() });
  notify(followeeId, 'follow_request', req.userId, 'user', req.userId);
  await saveDB(); res.json({ ok:true });
});
app.post('/follows/accept', auth, async (req,res)=>{
  const { followerId } = req.body;
  const f = DB.follows.find(x=>x.followerId===followerId && x.followeeId===req.userId);
  if(f) f.status='ACCEPTED';
  await saveDB(); res.json({ ok:true });
});
app.post('/follows/remove', auth, async (req,res)=>{
  const { otherId } = req.body;
  DB.follows = DB.follows.filter(x=>!((x.followerId===req.userId && x.followeeId===otherId) || (x.followerId===otherId && x.followeeId===req.userId)));
  await saveDB(); res.json({ ok:true });
});
app.post('/blocks', auth, async (req,res)=>{
  const { blockedId } = req.body;
  const ex = DB.blocks.find(b=>b.blockerId===req.userId && b.blockedId===blockedId);
  if(!ex) DB.blocks.push({ blockerId:req.userId, blockedId, createdAt: now() });
  await saveDB(); res.json({ ok:true });
});
app.delete('/blocks', auth, async (req,res)=>{
  const { blockedId } = req.body;
  DB.blocks = DB.blocks.filter(b=>!(b.blockerId===req.userId && b.blockedId===blockedId));
  await saveDB(); res.json({ ok:true });
});

// ---------------- POSTS / STORIES -------------
app.post('/posts', auth, async (req,res)=>{
  const { text='', type='TEXT', visibility='PUBLIC', media=[], isStory=false, altText=null } = req.body;
  const id = uid();
  const expiresAt = isStory ? new Date(Date.now()+24*3600*1000).toISOString() : null;
  const p = { id, authorId:req.userId, type, text, visibility, createdAt: now(), editedAt:null, expiresAt };
  DB.posts.unshift(p);
  for(const m of (media||[])){
    DB.media.push({ id: uid(), postId: id, url: m.url, width:m.width||null, height:m.height||null, duration:m.duration||null, altText: m.altText||altText, mime:m.mime||null });
  }
  await saveDB();
  const author = userPublic(DB.users.find(u=>u.id===req.userId));
  const mediaRows = DB.media.filter(m=>m.postId===id);
  res.json({ ...p, author, media: mediaRows });
});

app.get('/posts/stories', auth, (req,res)=>{
  const list = DB.posts.filter(p=>p.type==='STORY' && p.expiresAt && new Date(p.expiresAt) > new Date())
    .slice(0,100).map(s=>({ ...s, author: userPublic(DB.users.find(u=>u.id===s.authorId)), media: DB.media.filter(m=>m.postId===s.id) }));
  res.json(list);
});

app.get('/posts/feed', auth, (req,res)=>{
  const out = [];
  for(const p of DB.posts){
    if(!canSeePost(req.userId, p)) continue;
    const author = DB.users.find(u=>u.id===p.authorId); if(!author||isBlocked(req.userId, author.id)) continue;
    const media = DB.media.filter(m=>m.postId===p.id);
    const likes = DB.likes.filter(l=>l.postId===p.id);
    out.push({ ...p, author: userPublic(author), media, likes });
    if(out.length>=100) break;
  }
  res.json(out);
});
app.post('/posts/:id/like', auth, async (req,res)=>{
  const ex = DB.likes.find(l=>l.userId===req.userId && l.postId===req.params.id);
  if(!ex){ DB.likes.push({ userId:req.userId, postId:req.params.id, createdAt: now() }); const p=DB.posts.find(p=>p.id===req.params.id); if(p) notify(p.authorId,'like',req.userId,'post',p.id); await saveDB(); }
  res.json({ ok:true });
});
app.delete('/posts/:id/like', auth, async (req,res)=>{
  DB.likes = DB.likes.filter(l=>!(l.userId===req.userId && l.postId===req.params.id)); await saveDB(); res.json({ ok:true });
});
// Comments
app.post('/comments/:postId', auth, async (req,res)=>{
  const { text, parentId } = req.body;
  const id = uid();
  DB.comments.push({ id, postId:req.params.postId, authorId:req.userId, parentId:parentId||null, text, createdAt: now() });
  const p = DB.posts.find(p=>p.id===req.params.postId); if(p) notify(p.authorId,'comment',req.userId,'post',p.id);
  await saveDB();
  res.json({ id, postId:req.params.postId, authorId:req.userId, text, parentId: parentId||null });
});
app.get('/comments/:postId', (req,res)=>{
  const list = DB.comments.filter(c=>c.postId===req.params.postId).map(c=>({ ...c, author: userPublic(DB.users.find(u=>u.id===c.authorId)) }))
                .sort((a,b)=> new Date(a.createdAt)-new Date(b.createdAt));
  res.json(list);
});

// ---------------- SAVED / COLLECTIONS ---------
app.post('/saved', auth, async (req,res)=>{
  const { postId, collection } = req.body;
  const ex = DB.saved.find(s=>s.userId===req.userId && s.postId===postId);
  if(!ex) DB.saved.push({ id: uid(), userId:req.userId, postId, collection: collection||null, createdAt: now() });
  else ex.collection = collection||ex.collection;
  await saveDB(); res.json({ ok:true });
});
app.delete('/saved', auth, async (req,res)=>{
  const { postId } = req.body;
  DB.saved = DB.saved.filter(s=>!(s.userId===req.userId && s.postId===postId)); await saveDB(); res.json({ ok:true });
});
app.get('/saved/me', auth, (req,res)=>{
  const items = DB.saved.filter(s=>s.userId===req.userId).sort((a,b)=> new Date(b.createdAt)-new Date(a.createdAt)).map(s=>{
    const p=DB.posts.find(p=>p.id===s.postId); const u=p?DB.users.find(x=>x.id===p.authorId):null;
    return { ...s, text:p?.text||'', type:p?.type||'TEXT', handle:u?.handle||'unknown', name:u?.name||'' };
  });
  res.json(items);
});

// ---------------- REPORTS / NOTIFS -----------
app.post('/reports', auth, async (req,res)=>{
  const { targetType, targetId, reason } = req.body;
  DB.reports.unshift({ id: uid(), reporterId:req.userId, targetType, targetId, reason, status:'open', createdAt: now() });
  await saveDB(); res.json({ ok:true });
});
app.get('/notifications/me', auth, (req,res)=>{
  res.json(DB.notifications.filter(n=>n.userId===req.userId).slice(0,50));
});

// ---------------- UPLOADS ---------------------
app.post('/upload', auth, upload.single('file'), (req,res)=> res.json({ url:`/uploads/${req.file.filename}`, mime:req.file.mimetype }));

// ---------------- SEARCH ----------------------
app.get('/search/global', (req,res)=>{
  const q = String(req.query.q||'').toLowerCase();
  const users = DB.users.filter(u=>u.handle.toLowerCase().includes(q) || (u.name||'').toLowerCase().includes(q)).slice(0,20).map(userPublic);
  const posts = DB.posts.filter(p=>(p.text||'').toLowerCase().includes(q)).slice(0,40).map(p=>{
    const u = DB.users.find(x=>x.id===p.authorId); return { id:p.id, text:p.text, createdAt:p.createdAt, handle:u?.handle||'unknown', name:u?.name||'' };
  });
  res.json({ users, posts, hashtags: [] });
});

// ---------------- THREADS / MESSAGES ---------
app.post('/messages/thread', auth, async (req,res)=>{
  const { handles='', isGroup=false } = req.body; // e.g. "bob,alice"
  const ids = handles.split(',').map(s=>s.trim()).filter(Boolean).map(h=>DB.users.find(u=>u.handle===h)?.id).filter(Boolean);
  const id = uid();
  DB.threads.push({ id, isGroup: isGroup?1:0, createdAt: now() });
  const parts = Array.from(new Set([req.userId, ...ids]));
  for(const u of parts) DB.participants.push({ threadId:id, userId:u, role:'member', lastReadAt:null });
  await saveDB(); res.json({ id, isGroup });
});
app.get('/messages/:threadId', auth, (req,res)=>{
  const list = DB.messages.filter(m=>m.threadId===req.params.threadId).map(m=>({ ...m, sender: userPublic(DB.users.find(u=>u.id===m.senderId)) }));
  res.json(list);
});
app.post('/messages/:threadId', auth, async (req,res)=>{
  const { text, mediaUrl } = req.body;
  const id = uid();
  const msg = { id, threadId:req.params.threadId, senderId:req.userId, text:text||'', mediaUrl:mediaUrl||null, createdAt: now() };
  DB.messages.push(msg); await saveDB();
  const full = { ...msg, sender: userPublic(DB.users.find(u=>u.id===req.userId)) };
  io.to(req.params.threadId).emit('message:new', full);
  res.json(full);
});
io.on('connection', s => { s.on('thread:join', id => s.join(id)); });

// ---------------- SPA (Full UI) ---------------
const INDEX_HTML = `<!doctype html>
<html lang="fr"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover"/>
<title>SocialPro — Full UI</title>
<style>
:root{color-scheme:dark;--bg:#0b0d12;--panel:#0f121a;--border:#1e2534;--muted:#8a91a8;--text:#e7ebf5;--accent:#5aa1ff;--accent2:#7dd3fc}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
body{margin:0;background:var(--bg);color:var(--text);font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto}
.wrap{max-width:1200px;margin:0 auto;padding:16px}
nav{position:sticky;top:0;z-index:10;background:linear-gradient(180deg,rgba(11,13,18,.95),rgba(11,13,18,.6));backdrop-filter:blur(10px);border-bottom:1px solid var(--border)}
.navbar{display:flex;gap:8px;align-items:center;padding:10px 0}
.btn{background:#141927;border:1px solid var(--border);border-radius:12px;color:var(--text);padding:10px 14px;font-weight:600;cursor:pointer}
.btn:hover{background:#172033}
.btn.outline{background:transparent}
.input,textarea{background:#0f1320;border:1px solid var(--border);border-radius:12px;color:var(--text);padding:10px 12px;width:100%}
.card{border:1px solid var(--border);background:var(--panel);border-radius:16px;padding:16px}
.grid{display:grid;grid-template-columns:1fr;gap:16px}
@media (min-width:1000px){.grid{grid-template-columns:2fr 1fr}}
a{color:var(--accent);text-decoration:none}
.badge{font-size:12px;color:var(--muted)}
.section{margin-top:16px}
.post{border-top:1px solid var(--border);padding-top:12px;margin-top:12px}
.row{display:flex;gap:8px;align-items:center}
.toolbar{display:flex;gap:8px;flex-wrap:wrap}
img.media{max-width:100%;border-radius:12px;border:1px solid var(--border)}
.storybar{display:flex;gap:10px;overflow:auto;padding:6px 2px}
.story{width:80px;height:120px;border:2px solid var(--accent2);border-radius:12px;background:#0f1524;display:flex;align-items:center;justify-content:center;font-weight:700}
.hidden{display:none}
.flex{display:flex;gap:8px}
.kbd{border:1px solid var(--border);padding:2px 6px;border-radius:6px;background:#0f1117}
</style>
</head>
<body>
<nav><div class="wrap navbar">
  <button class="btn" onclick="go('#/')">Fil</button>
  <button class="btn" onclick="go('#/explore')">Explorer</button>
  <button class="btn" onclick="go('#/saved')">Sauvegardés</button>
  <button class="btn" onclick="go('#/settings')">Réglages</button>
  <span style="flex:1"></span>
  <button class="btn outline" onclick="toggleNotifs()">🔔</button>
  <span class="badge" id="userBadge"></span>
</div></nav>

<div class="wrap grid">
  <main id="main"></main>
  <aside id="side"></aside>
</div>

<div id="modal" class="hidden" style="position:fixed;inset:0;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center">
  <div class="card" style="max-width:520px;width:92%">
    <h3 id="modalTitle">Signaler</h3>
    <p class="badge">Explique le problème</p>
    <textarea id="reportText" class="input" rows="4"></textarea>
    <div class="toolbar" style="margin-top:10px;justify-content:flex-end">
      <button class="btn outline" onclick="hideModal()">Annuler</button>
      <button class="btn" onclick="sendReport()">Envoyer</button>
    </div>
  </div>
</div>

<script src="https://cdn.socket.io/4.7.5/socket.io.min.js" crossorigin="anonymous"></script>
<script>
let me=null, socket=null, activeThread=null, reportTarget=null;

// Routing
window.addEventListener('hashchange', render); document.addEventListener('DOMContentLoaded', render);
function go(h){ location.hash=h; }
function route(){ const h=location.hash||'#/' ; const parts=h.slice(2).split('/'); return { page: parts[0]||'', param: parts[1]||'' }; }
function setBadge(){ document.getElementById('userBadge').textContent = me ? ('@'+me.handle) : 'invité'; }

async function render(){
  const { page, param } = route();
  const main=document.getElementById('main'); const side=document.getElementById('side');
  side.innerHTML = sidebarHTML();
  bindSidebar();
  if(page==='' ){ main.innerHTML=homeHTML(); bindHome(); await loadStories(); await loadFeed(); }
  else if(page==='explore'){ main.innerHTML=exploreHTML(); bindExplore(); }
  else if(page==='settings'){ main.innerHTML=settingsHTML(); bindSettings(); }
  else if(page==='saved'){ main.innerHTML=savedHTML(); await loadSaved(); }
  else if(page.startsWith('@')){ main.innerHTML=profileHTML(param? (page+'/'+param): page); await loadProfile(page); }
  else if(page==='t'){ main.innerHTML=threadHTML(param); await loadThread(param); }
  else { main.innerHTML='<div class="card">Page inconnue</div>'; }
  if(!socket){ bootSocket(); }
}

// Sidebar
function sidebarHTML(){
  return `<div class="card">
    <h3>Connexion rapide</h3>
    <div class="row"><input class="input" id="email" value="alice@example.com" placeholder="Email"></div>
    <div class="row" style="margin-top:8px"><input class="input" id="password" type="password" value="password123" placeholder="Mot de passe"></div>
    <div class="row" style="margin-top:8px"><button class="btn" onclick="login()">Se connecter</button></div>
    <hr>
    <h3>Créer un compte</h3>
    <div class="row"><input id="regHandle" class="input" placeholder="handle"></div>
    <div class="row" style="margin-top:8px"><input id="regName" class="input" placeholder="Nom"></div>
    <div class="row" style="margin-top:8px"><input id="regEmail" class="input" placeholder="Email"></div>
    <div class="row" style="margin-top:8px"><input id="regPass" class="input" type="password" placeholder="Mot de passe"></div>
    <div class="row" style="margin-top:8px"><button class="btn" onclick="register()">Créer</button></div>
    <hr>
    <h3>Chat global</h3>
    <div id="chatBox" style="max-height:240px;overflow:auto;border:1px solid var(--border);border-radius:12px;padding:10px;background:#0f1117"></div>
    <div class="row" style="margin-top:8px"><input id="msg" class="input" placeholder="Message"><button class="btn" onclick="sendGlobal()">Envoyer</button></div>
  </div>`;
}
function bindSidebar(){ fetch('/messages/global').then(r=>r.json()).then(list=>{ const box=document.getElementById('chatBox'); box.innerHTML=''; list.slice(-50).forEach(m=>{ const el=document.createElement('div'); el.className='badge'; el.textContent='@'+(m.sender?.handle||'user')+': '+m.text; box.appendChild(el); box.scrollTop=box.scrollHeight; });}); }

// Home
function homeHTML(){
  return `<section class="card"><h2>Composer</h2>
    <div class="row"><textarea id="composer" class="input" rows="3" placeholder="Quoi de neuf ?"></textarea></div>
    <div class="toolbar" style="margin-top:8px">
      <input id="file" type="file" accept="image/*" style="display:none">
      <button class="btn" onclick="document.getElementById('file').click()">📷 Image</button>
      <input id="alt" class="input" placeholder="Texte alternatif (accessibilité)" style="max-width:280px">
      <button class="btn" onclick="publish()">Publier</button>
      <button class="btn" onclick="story()">Story 24h</button>
      <span class="badge">Raccourci: <span class="kbd">⌘</span>/<span class="kbd">Ctrl</span> + <span class="kbd">Enter</span></span>
    </div>
    <div id="preview" class="badge" style="margin-top:6px"></div>
  </section>
  <section class="card section"><h2>Stories</h2><div id="storybar" class="storybar"></div></section>
  <section class="card section"><h2>Fil</h2><div id="feed"></div></section>`;
}
function bindHome(){
  setBadge();
  document.getElementById('file').addEventListener('change', async (e)=>{
    const f=e.target.files[0]; if(!f) return;
    const fd=new FormData(); fd.append('file', f);
    const r=await fetch('/upload',{method:'POST',body:fd}); const d=await r.json();
    document.getElementById('preview').textContent = 'Image prête: '+d.url;
    window.__img = d.url;
  });
  document.addEventListener('keydown', e=>{ if((e.metaKey||e.ctrlKey)&&e.key==='Enter') publish(); });
}
async function loadStories(){
  const r=await fetch('/posts/stories'); const list=await r.json();
  const el=document.getElementById('storybar'); el.innerHTML='';
  list.forEach(s=>{ const d=document.createElement('div'); d.className='story'; d.textContent='@'+s.author.handle; d.title=s.text||''; el.appendChild(d); });
}
async function loadFeed(){
  const r=await fetch('/posts/feed'); if(!r.ok){ document.getElementById('feed').innerHTML='<div class="badge">Connecte-toi.</div>'; return; }
  const list=await r.json(); const el=document.getElementById('feed'); el.innerHTML='';
  list.forEach(p=> el.appendChild(postView(p)));
}
function postView(p){
  const wrap=document.createElement('div'); wrap.className='post';
  wrap.innerHTML = `<div class="row"><a href="#/@${p.author.handle}" class="badge">@${p.author.handle}</a><span class="badge">· ${new Date(p.createdAt).toLocaleString()}</span></div>
    <div style="margin-top:6px">${escape(p.text)}</div>
    ${p.media?.[0]?`<img class="media" src="${p.media[0].url}" alt="${p.media[0].altText||''}">`:''}
    <div class="toolbar" style="margin-top:8px">
      <button class="btn" onclick="likePost('${p.id}')">❤️ Like (${p.likes?.length||0})</button>
      <button class="btn" onclick="savePost('${p.id}')">💾 Sauver</button>
      <button class="btn outline" onclick="openReport('post','${p.id}')">⚠️ Signaler</button>
    </div>
    <div id="c-${p.id}" class="badge" style="margin-top:6px"></div>
    <div class="row" style="margin-top:6px"><input id="ci-${p.id}" class="input" placeholder="Commenter..."><button class="btn" onclick="sendComment('${p.id}')">Envoyer</button></div>`;
  loadComments(p.id);
  return wrap;
}
async function likePost(id){ await fetch('/posts/'+id+'/like',{method:'POST'}); loadFeed(); }
async function savePost(id){ await fetch('/saved',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({postId:id})}); }
async function sendComment(id){ const t=document.getElementById('ci-'+id).value; if(!t) return; await fetch('/comments/'+id,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:t})}); document.getElementById('ci-'+id).value=''; loadComments(id); }
async function loadComments(id){ const r=await fetch('/comments/'+id); const list=await r.json(); const el=document.getElementById('c-'+id); el.innerHTML=list.map(c=>`<div class="row"><span class="badge">@${c.author?.handle||'user'}</span><span>${escape(c.text)}</span></div>`).join(''); }
async function publish(){ if(!me) return alert('Connecte-toi'); const body={ text: composer.value, type: window.__img?'IMAGE':'TEXT', media: window.__img?[{url:window.__img, altText: alt.value||null}]:[], altText: alt.value||null }; const r=await fetch('/posts',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}); if(r.ok){ composer.value=''; window.__img=null; alt.value=''; loadFeed(); loadStories(); } }
async function story(){ if(!me) return alert('Connecte-toi'); const r=await fetch('/posts',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:composer.value,type:'STORY',isStory:true})}); if(r.ok){ composer.value=''; loadStories(); } }

// Explore
function exploreHTML(){ return `<section class="card"><h2>Explorer</h2><div class="row"><input id="q" class="input" placeholder="Recherche"><button class="btn" onclick="search()">Chercher</button></div><div id="exploreResults" class="section"></div></section>`; }
function bindExplore(){}
async function search(){ const r=await fetch('/search/global?q='+encodeURIComponent(q.value)); const d=await r.json(); const el=document.getElementById('exploreResults'); el.innerHTML=`<div class="row" style="gap:16px"><div style="flex:1"><h3>Utilisateurs</h3>${d.users.map(u=>`<div><a href="#/@${u.handle}">@${u.handle}</a> — ${u.name||''}</div>`).join('')}</div><div style="flex:2"><h3>Posts</h3>${d.posts.map(p=>`<div class="post"><div class="badge">@${p.handle}</div><div>${escape(p.text)}</div></div>`).join('')}</div></div>`; }

// Saved
function savedHTML(){ return `<section class="card"><h2>Sauvegardés</h2><div class="row"><input id="filter" class="input" placeholder="Filtrer par collection (texte)"><button class="btn" onclick="loadSaved()">Actualiser</button></div><div id="savedList" class="section"></div></section>`; }
async function loadSaved(){ const r=await fetch('/saved/me'); const list=await r.json(); const f=(document.getElementById('filter').value||'').toLowerCase(); const el=document.getElementById('savedList'); el.innerHTML=list.filter(x=>!f||((x.collection||'').toLowerCase().includes(f))).map(s=>`<div class="post"><div class="badge">@${s.handle}</div><div>${escape(s.text)}</div><div class="badge">Collection: ${s.collection||'-'}</div></div>`).join(''); }

// Settings
function settingsHTML(){ return `<section class="card"><h2>Réglages</h2><div class="row" style="margin-top:8px"><label style="width:140px">Nom</label><input id="setName" class="input"></div><div class="row" style="margin-top:8px"><label style="width:140px">Bio</label><input id="setBio" class="input"></div><div class="row" style="margin-top:8px"><label style="width:140px">Privé</label><input id="setPriv" type="checkbox"></div><div class="row" style="margin-top:8px"><label style="width:140px">Avatar URL</label><input id="setAvatar" class="input"></div><div class="row" style="margin-top:8px"><label style="width:140px">Bannière URL</label><input id="setBanner" class="input"></div><div class="toolbar" style="margin-top:8px"><button class="btn" onclick="saveSettings()">Enregistrer</button></div></section>`; }
function bindSettings(){}
async function saveSettings(){ if(!me) return; const body={ name:setName.value||null,bio:setBio.value||null,isPrivate:setPriv.checked,avatarUrl:setAvatar.value||null,bannerUrl:setBanner.value||null }; const r=await fetch('/users/me',{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}); if(r.ok) alert('OK'); }

// Profile
function profileHTML(handlePath){ return `<section class="card" id="profileCard"><div id="profileHead"></div><div id="profilePosts" class="section"></div></section>`; }
async function loadProfile(page){ const handle=page; const h=handle.startsWith('@')?handle:'@'+handle; const r=await fetch('/users/'+encodeURIComponent(h.replace('@','@') )); const d=await r.json(); const head=document.getElementById('profileHead'); if(!d||!d.profile){ head.innerHTML='<div class="badge">Utilisateur introuvable</div>'; return; } const u=d.profile; const weFollow = (await (await fetch('/users/search?q='+encodeURIComponent(u.handle))).json()).length>=0; head.innerHTML=`<div class="row"><div style="width:56px;height:56px;border-radius:50%;background:#0f1117;border:1px solid var(--border)"></div><div><h2>@${u.handle}</h2><div class="badge">${u.name||''}</div></div><span style="flex:1"></span><button class="btn" onclick="follow('${u.id}')">Suivre</button><button class="btn outline" onclick="openReport('user','${u.id}')">Signaler</button><button class="btn outline" onclick="block('${u.id}')">Bloquer</button></div><div class="badge" style="margin-top:6px">${escape(u.bio||'')}</div>`;
  const posts=document.getElementById('profilePosts'); posts.innerHTML=d.posts.map(p=>`<div class="post"><div class="badge">${new Date(p.createdAt).toLocaleString()}</div><div>${escape(p.text)}</div>${(p.media&&p.media[0])?`<img class="media" src="${p.media[0].url}">`:''}</div>`).join('');
}
async function follow(followeeId){ await fetch('/follows/request',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({followeeId})}); alert('Demande envoyée'); }
async function block(blockedId){ await fetch('/blocks',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({blockedId})}); alert('Bloqué'); }
function openReport(type,id){ reportTarget={type,id}; document.getElementById('modal').classList.remove('hidden'); }
function hideModal(){ document.getElementById('modal').classList.add('hidden'); document.getElementById('reportText').value=''; }
async function sendReport(){ if(!reportTarget) return; await fetch('/reports',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({targetType:reportTarget.type,targetId:reportTarget.id,reason:document.getElementById('reportText').value||'(vide)'})}); hideModal(); alert('Signalement envoyé'); }

// Threads
function threadHTML(id){ return `<section class="card"><h2>Discussion</h2><div class="row"><input id="newHandles" class="input" placeholder="handles séparés par , (ex: bob)"><button class="btn" onclick="createThread()">Créer</button></div><hr><div id="threadBox" style="max-height:420px;overflow:auto;border:1px solid var(--border);border-radius:12px;padding:10px;background:#0f1117"></div><div class="row" style="margin-top:8px"><input id="tmsg" class="input" placeholder="Message"><button class="btn" onclick="sendThread()">Envoyer</button></div></section>`; }
async function createThread(){ const handles=newHandles.value; const r=await fetch('/messages/thread',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({handles})}); const d=await r.json(); go('#/t/'+d.id); }
async function loadThread(id){ activeThread=id; if(!socket) bootSocket(); socket.emit('thread:join', id); const r=await fetch('/messages/'+id); const list=await r.json(); const box=document.getElementById('threadBox'); box.innerHTML=''; list.forEach(x=>pushT(x)); }
async function sendThread(){ if(!activeThread) return; const r=await fetch('/messages/'+activeThread,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:tmsg.value})}); tmsg.value=''; }
function pushT(m){ const box=document.getElementById('threadBox'); const el=document.createElement('div'); el.className='badge'; el.textContent='@'+(m.sender?.handle||'user')+': '+m.text; box.appendChild(el); box.scrollTop=box.scrollHeight; }

// Notifs
async function toggleNotifs(){ const r=await fetch('/notifications/me'); const list=await r.json(); alert('Notifications:\\n'+list.map(n=>`${n.kind} par ${n.actorId} sur ${n.entityType} ${n.entityId}`).join('\\n')||'(vide)'); }

// Auth helpers
async function login(){ const r=await fetch('/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:email.value,password:password.value})}); const d=await r.json(); if(d.user){ me=d.user; setBadge(); go('#/'); } else alert('Erreur'); }
async function register(){ const r=await fetch('/auth/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({handle:regHandle.value,name:regName.value,email:regEmail.value,password:regPass.value})}); const d=await r.json(); if(d.user){ me=d.user; setBadge(); go('#/'); } else alert('Erreur'); }

// Chat global with socket
function bootSocket(){ socket=io(); socket.on('message:new', m=>{ if(m.threadId && m.threadId===activeThread) pushT(m); const box=document.getElementById('chatBox'); if(box){ const el=document.createElement('div'); el.className='badge'; el.textContent='@'+(m.sender?.handle||'user')+': '+m.text; box.appendChild(el); box.scrollTop=box.scrollHeight; } }); }

function escape(s){ return (s||'').replace(/[&<>\"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',\"'\":'&#39;'}[c]) ); }
</script>
</body></html>`;

app.get('/', (_,res)=>res.type('html').send(INDEX_HTML));

// ---------------- Seed ------------------------
if(DB.users.length===0){
  const pass = await bcrypt.hash('password123', 10);
  const a = { id: uid(), handle:'alice', name:'Alice', email:'alice@example.com', passwordHash: pass, bio:'', avatarUrl:null, bannerUrl:null, isPrivate:0, isMinor:0, locale:'fr', createdAt: now(), updatedAt: now() };
  const b = { id: uid(), handle:'bob',   name:'Bob',   email:'bob@example.com',   passwordHash: pass, bio:'', avatarUrl:null, bannerUrl:null, isPrivate:0, isMinor:0, locale:'fr', createdAt: now(), updatedAt: now() };
  DB.users.push(a,b);
  DB.posts.unshift({ id: uid(), authorId: a.id, type:'TEXT', text:'Bienvenue sur SocialPro ✨', visibility:'PUBLIC', createdAt: now(), editedAt:null, expiresAt:null });
  await saveDB();
}

// ---------------- Start -----------------------
server.listen(PORT, ()=>console.log('🚀 SocialPro (Full UI, JSON) on http://localhost:'+PORT));
