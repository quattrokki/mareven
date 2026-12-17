// Шифрует приложение паролем (PBKDF2-SHA256 + AES-256-GCM) и кладёт в index.html
import {readFileSync,writeFileSync} from 'node:fs';
import {webcrypto as c} from 'node:crypto';
const [,, appPath, password, out='index.html']=process.argv;
const ITER=600000;
const app=readFileSync(appPath);
const salt=c.getRandomValues(new Uint8Array(16)),iv=c.getRandomValues(new Uint8Array(12));
const km=await c.subtle.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveKey']);
const key=await c.subtle.deriveKey({name:'PBKDF2',salt,iterations:ITER,hash:'SHA-256'},km,{name:'AES-GCM',length:256},false,['encrypt']);
const ct=new Uint8Array(await c.subtle.encrypt({name:'AES-GCM',iv},key,app));
const blob=Buffer.concat([salt,iv,ct]).toString('base64');
const html=`<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Маревен — вход</title><style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f7f5f3;font:15px/1.5 "Segoe UI",Arial,sans-serif;color:#22232a}
form{background:#fff;border:1px solid #e9e4df;border-radius:16px;padding:32px;width:min(360px,90vw);box-shadow:0 7px 24px #84252215}
h1{margin:0 0 4px;font-size:24px}p{margin:0 0 18px;color:#6b707b}
input{width:100%;box-sizing:border-box;padding:12px;border:1px solid #ddd4d2;border-radius:8px;font:inherit;margin-bottom:12px}
button{width:100%;padding:12px;border:0;border-radius:8px;background:#c91123;color:#fff;font:inherit;font-weight:700;cursor:pointer}
button:disabled{opacity:.6;cursor:wait}#e{color:#c91123;min-height:20px;margin:8px 0 0;font-size:14px}
</style></head><body><form id="f"><h1>Маревен</h1><p>Академия продаж. Введите пароль.</p><input id="p" type="password" placeholder="Пароль" autocomplete="current-password" autofocus><button id="b">Войти</button><div id="e"></div></form>
<script>
const B64="${blob}",ITER=${ITER};
const bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function open(pw){
  const d=bytes(B64),salt=d.slice(0,16),iv=d.slice(16,28),ct=d.slice(28);
  const km=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveKey']);
  const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:ITER,hash:'SHA-256'},km,{name:'AES-GCM',length:256},false,['decrypt']);
  const html=new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv},key,ct));
  try{sessionStorage.setItem('mk',pw)}catch(e){}
  document.open();document.write(html);document.close();
}
async function go(pw,quiet){
  const b=document.getElementById('b'),e=document.getElementById('e');
  if(!crypto.subtle){e.textContent='Нужен защищённый адрес (https).';return}
  b.disabled=true;e.textContent='';
  try{await open(pw)}catch(x){b.disabled=false;try{sessionStorage.removeItem('mk')}catch(_){}; if(!quiet)e.textContent='Неверный пароль'}
}
document.getElementById('f').onsubmit=ev=>{ev.preventDefault();go(document.getElementById('p').value)};
try{const k=sessionStorage.getItem('mk');if(k)go(k,true)}catch(e){}
</script></body></html>`;
writeFileSync(out,html);
console.log('ok',(html.length/1024|0)+' KB');
