// Builds an encrypted, password-gated index.html from a plaintext HTML file.
// AES-256-GCM, key = PBKDF2(password, salt, ITER, SHA-256). Public host holds only ciphertext.
const fs = require('fs');
const crypto = require('crypto');

const SRC = process.argv[2];
const OUT = process.argv[3];
const PW  = process.env.SC_PW;
const ITER = 200000;
if (!SRC || !OUT || !PW) { console.error('usage: SC_PW=xxx node build-encrypt.js <src.html> <out.html>'); process.exit(1); }

const plaintext = fs.readFileSync(SRC, 'utf8');
const salt = crypto.randomBytes(16);
const iv   = crypto.randomBytes(12);
const key  = crypto.pbkdf2Sync(PW, salt, ITER, 32, 'sha256');
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
const ct  = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
const tag = cipher.getAuthTag();
const data = Buffer.concat([ct, tag]);           // ct||tag  (SubtleCrypto expects tag appended)
const b64 = b => b.toString('base64');
const ENC = { salt: b64(salt), iv: b64(iv), data: b64(data), iter: ITER };

// sanity: decrypt back in Node to prove the blob is valid before we ship it
(function selfTest(){
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(tag);
  const out = Buffer.concat([d.update(ct), d.final()]).toString('utf8');
  if (out !== plaintext) { console.error('SELFTEST FAILED'); process.exit(2); }
})();

const page = `<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ShrimpCity</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>%F0%9F%A6%90</text></svg>">
<style>
  html,body{margin:0;height:100%}
  body{background:radial-gradient(1200px 600px at 20% -10%,#2a1f52 0%,transparent 60%),#141024;
    color:#f4eefb;font-family:"Trebuchet MS","Segoe UI",system-ui,sans-serif;
    display:flex;align-items:center;justify-content:center;min-height:100vh}
  .card{background:#1e1836;border:1px solid #332a55;border-radius:16px;padding:28px 26px;width:300px;
    box-shadow:0 12px 48px rgba(0,0,0,.5);text-align:center}
  .hd{font-size:26px;font-weight:bold;margin-bottom:4px;font-family:"Courier New",monospace;text-shadow:2px 2px 0 #000}
  p{color:#b3a7d6;font-size:13px;margin:6px 0 16px}
  input{width:100%;box-sizing:border-box;font-family:inherit;font-size:15px;padding:10px 12px;
    background:#120d24;color:#f4eefb;border:1px solid #3a2f5e;border-radius:9px;margin-bottom:10px}
  input:focus{outline:none;border-color:#5ec8ff}
  button{width:100%;font-family:inherit;font-size:15px;font-weight:bold;cursor:pointer;
    background:#3ba0e6;color:#04223a;border:0;border-radius:9px;padding:11px}
  button:hover{background:#54b0ef}
  #err{color:#ff8f8f;font-size:12.5px;min-height:16px;margin-top:10px}
</style>
<div class="card">
  <div class="hd">🦐 ShrimpCity</div>
  <p>Enter password to view.</p>
  <input id="pw" type="password" autofocus autocomplete="off" spellcheck="false">
  <button id="go">Enter</button>
  <div id="err"></div>
</div>
<script>
const ENC=${JSON.stringify(ENC)};
const b64d=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function decrypt(pw){
  const salt=b64d(ENC.salt), iv=b64d(ENC.iv), data=b64d(ENC.data);
  const base=await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:ENC.iter,hash:'SHA-256'},
    base, {name:'AES-GCM',length:256}, false, ['decrypt']);
  const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv}, key, data);
  return new TextDecoder().decode(pt);
}
const pw=document.getElementById('pw'), err=document.getElementById('err');
async function tryPw(){
  err.textContent='';
  try{
    const html=await decrypt(pw.value);
    document.open(); document.write(html); document.close();
  }catch(e){ err.textContent='Wrong password'; pw.value=''; pw.focus(); }
}
document.getElementById('go').addEventListener('click', tryPw);
pw.addEventListener('keydown', e=>{ if(e.key==='Enter') tryPw(); });
</script>
`;

fs.writeFileSync(OUT, page);
console.log('OK wrote', OUT, '(', page.length, 'bytes, ciphertext', ENC.data.length, 'b64 )');
