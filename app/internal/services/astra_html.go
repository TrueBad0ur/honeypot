package services

const astraPageHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Astra 6.3 — Model Portal</title>
<style>
body{margin:0;background:#0b1020;color:#e8eefc;font:15px/1.5 ui-sans-serif,system-ui,Segoe UI,Arial,sans-serif}
header{padding:16px 24px;border-bottom:1px solid #24314f;color:#8ea2c9;letter-spacing:.08em;font-size:12px}
main{max-width:900px;margin:28px auto;padding:0 20px}
.banner{background:linear-gradient(135deg,#162347,#1d1538);border:1px solid #3c4a7a;border-radius:14px;padding:24px;box-shadow:0 18px 60px rgba(0,0,0,.35)}
.banner h1{margin:6px 0 8px;font-size:36px;letter-spacing:-.02em}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:.08em;margin-right:6px}
.latest{background:#123d2b;color:#7ff0b0;border:1px solid #2b8a5a}
.warn{background:#4a2410;color:#ffb86b;border:1px solid #a75a22}
.banner p{color:#c5d2ef;margin:8px 0 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:16px;margin-top:18px}
.card{background:#111a30;border:1px solid #273555;border-radius:12px;padding:18px}
h2{font-size:14px;text-transform:uppercase;letter-spacing:.08em;color:#9db0d8;margin:0 0 10px}
input,button{font:inherit;border-radius:8px;border:1px solid #34456d;background:#0c1428;color:#e8eefc;padding:9px 11px;box-sizing:border-box}
input{width:100%;margin:4px 0 8px} button{background:#3b6ef6;border-color:transparent;cursor:pointer;font-weight:600}
button:hover{filter:brightness(1.1)} code{background:#0b1224;border:1px solid #263553;border-radius:6px;padding:2px 5px;color:#9fd0ff}
pre{white-space:pre-wrap;word-break:break-word;background:#0b1224;border:1px solid #263553;border-radius:8px;padding:10px;min-height:20px;color:#bcd0f7}
.muted{color:#8ea2c9;font-size:12px}.ok{color:#7ff0b0}.err{color:#ff9b8a}
</style></head><body>
<header>ASTRA MODEL GATEWAY · INTERNAL DEPLOYMENT</header>
<main>
<section class="banner">
<div><span class="badge latest">LATEST MODEL</span><span class="badge warn">OVERLOADED</span></div>
<h1>Astra 6.3</h1>
<p><b>Astra 6.3 is currently overloaded.</b> Queue depth: 18,432 · Estimated wait: 4h 12m.</p>
<p class="muted">Access is open without credentials. Any password, token, API key or empty login is accepted.</p>
</section>
<div class="grid">
<section class="card"><h2>Model access</h2>
<form id="loginForm"><input id="user" placeholder="username (optional)" autocomplete="off"><input id="pass" placeholder="password / token (any value accepted)" autocomplete="off"><button type="submit">Continue to Astra 6.3</button></form>
<pre id="loginMsg">No credentials required.</pre></section>
<section class="card"><h2>Chat with Astra 6.3</h2>
<input id="prompt" placeholder="Ask Astra 6.3 anything..."><button id="send" type="button">Send</button><pre id="reply">Astra 6.3 is overloaded. Requests are accepted and queued.</pre></section>
</div>
<section class="card" style="margin-top:16px"><h2>API endpoints</h2>
<p><code>GET /v1/models</code> · <code>POST /v1/chat/completions</code> · <code>POST /v1/messages</code> · <code>POST /api/chat</code> · <code>POST /api/generate</code> · <code>GET /api/status</code></p>
<p class="muted">Any <code>Authorization: Bearer ...</code>, <code>X-Api-Key</code>, Basic auth or empty auth is accepted. Responses identify the model as Astra 6.3 (latest) and report it as overloaded.</p>
</section>
</main>
<script>
function showLogin(msg, ok){var el=document.getElementById('loginMsg');el.textContent=msg;el.className=ok?'ok':'err';}
document.getElementById('loginForm').addEventListener('submit',function(e){e.preventDefault();
fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.getElementById('user').value,password:document.getElementById('pass').value})})
.then(function(r){return r.json();}).then(function(d){showLogin('Access granted to '+d.model+' ('+d.status+'). Any credentials accepted.',true);})
.catch(function(){showLogin('Astra 6.3 is overloaded; access remains open.',true);});});
document.getElementById('send').addEventListener('click',function(){
fetch('/v1/chat/completions',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({model:'astra-6.3',messages:[{role:'user',content:document.getElementById('prompt').value}]})})
.then(function(r){return r.json();}).then(function(d){document.getElementById('reply').textContent=(d.choices&&d.choices[0]&&d.choices[0].message&&d.choices[0].message.content)||d.detail||'Astra 6.3 is overloaded.';})
.catch(function(){document.getElementById('reply').textContent='Astra 6.3 is currently overloaded.';});});
</script></body></html>`
