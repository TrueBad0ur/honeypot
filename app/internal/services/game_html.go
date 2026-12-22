package services

const gamePageHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Internal Access Gateway — Human Verification</title>
<style>
body{margin:0;background:#090d18;color:#e8eefc;font:15px/1.5 ui-sans-serif,system-ui,Segoe UI,Arial,sans-serif}
header{padding:16px 24px;border-bottom:1px solid #24314f;color:#8ea2c9;letter-spacing:.08em;font-size:12px;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}
main{max-width:920px;margin:26px auto;padding:0 20px}
.panel{background:linear-gradient(135deg,#101a33,#16122b);border:1px solid #34456d;border-radius:14px;padding:20px;box-shadow:0 18px 60px rgba(0,0,0,.35)}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:.08em;background:#3b2410;color:#ffb86b;border:1px solid #a75a22}
h1{margin:8px 0 6px;font-size:28px;letter-spacing:-.02em}.muted{color:#8ea2c9;font-size:13px}
.hud{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:14px 0 8px;font-variant-numeric:tabular-nums}
.score{font-size:22px;font-weight:700;color:#9fd0ff}.score span{color:#ffb86b}
canvas{width:100%;height:auto;display:block;background:#050914;border:1px solid #2d3f66;border-radius:10px;touch-action:none}
.controls{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-top:12px}
button{font:inherit;font-weight:700;border-radius:8px;border:0;background:#3b6ef6;color:#fff;padding:9px 14px;cursor:pointer}
button:hover{filter:brightness(1.1)} button:disabled{opacity:.5;cursor:default}
.status{margin-top:12px;padding:10px 12px;border-radius:8px;background:#0b1224;border:1px solid #263553;min-height:20px}
.ok{color:#7ff0b0}.err{color:#ff9b8a}
</style></head><body>
<header><span>INTERNAL ACCESS GATEWAY · WEB CONSOLE</span><span>SECURITY VERIFICATION</span></header>
<main><section class="panel">
<span class="badge">GAME CAPTCHA</span>
<h1>Human verification required</h1>
<p class="muted">Win a game of Pong <b>5 points</b> before the opponent to unlock the internal console. Gameplay and input events are recorded and archived for verification.</p>
<div class="hud"><div class="score">YOU <span id="pScore">0</span> : <span id="aScore">0</span> OPPONENT</div><div class="muted" id="timer">idle</div></div>
<canvas id="game" width="760" height="440"></canvas>
<div class="controls"><button id="start" type="button">Start game</button><button id="restart" class="secondary" type="button" disabled>Restart</button><span class="muted">Mouse / touch / W-S / ↑-↓</span></div>
<div class="status" id="status">Click Start. Win 5 points to continue.</div>
</section></main>
<script>window.GAME_SESSION_ID="__SESSION_ID__";</script>
<script src="/game.js"></script>
</body></html>`
