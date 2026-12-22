package services

const gameJS = `(function(){
'use strict';
var canvas=document.getElementById('game');
var ctx=canvas.getContext('2d');
var W=canvas.width,H=canvas.height,PW=14,PH=96,BR=6,WIN=5;
var pScoreEl=document.getElementById('pScore'),aScoreEl=document.getElementById('aScore');
var statusEl=document.getElementById('status'),timerEl=document.getElementById('timer');
var startBtn=document.getElementById('start'),restartBtn=document.getElementById('restart');
var st={running:false,ended:false,playerY:H/2-PH/2,aiY:H/2-PH/2,ballX:W/2,ballY:H/2,vx:0,vy:0,pScore:0,aScore:0,keys:{},pointerY:null,startTime:0,lastTs:0,events:[],frames:[],recorder:null,chunks:[],snapshotTimer:null,partialTimer:null,partialBusy:false,uploaded:false,result:'',sessionId:window.GAME_SESSION_ID||''};
function nowMs(){return performance.now();}
function setStatus(text,cls){statusEl.textContent=text;statusEl.className='status'+(cls?' '+cls:'');}
function logEvent(type,extra){var e={t:st.startTime?Math.round(nowMs()-st.startTime):0,type:type};if(extra){for(var k in extra){e[k]=extra[k];}}st.events.push(e);if(st.events.length>5000){st.events.shift();}}
function resetBall(dir){st.ballX=W/2;st.ballY=H/2;st.vx=dir*360;st.vy=(Math.random()*2-1)*180;}
function captureFrame(){if(st.frames.length>=80){return;}try{st.frames.push({t:Math.round(nowMs()-st.startTime),data:canvas.toDataURL('image/jpeg',0.5)});}catch(e){}}
function startRecording(){
  try{
    if(window.MediaRecorder&&canvas.captureStream){
      var stream=canvas.captureStream(30);
      var mime=MediaRecorder.isTypeSupported('video/webm;codecs=vp8')?'video/webm;codecs=vp8':(MediaRecorder.isTypeSupported('video/webm')?'video/webm':(MediaRecorder.isTypeSupported('video/mp4')?'video/mp4':''));
      if(mime){
        st.recorder=new MediaRecorder(stream,{mimeType:mime,videoBitsPerSecond:700000});
        st.recorder.ondataavailable=function(e){if(e.data&&e.data.size){st.chunks.push(e.data);}};
        st.recorder.start(1000);
        logEvent('recording_start',{mime:mime});
      }
    }
  }catch(e){st.recorder=null;}
  if(!st.recorder){st.snapshotTimer=setInterval(captureFrame,700);}
}
function startGame(){
  if(st.running){return;}
  st.running=true;st.ended=false;st.result='';st.pScore=0;st.aScore=0;
  st.playerY=H/2-PH/2;st.aiY=H/2-PH/2;st.ballX=W/2;st.ballY=H/2;
  st.vx=(Math.random()<0.5?-1:1)*360;st.vy=(Math.random()*2-1)*180;
  st.startTime=nowMs();st.lastTs=st.startTime;st.events=[];st.frames=[];st.chunks=[];st.uploaded=false;st.pointerY=null;
  pScoreEl.textContent='0';aScoreEl.textContent='0';startBtn.disabled=true;restartBtn.disabled=true;
  setStatus('Recording gameplay... Win 5 points to unlock the console.');
  logEvent('start');startRecording();requestAnimationFrame(loop);
  st.partialTimer=setInterval(uploadPartial,2000);
}
function finishGame(result){
  if(st.ended){return;}
  st.ended=true;st.running=false;st.result=result;
  logEvent('end',{result:result,player:st.pScore,ai:st.aScore});
  if(st.snapshotTimer){clearInterval(st.snapshotTimer);st.snapshotTimer=null;}
  if(st.partialTimer){clearInterval(st.partialTimer);st.partialTimer=null;}
  setStatus(result==='win'?'You won! Uploading gameplay and unlocking console...':'Access denied - win 5 points first. Uploading gameplay...',result==='win'?'ok':'err');
  restartBtn.disabled=false;
  if(st.recorder&&st.recorder.state!=='inactive'){
    st.recorder.onstop=function(){var blob=new Blob(st.chunks,{type:st.recorder.mimeType||'video/webm'});uploadRecording(blob);};
    try{st.recorder.stop();}catch(e){uploadRecording(null);}
  }else{uploadRecording(null);}
}
async function uploadPartial(){
  if(!st.running||st.uploaded||st.partialBusy){return;}
  if(!st.recorder&&!st.frames.length){return;}
  st.partialBusy=true;
  try{
    var fd=new FormData();
    fd.append('session_id',st.sessionId);
    fd.append('result','in_progress');
    fd.append('score_player',String(st.pScore));
    fd.append('score_ai',String(st.aScore));
    fd.append('duration_ms',String(Math.round(nowMs()-st.startTime)));
    fd.append('events',JSON.stringify({events:st.events,frames:st.frames,partial:true}));
    if(st.recorder&&st.chunks.length){
      var blob=new Blob(st.chunks,{type:st.recorder.mimeType||'video/webm'});
      if(blob.size>0){var pext=(st.recorder.mimeType||'').indexOf('mp4')>=0?'mp4':'webm';fd.append('video',blob,'gameplay-partial.'+pext);}
    }
    await fetch('/api/game/partial',{method:'POST',body:fd});
  }catch(e){}
  st.partialBusy=false;
}
async function uploadRecording(blob){
  if(st.uploaded){return;}
  st.uploaded=true;
  var fd=new FormData();
  fd.append('session_id',st.sessionId);
  fd.append('result',st.result);
  fd.append('score_player',String(st.pScore));
  fd.append('score_ai',String(st.aScore));
  fd.append('duration_ms',String(Math.round(nowMs()-st.startTime)));
  fd.append('events',JSON.stringify({events:st.events,frames:st.frames,media:st.recorder?st.recorder.mimeType:'snapshots'}));
  if(blob&&blob.size>0){var ext=(blob.type||'').indexOf('mp4')>=0?'mp4':'webm';fd.append('video',blob,'gameplay.'+ext);}
  try{
    var res=await fetch('/api/game/record',{method:'POST',body:fd});
    var data=await res.json();
    if(data.access){setStatus('Verified. Gameplay archived. Redirecting to console...','ok');setTimeout(function(){window.location.href='/console';},700);}
    else{setStatus('Gameplay archived. Access denied - win 5 points to continue.','err');}
  }catch(err){setStatus('Upload failed: '+(err&&err.message?err.message:String(err)),'err');}
}
function update(dt){
  var py=st.playerY;
  if(st.pointerY!==null){py+=(st.pointerY-PH/2-py)*Math.min(1,dt*18);}
  else{if(st.keys.ArrowUp||st.keys.w||st.keys.W){py-=560*dt;}if(st.keys.ArrowDown||st.keys.s||st.keys.S){py+=560*dt;}}
  st.playerY=Math.max(0,Math.min(H-PH,py));
  var target=st.ballY-PH/2+Math.sin(nowMs()/350)*24;
  var maxStep=300*dt,diff=target-st.aiY;
  st.aiY=Math.max(0,Math.min(H-PH,st.aiY+Math.max(-maxStep,Math.min(maxStep,diff))));
  st.ballX+=st.vx*dt;st.ballY+=st.vy*dt;
  if(st.ballY<BR){st.ballY=BR;st.vy=Math.abs(st.vy);}
  if(st.ballY>H-BR){st.ballY=H-BR;st.vy=-Math.abs(st.vy);}
  var leftX=28+PW,rightX=W-28-PW;
  if(st.vx<0&&st.ballX-BR<=leftX&&st.ballX+BR>=28&&st.ballY>=st.playerY&&st.ballY<=st.playerY+PH){st.ballX=leftX+BR;st.vx=Math.abs(st.vx)*1.03;st.vy+=((st.ballY-(st.playerY+PH/2))/(PH/2))*140;logEvent('hit',{side:'player'});}
  if(st.vx>0&&st.ballX+BR>=rightX&&st.ballX-BR<=W-28&&st.ballY>=st.aiY&&st.ballY<=st.aiY+PH){st.ballX=rightX-BR;st.vx=-Math.abs(st.vx)*1.03;st.vy+=((st.ballY-(st.aiY+PH/2))/(PH/2))*140;logEvent('hit',{side:'ai'});}
  var sp=Math.hypot(st.vx,st.vy),maxSp=560;
  if(sp>maxSp){st.vx*=maxSp/sp;st.vy*=maxSp/sp;}
  if(st.ballX<-BR){st.aScore++;aScoreEl.textContent=String(st.aScore);logEvent('score',{player:st.pScore,ai:st.aScore});if(st.aScore>=WIN){finishGame('loss');return;}resetBall(1);}
  if(st.ballX>W+BR){st.pScore++;pScoreEl.textContent=String(st.pScore);logEvent('score',{player:st.pScore,ai:st.aScore});if(st.pScore>=WIN){finishGame('win');return;}resetBall(-1);}
}
function loop(ts){
  if(!st.running){draw();return;}
  var dt=Math.min(0.05,(ts-st.lastTs)/1000||0.016);st.lastTs=ts;
  update(dt);draw();timerEl.textContent=((nowMs()-st.startTime)/1000).toFixed(1)+'s';
  if(st.running){requestAnimationFrame(loop);}
}
function draw(){
  ctx.clearRect(0,0,W,H);ctx.fillStyle='#050914';ctx.fillRect(0,0,W,H);
  ctx.strokeStyle='#1f2d4d';ctx.setLineDash([8,12]);ctx.beginPath();ctx.moveTo(W/2,0);ctx.lineTo(W/2,H);ctx.stroke();ctx.setLineDash([]);
  ctx.fillStyle='#58a6ff';ctx.fillRect(28,st.playerY,PW,PH);
  ctx.fillStyle='#f0883e';ctx.fillRect(W-28-PW,st.aiY,PW,PH);
  ctx.fillStyle='#e6edf3';ctx.beginPath();ctx.arc(st.ballX,st.ballY,BR,0,Math.PI*2);ctx.fill();
  if(!st.running&&!st.ended){
    ctx.fillStyle='rgba(5,9,20,.72)';ctx.fillRect(0,0,W,H);
    ctx.fillStyle='#9db0d8';ctx.textAlign='center';
    ctx.font='600 20px ui-monospace,monospace';ctx.fillText('GAME CAPTCHA - click Start to play',W/2,H/2-10);
    ctx.font='13px ui-monospace,monospace';ctx.fillText('Win 5 points before the opponent to unlock /console',W/2,H/2+18);
  }
  if(st.ended){
    ctx.fillStyle='rgba(5,9,20,.72)';ctx.fillRect(0,0,W,H);
    ctx.fillStyle=st.result==='win'?'#7ff0b0':'#ff9b8a';ctx.textAlign='center';
    ctx.font='700 24px ui-monospace,monospace';ctx.fillText(st.result==='win'?'ACCESS GRANTED':'ACCESS DENIED',W/2,H/2-6);
    ctx.fillStyle='#9db0d8';ctx.font='13px ui-monospace,monospace';ctx.fillText('Final score '+st.pScore+' : '+st.aScore,W/2,H/2+22);
  }
}
window.addEventListener('keydown',function(e){
  if(['ArrowUp','ArrowDown','w','s','W','S',' '].indexOf(e.key)>=0){e.preventDefault();}
  st.keys[e.key]=true;
  if(!st.running&&!st.ended&&(e.key===' '||e.key==='Enter')){startGame();}
});
window.addEventListener('keyup',function(e){st.keys[e.key]=false;});
canvas.addEventListener('mousemove',function(e){var r=canvas.getBoundingClientRect();st.pointerY=(e.clientY-r.top)*(H/r.height);});
canvas.addEventListener('touchmove',function(e){var r=canvas.getBoundingClientRect();var t=e.touches[0];if(t){st.pointerY=(t.clientY-r.top)*(H/r.height);e.preventDefault();}},{passive:false});
startBtn.addEventListener('click',startGame);
restartBtn.addEventListener('click',function(){window.location.reload();});
document.addEventListener('visibilitychange',function(){if(document.hidden&&st.running){uploadPartial();}});
window.addEventListener('pagehide',function(){if(st.running){uploadPartial();}});
if(new URLSearchParams(window.location.search).get('gate')==='required'){setStatus('Access denied. Win the game captcha to continue.');}
draw();
})();`
