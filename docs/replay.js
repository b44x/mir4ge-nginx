'use strict';
// Measured by curl in a single Docker run. Intro and outro are narration time.
const hold = 24.143091;
const start = 6.7;
const duration = 34;
const get = id => document.getElementById(id);
const audio = get('audio');
const seek = get('seek');
const toggle = get('toggle');
const voice = get('voice');
const speed = get('speed');
const logLines = document.querySelectorAll('#logs code');
const captions = [
  [0, 'A scanner finds a .env file.'],
  [2.78, '200 OK. The catch? It’s a decoy.'],
  [start, 'Now the scanner requests the home page.'],
  [9.28, 'So does a visitor.'],
  [10.4, 'The visitor gets the page in 2.48 milliseconds.'],
  [14.76, 'The scanner? Still waiting.'],
  [18.06, 'That first hit triggered a ban.'],
  [20.55, 'mir4ge holds the scanner’s next request in a tarpit, before it ever reaches the app.'],
  [28.45, 'After 24 seconds, NGINX closes the connection.'],
  [32.6, 'No reply.'],
  [duration, get('caption').textContent]
];
let position = duration;
let playing = false;
let spoken = true;
let rate = 1;
let frame, last;
function display() {
  const waiting = position >= start;
  const passed = position >= start+1;
  const done = position >= start+hold;
  get('wait').classList.toggle('pending',!waiting);
  get('wait').querySelector('.result').textContent = done ? 'No HTTP reply' : waiting ? 'In tarpit…' : 'Pending';
  get('wait').querySelector('strong').textContent = waiting ? Math.min(hold,position-start).toFixed(2)+' s' : '—';
  get('pass').classList.toggle('pending',!passed);
  get('pass').querySelector('.result').textContent = passed ? '200 OK · Page' : 'Pending';
  get('pass').querySelector('strong').textContent = passed ? '2.48 ms' : '—';
  logLines[1].classList.toggle('pending',!passed);
  logLines[2].classList.toggle('pending',!done);
  seek.value = position;
  get('time').textContent = '0:'+String(Math.floor(position)).padStart(2,'0')+' / 0:34';
  get('caption').textContent = captions.filter(([at])=>at<=position).pop()[1];
  toggle.textContent = playing ? 'Ⅱ' : position>=duration ? '↻' : '▶';
  toggle.setAttribute('aria-label', playing ? 'Pause' : position>=duration ? 'Replay' : 'Play');
  voice.setAttribute('aria-pressed',String(spoken));
  voice.querySelector('span').textContent = spoken ? 'Voice on' : 'Voice off';
  speed.textContent = rate+'×';
}
function stop(){
  playing=false;
  audio.pause();
  cancelAnimationFrame(frame);
  display();
}
function update(now){
  if(!playing) return;
  position = Math.min(duration,spoken ? audio.currentTime : position+Math.max(0,now-last)*rate/1000);
  last=now;
  if(position>=duration){stop();return}
  display();
  frame=requestAnimationFrame(update);
}
function play(){
  if(position>=duration)position=0;
  if(spoken){
    audio.currentTime=position;
    audio.play().catch(error=>{
      if(error.name==='AbortError'||!spoken)return;
      spoken=false;
      stop();
      get('caption').textContent='Audio unavailable. Press play to continue with captions.';
    });
  }
  playing=true;
  last=performance.now();
  cancelAnimationFrame(frame);
  display();
  frame=requestAnimationFrame(update);
}
audio.addEventListener('ended',()=>{if(spoken){position=duration;stop()}});
toggle.onclick=()=>playing?stop():play();
voice.onclick=()=>{
  spoken=!spoken;
  if(spoken){
    rate=1;
    if(playing)play();
    else display();
  } else {
    audio.pause();
    last=performance.now();
    display();
  }
};
speed.onclick=()=>{
  if(spoken){audio.pause();spoken=false}
  rate=rate===1 ? 4 : 1;
  last=performance.now();
  display();
};
seek.oninput=()=>{
  position=Number(seek.value);
  if(spoken)audio.currentTime=position;
  last=performance.now();
  display();
};
get('watch').onclick=()=>{
  stop();
  position=0;
  showLogs(false);
  play();
};
function showLogs(show){
  get('rows').hidden=show;
  get('logs').hidden=!show;
  get('traffic').setAttribute('aria-pressed',String(!show));
  get('log').setAttribute('aria-pressed',String(show));
}
get('traffic').onclick=()=>showLogs(false);
get('log').onclick=()=>showLogs(true);
display();
