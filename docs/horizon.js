// One deterministic landscape, redrawn only when the hero resizes.
const sky = document.querySelector('#sky');
const ctx = sky.getContext('2d');
function landscape() {
  const w = sky.clientWidth, h = sky.clientHeight;
  const ratio = Math.min(2, window.devicePixelRatio || 1);
  sky.width = Math.round(w * ratio);
  sky.height = Math.round(h * ratio);
  ctx.scale(ratio, ratio);
  const mobile = window.innerWidth <= 750;
  const x = mobile ? w * .5 : w / 2 + Math.min(w * .256, 350);
  const y = h * .564, r = Math.min(h * .246, w * (mobile ? .215 : .13));
  let seed = 92;
  const rand = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const glow = ctx.createRadialGradient(x, y, 0, x, y, r * 2.85);
  glow.addColorStop(0, '#ff731c');
  glow.addColorStop(.31, '#8e361c');
  glow.addColorStop(.63, '#391e1a');
  glow.addColorStop(1, '#0b0c10');
  ctx.fillStyle = glow;
  ctx.fillRect(0, 0, w, h);
  for (let i=0; i<w*.54; i++) {
    ctx.fillStyle = 'rgba(255,216,180,'+rand()*.65+')';
    const a=rand()*w, b=rand()*y, d=rand()**3*1.65+.35;
    ctx.fillRect(a,b,d,d);
    if (i%43===0) {
      ctx.fillRect(a-3,b,7,1);
      ctx.fillRect(a,b-3,1,7);
    }
  }
  ctx.save();
  ctx.beginPath();
  ctx.arc(x, y-r*.55, r, 0, 2*Math.PI);
  ctx.clip();
  const sun = ctx.createLinearGradient(0,y-r*1.55,0,y);
  sun.addColorStop(0,'#ffde98');sun.addColorStop(.45,'#ff984d');sun.addColorStop(1,'#ff4c29');
  ctx.fillStyle = sun;
  for (let i=0;i<24;i++) {
    const gap = r*.084;
    ctx.fillRect(x-r,y-1.55*r+i*gap,2*r,gap*Math.min(1.09,1.35-i*.055));
  }
  ctx.restore();
  // Fine, irregular ridges receding to a narrow channel of reflected light.
  for(let i=0;i<4;i++){
    ctx.fillStyle=['#a44527','#7b3020','#4c241c','#27191a'][i];
    ctx.beginPath();ctx.moveTo(0,h);
    for(let p=0;p<=w+1;p+=2){
      const u=(p-x)/r;
      const ridge=.1*Math.sin(u*6+i*7)+.035*Math.sin(u*21+i)+.022*Math.cos(p*.34)+.02*rand();
      const depth=Math.min(1,Math.abs(u)*.64);
      ctx.lineTo(p,y+3+r*(i*.024-depth*(.16+.1*Math.cos(u*2+i)+ridge)));
    }
    ctx.lineTo(w,h);ctx.fill();
  }
  for(let i=0;i<490;i++){
    const t=rand(), k=(rand()-.5)*r*(.52+t*1.7);
    ctx.fillStyle='rgba(255,'+Math.round(104+rand()*114)+',76,'+(.78*(1-t)*rand())+')';
    ctx.fillRect(x+k,y+3+t*(h-y),r*rand()*(.08+t*.3),.6+rand()*1.5);
  }
  function point(u,v,sign){
    const freq=sign===1?1.27:1;
    const distance=.08+u*(1.9+v*2.7)+v*.42+.105*Math.sin(v*9+sign);
    const peak = Math.sin(u*4.6+v*6*freq+sign)*.15+.12*Math.cos(u*7.5-v*4+sign)+.05*Math.sin(u*13+v*8);
    const rise=Math.pow(u,.82)*(.39+peak)*Math.sin(v*2.2+.65);
    return [x+sign*distance*r,y+v*v*(h-y)*1.75-r*rise+v*r*.11];
  }
  for (const sign of [-1,1]) {
    const count=mobile?32:48;
    for(let j=0;j<count;j++){
      const v=j/count;
      ctx.beginPath();
      for(let k=0;k<=60;k++)ctx.lineTo(...point(k/36,v,sign));
      for(let k=60;k>=0;k--)ctx.lineTo(...point(k/36,(j+1)/count,sign));
      ctx.closePath();
      ctx.fillStyle='#100f14';ctx.fill();
      ctx.strokeStyle='rgba(255,113,53,'+(.75-.5*v)+')';
      ctx.lineWidth=.85;ctx.stroke();
      for(let k=0;k<=60;k++){
        ctx.beginPath();
        ctx.moveTo(...point(k/36,v,sign));
        ctx.lineTo(...point(k/36,(j+1)/count,sign));
        ctx.strokeStyle='rgba(255,127,61,'+(.38-.22*v)+')';ctx.stroke();
      }
    }
  }
  function fade(x1,y1,x2,y2){
    const f=ctx.createLinearGradient(x1,y1,x2,y2);
    f.addColorStop(0,'#0b0c10');f.addColorStop(1,'rgba(11,12,16,0)');
    ctx.fillStyle=f;ctx.fillRect(0,0,w,h);
  }
  fade(0,0,0,h*.21);fade(0,h,0,h*.74);
  if(!mobile)fade(Math.max(w*.50,x-r*2.45),0,x-r*1.13,0);
}
new ResizeObserver(landscape).observe(sky);
