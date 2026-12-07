// Qorgan 3D scene: a raymarched world with a quarantine cube, server pillars and water.
// The camera can dive under the surface (D: 0 = above water, 1 = under water).
(function () {
  "use strict";
  const FS = `precision highp float;
uniform vec2 R; uniform float T; uniform float D; uniform vec2 M; uniform float S;
const vec3 G = vec3(0.0, 1.0, 0.4);
float h21(vec2 p){return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453);}
float n2(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return mix(mix(h21(i),h21(i+vec2(1.,0.)),f.x),mix(h21(i+vec2(0.,1.)),h21(i+vec2(1.,1.)),f.x),f.y);}
mat2 rot(float a){float c=cos(a),s=sin(a);return mat2(c,-s,s,c);}
float sdBox(vec3 p,vec3 b){vec3 q=abs(p)-b;return length(max(q,0.))+min(max(q.x,max(q.y,q.z)),0.);}
float sdFrame(vec3 p,vec3 b,float e){p=abs(p)-b;vec3 q=abs(p+e)-e;
 return min(min(length(max(vec3(p.x,q.y,q.z),0.))+min(max(p.x,max(q.y,q.z)),0.),
 length(max(vec3(q.x,p.y,q.z),0.))+min(max(q.x,max(p.y,q.z)),0.)),
 length(max(vec3(q.x,q.y,p.z),0.))+min(max(q.x,max(q.y,p.z)),0.));}
float waveH(vec2 p){return .07*sin(p.x*1.3+T*1.2)+.05*sin(p.y*1.7-T*.9)+.03*sin((p.x+p.y)*3.1+T*2.);}
vec3 cubeP(vec3 p){vec3 q=p-vec3(0.,1.8+.15*sin(T*.7),0.);q.xz*=rot(T*.22);q.xy*=rot(.55);q.yz*=rot(.4);return q;}
vec2 map(vec3 p){
 vec3 q=cubeP(p);
 vec2 res=vec2(sdBox(q,vec3(.6))-.03,1.);
 float f=sdFrame(q,vec3(1.),.02); if(f<res.x)res=vec2(f,2.);
 float ang=atan(p.z,p.x); float sec=6.28318/12.;
 float id=floor(ang/sec); float a=mod(ang,sec)-sec*.5; float r=length(p.xz);
 vec3 pp=vec3(r*cos(a)-9.,p.y,r*sin(a));
 float hg=4.+3.*h21(vec2(id,3.));
 float pl=sdBox(pp-vec3(0.,(hg-4.)*.5,0.),vec3(.5,(hg+4.)*.5,.5));
 if(pl<res.x)res=vec2(pl,3.);
 float fl=p.y+4.; if(fl<res.x)res=vec2(fl,4.);
 return res;
}
vec3 nor(vec3 p){vec2 e=vec2(.002,-.002);return normalize(e.xyy*map(p+e.xyy).x+e.yyx*map(p+e.yyx).x+e.yxy*map(p+e.yxy).x+e.xxx*map(p+e.xxx).x);}
vec3 march(vec3 ro,vec3 rd,float maxt){
 float t=0.,id=0.,gw=0.;
 for(int i=0;i<80;i++){vec2 h=map(ro+rd*t);
  if(h.y==2.)gw+=.006/(.004+h.x*h.x*30.);
  id=h.y; if(h.x<.0015*t+.001)break; t+=h.x*.9; if(t>maxt)break;}
 return vec3(t,id,gw);
}
float caus(vec2 q){q*=1.4;float c=0.;for(int i=0;i<3;i++){q+=vec2(sin(q.y*1.3+T*.9),cos(q.x*1.1-T*.8))*.55;c+=.08/(abs(sin(q.x)+sin(q.y))+.08);}return c/3.;}
vec3 sky(vec3 rd){
 vec3 c=mix(vec3(0.,.07,.04),vec3(0.,.005,.004),smoothstep(-.05,.45,rd.y));
 c+=G*exp(-abs(rd.y)*14.)*.12;
 vec2 sp=rd.xz/(rd.y+.25)*90.; c+=step(.996,h21(floor(sp)))*.4*smoothstep(.05,.3,rd.y);
 return c;
}
vec3 shade(vec3 p,vec3 rd,float id,bool und){
 vec3 n=nor(p); vec3 L=normalize(vec3(-.4,.85,.4));
 float dif=max(dot(n,L),0.); float fre=pow(1.-max(dot(n,-rd),0.),3.);
 vec3 c=vec3(0.);
 if(id==1.){vec3 q=cubeP(p); vec3 gq=abs(fract(q*3.3)-.5);
  float ln=clamp(smoothstep(.44,.5,gq.x)+smoothstep(.44,.5,gq.y)+smoothstep(.44,.5,gq.z),0.,1.);
  c=vec3(.004,.012,.008)+G*ln*.55*(.55+.45*sin(T*2.+q.y*7.))+G*fre*.55+vec3(.03)*dif;}
 else if(id==2.){c=G*1.8;}
 else if(id==3.){float ang=atan(p.z,p.x);
  vec2 cell=floor(vec2(p.y*2.2,ang*40.)); float k=h21(cell);
  float led=step(.9,fract(p.y*2.2))*step(.55,fract(ang*40.));
  float bl=step(.45,fract(k*13.+T*(.2+k*.6)));
  vec3 lc=k>.9?vec3(1.,.12,.2):G;
  c=vec3(.02,.026,.024)*(.35+dif)+lc*led*bl*1.2+G*fre*.06;}
 else {c=vec3(.008,.016,.012)*(.4+dif);}
 if(und){c+=vec3(.3,1.,.6)*pow(caus(p.xz+p.y*.3),2.)*.14*max(n.y,0.);}
 return c;
}
vec3 above(vec3 ro,vec3 rd){
 float tw=rd.y<0.?-ro.y/rd.y:1e5; float mt=min(tw,45.);
 vec3 h=march(ro,rd,mt); vec3 c; vec3 fogA=vec3(0.,.035,.02);
 if(h.x<mt){vec3 p=ro+rd*h.x; c=shade(p,rd,h.y,false); c=mix(c,fogA,1.-exp(-h.x*.05));}
 else if(tw<1e4){vec3 p=ro+rd*tw; vec2 e=vec2(.05,0.);
  vec3 nn=normalize(vec3(waveH(p.xz-e.xy)-waveH(p.xz+e.xy),.7,waveH(p.xz-e.yx)-waveH(p.xz+e.yx)));
  vec3 rr=reflect(rd,nn); vec3 h2=march(p+nn*.02,rr,40.);
  vec3 rc=h2.x<40.?shade(p+rr*h2.x,rr,h2.y,false):sky(rr); rc+=G*h2.z*.35;
  float fr=.03+.97*pow(1.-max(dot(nn,-rd),0.),5.);
  c=mix(vec3(0.,.02,.012),rc,clamp(fr+.35,0.,1.));
  c=mix(c,fogA,1.-exp(-tw*.05));}
 else c=sky(rd);
 c+=G*h.z*.4;
 return c;
}
vec3 under(vec3 ro,vec3 rd,vec2 uv){
 vec3 fogU=vec3(.02,.15,.085);
 float ts=rd.y>0.?-ro.y/rd.y:1e5; float mt=min(ts,32.);
 vec3 h=march(ro,rd,mt); vec3 c;
 if(h.x<mt){vec3 p=ro+rd*h.x; c=shade(p,rd,h.y,true); c=mix(c,fogU,1.-exp(-h.x*.13));}
 else if(ts<1e4){vec3 p=ro+rd*ts; vec2 e=vec2(.05,0.);
  vec3 nn=normalize(vec3(waveH(p.xz-e.xy)-waveH(p.xz+e.xy),.2,waveH(p.xz-e.yx)-waveH(p.xz+e.yx)));
  vec3 rf=refract(rd,-nn,1.33);
  if(dot(rf,rf)>.01){vec3 h2=march(p+rf*.02,rf,40.);
   c=h2.x<40.?shade(p+rf*h2.x,rf,h2.y,false)*1.4:mix(vec3(.35,.8,.6),sky(rf)*3.,.4); c+=G*h2.z*.5;}
  else {vec3 rr=reflect(rd,-nn); vec3 h3=march(p+rr*.02,rr,25.);
   c=h3.x<25.?shade(p+rr*h3.x,rr,h3.y,true):fogU*1.2; c=mix(c,fogU,1.-exp(-h3.x*.1)); c+=G*h3.z*.3;}
  c+=vec3(.3,.9,.6)*pow(n2(p.xz*2.+T*.6),3.)*.25;
  c=mix(c,fogU,1.-exp(-ts*.13));}
 else c=fogU*(.7+.3*rd.y);
 float ang=atan(rd.x,rd.z);
 float ry=n2(vec2(ang*9.+T*.15,T*.12))*n2(vec2(ang*17.-T*.1,2.));
 c+=vec3(.35,1.,.6)*pow(ry,2.2)*.3*smoothstep(-.3,.7,rd.y);
 c+=G*h.z*.3;
 for(int k=0;k<2;k++){float sc=16.+float(k)*12.;vec2 g=uv*sc;g.y-=T*(.25+float(k)*.2);
  vec2 id=floor(g);vec2 f=fract(g)-.5;float rn=h21(id+float(k)*7.);f.x+=.25*sin(T*.8+rn*6.28);
  c+=vec3(.6,1.,.75)*(1.-smoothstep(0.,.06,length(f)))*step(.88,rn)*.5;}
 return c;
}
void main(){
 vec2 uv=(gl_FragCoord.xy-.5*R)/R.y;
 float d=clamp(D,0.,1.); d=d*d*(3.-2.*d);
 float s=clamp(S,0.,2.5);
 vec3 ro=vec3(M.x*.7,mix(1.2,-1.7,d)+M.y*.25+s*.35,mix(-8.,-5.,d)+s*1.3);
 vec3 ta=vec3(mix(-3.2,-.4,d)+M.x*.3,mix(1.9,-.5,d),0.);
 vec3 fw=normalize(ta-ro),rt=normalize(cross(vec3(0.,1.,0.),fw)),up=cross(fw,rt);
 vec3 rd=normalize(fw*1.15+uv.x*rt+uv.y*up);
 vec3 rn=ro+rd*2.2;
 float wh=waveH(rn.xz)+.05*sin(uv.x*9.+T*2.6);
 bool und=rn.y<wh;
 vec3 c=und?under(vec3(rn.x,min(rn.y,-.01),rn.z),rd,uv):above(vec3(rn.x,max(rn.y,.01),rn.z),rd);
 c+=vec3(.6,1.,.8)*exp(-abs(rn.y-wh)*70.)*.9;
 c*=1.-dot(uv,uv)*.45;
 c=pow(max(c,0.),vec3(.85));
 gl_FragColor=vec4(c,1.);
}
`;
  const VS = "attribute vec2 a;void main(){gl_Position=vec4(a,0.,1.);}";

  function QorganScene(canvas, opts) {
    opts = opts || {};
    this.canvas = canvas;
    this.D = opts.under ? 1 : 0;
    this.target = this.D;
    this.speed = 0.48;
    this.scale = opts.scale || 0.55;
    this.useScroll = !opts.under;
    this.mx = 0; this.my = 0; this.tx = 0; this.ty = 0;
    this.ok = this._init();
    if (!this.ok) { canvas.classList.add("scene-fallback"); return; }
    window.addEventListener("mousemove", (e) => {
      this.tx = e.clientX / window.innerWidth * 2 - 1;
      this.ty = -(e.clientY / window.innerHeight * 2 - 1);
    }, { passive: true });
    this._loop = this._loop.bind(this);
    this.raf = requestAnimationFrame(this._loop);
  }

  QorganScene.prototype._init = function () {
    const gl = this.canvas.getContext("webgl", { antialias: false, alpha: false });
    if (!gl) return false;
    const sh = (t, s) => { const x = gl.createShader(t); gl.shaderSource(x, s); gl.compileShader(x); return x; };
    const pr = gl.createProgram();
    gl.attachShader(pr, sh(gl.VERTEX_SHADER, VS));
    gl.attachShader(pr, sh(gl.FRAGMENT_SHADER, FS));
    gl.linkProgram(pr);
    if (!gl.getProgramParameter(pr, gl.LINK_STATUS)) return false;
    gl.useProgram(pr);
    const b = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, b);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
    const l = gl.getAttribLocation(pr, "a");
    gl.enableVertexAttribArray(l);
    gl.vertexAttribPointer(l, 2, gl.FLOAT, false, 0, 0);
    this.u = {};
    ["R", "T", "D", "M", "S"].forEach((k) => { this.u[k] = gl.getUniformLocation(pr, k); });
    this.gl = gl;
    return true;
  };

  QorganScene.prototype.dive = function (under) { this.target = under === false ? 0 : 1; };

  QorganScene.prototype._loop = function (now) {
    this.raf = requestAnimationFrame(this._loop);
    if (document.hidden) return;
    const gl = this.gl;
    const dt = Math.min(0.05, (now - (this.last || now)) / 1000);
    this.last = now;
    if (this.D < this.target) this.D = Math.min(this.target, this.D + dt * this.speed);
    if (this.D > this.target) this.D = Math.max(this.target, this.D - dt * this.speed);
    this.mx += (this.tx - this.mx) * 0.04;
    this.my += (this.ty - this.my) * 0.04;
    const w = Math.max(2, Math.floor(this.canvas.clientWidth * this.scale));
    const h = Math.max(2, Math.floor(this.canvas.clientHeight * this.scale));
    if (this.canvas.width !== w || this.canvas.height !== h) { this.canvas.width = w; this.canvas.height = h; }
    gl.viewport(0, 0, w, h);
    gl.uniform2f(this.u.R, w, h);
    gl.uniform1f(this.u.T, now / 1000);
    gl.uniform1f(this.u.D, this.D);
    gl.uniform2f(this.u.M, this.mx, this.my);
    gl.uniform1f(this.u.S, this.useScroll ? window.scrollY / Math.max(1, window.innerHeight) : 0);
    gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
  };

  window.QorganScene = QorganScene;
})();
