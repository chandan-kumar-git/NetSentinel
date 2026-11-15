/* NetSentinel UI layer: original SOC interface code, with the in-browser simulator and models removed.
   Data comes from dashboard.js (backend). */
const TRUTH={normal:'Normal',dos:'SYN flood',scan:'Port scan',brute:'SSH brute force',beacon:'Botnet beacon',exfil:'Data exfiltration',unknown:'Unknown',malformed:'Malformed packet'};
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const GUARD_RULES=[
 ['short','Header','drop','Frame too short'],['ip-version','Header','drop','Not IPv4'],['ip-ihl','Header','drop','Bad IP header length'],
 ['ip-len','Header','drop','Bad IP total length'],['ip-checksum','Header','drop','IP header checksum wrong'],['ttl','Header','drop','TTL is zero'],
 ['bad-src','Header','drop','Impossible source address'],['land','Header','drop','Source equals destination'],['ip-flags','Header','drop','Reserved IP flag set'],
 ['frag-size','Header','drop','Oversized fragment (ping of death)'],['frag-tiny','Header','drop','Tiny TCP fragment'],['port-zero','Header','drop','Port 0 used'],
 ['tcp-short','Header','drop','TCP header cut short'],['tcp-offset','Header','drop','Bad TCP data offset'],['tcp-flags','Header','drop','Illegal TCP flag combination'],
 ['tcp-checksum','Header','drop','TCP checksum wrong'],['udp-len','Header','drop','UDP length mismatch'],['udp-checksum','Header','drop','UDP checksum wrong'],
 ['icmp-checksum','Header','drop','ICMP checksum wrong'],['proto','Header','warn','Unusual IP protocol'],
 ['sqli','Payload','drop','SQL injection pattern'],['traversal','Payload','drop','Path traversal pattern'],['xss','Payload','drop','Script injection pattern'],
 ['cmdinj','Payload','drop','Shell command injection'],['log4j','Payload','drop','JNDI lookup string'],['nopsled','Payload','drop','NOP sled (shellcode)'],
 ['dns-malformed','Payload','drop','Malformed DNS message'],['proto-mismatch','Payload','warn','Data does not match the port'],['high-entropy','Payload','warn','Encrypted-looking data on a plaintext port'],
 ['truncated','Tail','drop','Packet cut short'],['trailer','Tail','drop','Extra bytes after the packet'],['pad-leak','Tail','warn','Non-zero frame padding'],['fcs','Tail','drop','Frame check sequence wrong']];
const GRULE={};for(const r of GUARD_RULES)GRULE[r[0]]={part:r[1],sev:r[2],name:r[3]};
function hexDump(b,n,base){let o='';for(let i=0;i<Math.min(n,b.length);i+=16){let h='',a='';for(let j=i;j<Math.min(i+16,b.length,n);j++){h+=b[j].toString(16).padStart(2,'0')+' ';a+=b[j]>=32&&b[j]<127?String.fromCharCode(b[j]):'.'}o+=(i+(base||0)).toString(16).padStart(4,'0')+'  '+h.padEnd(48)+' '+a+'\n'}return o}
/* ================= UI ================= */
const $=id=>document.getElementById(id);
const ICON={
 grid:'<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
 live:'<path d="M5 12.5a10 10 0 0 1 14 0M8.500 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.500" r="1"/><path d="M2 9a15 15 0 0 1 20 0"/>',
 upload:'<path d="M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/>',
 predict:'<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>',
 bell:'<path d="M6 9a6 6 0 0 1 12 0c0 6 2 7 2 7H4s2-1 2-7M10 20a2 2 0 0 0 4 0"/>',
 gear:'<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.900 4.900l2.100 2.100M17 17l2.100 2.100M19.100 4.900L17 7M7 17l-2.100 2.100"/>',
 menu:'<path d="M4 6h16M4 12h16M4 18h16"/>',
 layers:'<path d="m12 3 9 5-9 5-9-5 9-5ZM3 13l9 5 9-5M3 17.500l9 5 9-5"/>',
 check:'<circle cx="12" cy="12" r="9"/><path d="m8 12.500 2.700 2.700L16 9.500"/>',
 alert:'<path d="M12 3 22 21H2L12 3ZM12 10v5M12 18v.5"/>',
 eye:'<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>',
 play:'<path d="M7 4l13 8-13 8z"/>',stop:'<rect x="6" y="6" width="12" height="12" rx="2"/>',
 info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.500v.5"/>',
 guard:'<path d="M12 3 20 6v6c0 5-3.500 8-8 9-4.500-1-8-4-8-9V6l8-3Z"/><path d="m9 12 2 2 4-4"/>',
 wifi:'<path d="M2 9a15 15 0 0 1 20 0M5 12.500a10 10 0 0 1 14 0M8.500 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.500" r="1"/>'};
const svg=(n,s=20)=>`<svg width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICON[n]}</svg>`;
const shield=(s=44)=>`<svg width="${s}" height="${s*1.1}" viewBox="0 0 48 56" fill="none" aria-hidden="true"><path d="M24 3 43 10.500V28c0 11-8.500 20-19 25C13.500 48 5 39 5 28V10.500L24 3Z" fill="currentColor" fill-opacity=".14" stroke="currentColor" stroke-width="3.500" stroke-linejoin="round"/><path d="M16 27l6 6 11-12" stroke="currentColor" stroke-width="4.500" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
const shieldX=(s=44)=>`<svg width="${s}" height="${s*1.1}" viewBox="0 0 48 56" fill="none" aria-hidden="true"><path d="M24 3 43 10.500V28c0 11-8.500 20-19 25C13.500 48 5 39 5 28V10.500L24 3Z" fill="currentColor" fill-opacity=".14" stroke="currentColor" stroke-width="3.500" stroke-linejoin="round"/><path d="M24 17v14M24 37v.5" stroke="currentColor" stroke-width="4.500" stroke-linecap="round"/></svg>`;
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const fmtN=n=>Math.round(n).toLocaleString();
const fmtB=n=>n>=1e6?(n/1e6).toFixed(1)+' MB':n>=1e3?(n/1e3).toFixed(1)+' kB':Math.round(n)+' B';
const fmtD=d=>d<1?Math.round(d*1000)+' ms':d.toFixed(1)+' s';
const pct=(a,b)=>b?(100*a/b).toFixed(1)+'%':'0%';
const PAGES=[['dashboard','Dashboard','grid','Overview of network traffic and security status'],['live','Live Capture','live','Watch flows as they are captured and scored'],['guard','Packet Guard','guard','Header, payload and tail checks on every packet'],
 ['upload','Upload PCAP','upload','Analyze a saved capture with the same models'],['predict','Predictions','predict','Classify a single flow and see why'],
 ['alerts','Alerts','bell','Detections grouped by attacker'],['settings','Settings','gear','Model and detection configuration']];
const TITLES={dashboard:'Dashboard',live:'Live Packet Capture',guard:'Packet Guard',upload:'Upload PCAP File',predict:'Make Prediction',alerts:'Latest Alerts',settings:'Settings'};
let haltInfo=null,eng=null,cfg={guard:'drop',checksums:true,rules:true,thr:null},capturing=false,speed=1,page='dashboard',clockBase=0,seenAlerts=0,showAll=false;
let pred=null,upl=null,ready=false;
const clk=t=>new Date(clockBase+t*1000).toTimeString().slice(0,8);
let toastT;function toast(m){const t=$('toast');t.setAttribute('role','status');t.textContent=m;t.hidden=false;clearTimeout(toastT);toastT=setTimeout(()=>t.hidden=true,2600)}

/* ---- navigation ---- */
function buildNav(){$('nav').innerHTML=PAGES.map(p=>`<button type="button" data-p="${p[0]}">${svg(p[2],19)}<span>${p[1]}</span></button>`).join('');$('burger').innerHTML=svg('menu',20);$('bell').innerHTML=svg('bell',18)+'<b id="bb" hidden>0</b>'}
function go(p){page=p;closeSide();for(const x of PAGES)$('pg-'+x[0]).hidden=x[0]!==p;
 document.querySelectorAll('#nav button').forEach(b=>b.setAttribute('aria-current',b.dataset.p===p?'page':'false'));
 $('ptitle').textContent=TITLES[p];$('psub').textContent=PAGES.find(x=>x[0]===p)[3];
 if(p==='alerts')seenAlerts=eng.st.stats.alerts;
 if(p==='settings')renderSettings();if(p==='predict')renderPred();if(p==='guard')initGuard();if(p==='upload')renderUploadStatic();
 window.scrollTo(0,0);renderAll()}
function openSide(){$('side').classList.add('open');$('shade').classList.add('open')}
function closeSide(){$('side').classList.remove('open');$('shade').classList.remove('open')}
$('nav').addEventListener('click',e=>{const b=e.target.closest('button');if(b)go(b.dataset.p)});
$('burger').addEventListener('click',openSide);$('shade').addEventListener('click',closeSide);
$('bell').addEventListener('click',()=>go('alerts'));
$('admb').addEventListener('click',e=>{e.stopPropagation();const m=$('menu');m.hidden=!m.hidden;$('admb').setAttribute('aria-expanded',!m.hidden)});
document.addEventListener('click',()=>{$('menu').hidden=true;$('admb').setAttribute('aria-expanded','false')});
/* ---- renderers ---- */
function kpi(cls,ic,label,val,sub,sm){return`<div class="kpi ${cls}${sm?' sm':''}"><span class="ic">${svg(ic,22)}</span><div><span class="kl">${label}</span><strong>${val}</strong>${sub?`<em>${sub}</em>`:''}</div></div>`}
function donut(items,total,label){const C=2*Math.PI*70;let off=0,segs='';
 for(const it of items){const l=total?it.v/total*C:0;segs+=`<circle cx="100" cy="100" r="70" fill="none" style="stroke:${it.c}" stroke-width="28" stroke-dasharray="${l} ${C-l}" stroke-dashoffset="${-off}" transform="rotate(-90 100 100)"/>`;off+=l}
 return`<svg viewBox="0 0 200 200" role="img" aria-label="${label}: ${total}"><circle cx="100" cy="100" r="70" fill="none" style="stroke:var(--surface2)" stroke-width="28"/>${segs}<text x="100" y="102" text-anchor="middle" class="dn">${fmtN(total)}</text><text x="100" y="122" text-anchor="middle" class="dl">${label}</text></svg>
 <div class="dleg">${items.map(it=>`<div><i style="background:${it.c}"></i><span>${it.n}</span><span>${Math.round(total?100*it.v/total:0)}%</span></div>`).join('')}</div>`}
function donutData(){const c=eng.st.stats.byCat,t=c.DoS+c['Port Scan']+c['Brute Force']+c.Malformed+c.Other;
 return[[{n:'DoS',v:c.DoS,c:'var(--c1)'},{n:'Port Scan',v:c['Port Scan'],c:'var(--c2)'},{n:'Brute Force',v:c['Brute Force'],c:'var(--c3)'},{n:'Malformed',v:c.Malformed,c:'var(--c5)'},{n:'Other',v:c.Other,c:'var(--c4)'}],t]}
function renderDash(){const s=eng.st.stats;
 $('d-kpis').innerHTML=kpi('blue','layers','Total Flows',fmtN(s.flows),fmtN(s.packets)+' packets')+kpi('green','check','Normal Traffic',fmtN(s.Normal),pct(s.Normal,s.flows))+kpi('red','alert','Attack Traffic',fmtN(s.Attack),pct(s.Attack,s.flows))+kpi('amber','eye','Suspicious',fmtN(s.Suspicious),pct(s.Suspicious,s.flows));
 const[it,t]=donutData();$('d-donut').innerHTML=donut(it,t,'Total Attacks');renderGuardCard();drawTrend()}
function renderGuardCard(){const G=eng.st.guard;
 $('d-guard').innerHTML=`<div class="ch"><h2>Packet Guard</h2><button class="btn" id="d-gbtn" type="button">Open Packet Guard</button></div>
 <div class="met"><div><span>Packets inspected</span><strong>${fmtN(G.inspected)}</strong></div><div><span>Passed clean</span><strong>${fmtN(G.passed)}</strong></div><div><span>Rejected</span><strong style="color:var(--crit)">${fmtN(G.dropped)}</strong></div><div><span>Failed header / payload / tail</span><strong>${G.byPart.Header} / ${G.byPart.Payload} / ${G.byPart.Tail}</strong></div></div>
 <p class="hint">Every packet is checked before it reaches the models. Current action: ${GMODE[eng.st.guardMode]}. NetSentinel observes traffic passively: a rejected packet is excluded from analysis, not removed from the network.</p>`}
$('d-guard').addEventListener('click',e=>{if(e.target.closest('#d-gbtn'))go('guard')});
function drawTrend(){const c=$('trend'),dpr=window.devicePixelRatio||1,w=c.clientWidth,h=c.clientHeight;if(!w||!h)return;
 c.width=Math.round(w*dpr);c.height=Math.round(h*dpr);const g=c.getContext('2d');g.setTransform(dpr,0,0,dpr,0,0);
 const cs=getComputedStyle(document.documentElement),col=n=>cs.getPropertyValue(n).trim(),ser=eng.series(36);
 const mx=Math.max(10,...ser.map(p=>Math.max(p.n,p.a))),step=[10,20,25,50,100,200,250,500,1000].find(s=>mx/s<=5)||1000,top=Math.ceil(mx/step)*step;
 const L=44,Rm=10,T=10,B=26,pw=w-L-Rm,ph=h-T-B,X=i=>L+i/(ser.length-1)*pw,Y=v=>T+(1-v/top)*ph;
 g.font='11px '+col('--mono');g.fillStyle=col('--muted');g.strokeStyle=col('--line');g.lineWidth=1;g.textBaseline='middle';g.textAlign='right';
 for(let v=0;v<=top;v+=step){g.beginPath();g.moveTo(L,Y(v)+.5);g.lineTo(w-Rm,Y(v)+.5);g.stroke();g.fillText(String(v),L-6,Y(v))}
 g.textAlign='center';g.textBaseline='top';for(let i=0;i<ser.length;i+=7){g.fillText(clk(ser[i].b*5),Math.min(Math.max(X(i),L+26),w-Rm-26),h-B+7)}
 const line=(k,color,fill)=>{g.beginPath();ser.forEach((p,i)=>i?g.lineTo(X(i),Y(p[k])):g.moveTo(X(i),Y(p[k])));
  if(fill){g.save();g.lineTo(X(ser.length-1),Y(0));g.lineTo(X(0),Y(0));g.closePath();g.globalAlpha=.14;g.fillStyle=color;g.fill();g.restore();g.beginPath();ser.forEach((p,i)=>i?g.lineTo(X(i),Y(p[k])):g.moveTo(X(i),Y(p[k])))}
  g.strokeStyle=color;g.lineWidth=2;g.lineJoin='round';g.stroke();const l=ser[ser.length-1];g.beginPath();g.arc(X(ser.length-1),Y(l[k]),3.5,0,6.283);g.fillStyle=color;g.fill()};
 line('n',col('--ok'),true);line('a',col('--crit'),true)}
function statusChip(f){return`<span class="chip ${f.status}">${f.status}</span>`}
$('l-rows').addEventListener('click',e=>{const tr=e.target.closest('tr');if(!tr)return;const f=eng.st.flows.find(x=>x.id===+tr.dataset.id);if(f)openPred(f,1,'Flow #'+f.id+' from Live Capture')});
function renderAlerts(){const A=eng.st.alerts,list=showAll?A:A.slice(0,6);
 $('a-rows').innerHTML=list.length?list.map((a,i)=>`<tr class="go" data-i="${i}"><td class="mono">${clk(a.first)}</td><td class="mono">${a.src}${a.guess==='SYN flood'?' +':''}</td><td>${esc(a.guess)}</td><td>${a.count}</td><td><span class="chip ${a.sev}">${a.sev}</span></td></tr>`).join(''):'<tr><td colspan="5" class="hint" style="white-space:normal">No alerts yet. Use Simulate attack at the top right.</td></tr>';
 $('viewall').textContent=showAll?'Show Less':'View All';$('viewall').hidden=A.length<=6;
 const[it,t]=donutData();$('a-donut').innerHTML=donut(it,t,'Total Attacks')}
$('viewall').addEventListener('click',()=>{showAll=!showAll;renderAlerts()});
$('a-rows').addEventListener('click',e=>{const tr=e.target.closest('tr');if(!tr||tr.dataset.i===undefined)return;const list=showAll?eng.st.alerts:eng.st.alerts.slice(0,6),a=list[+tr.dataset.i];if(a){if(a.kind==='guard')openGuard(a.entry);else openPred(a.flow,a.count,'Alert: '+a.guess+', peak flow of '+a.count)}});
function renderAll(){if(!eng||$('app').hidden)return;renderTop();
 if(page==='dashboard')renderDash();else if(page==='live')renderLive();else if(page==='alerts')renderAlerts();else if(page==='guard')renderGuard()}
window.addEventListener('resize',()=>{if(eng&&!$('app').hidden&&page==='dashboard')drawTrend()});
/* ---- packet guard ---- */
let gSel=null,gRules=false;
function partOf(pkt,fcs){const n=pkt.length-(fcs?4:0);let ihl=(pkt[14]&15)*4;if(ihl<20||14+ihl>n)ihl=20;const pr=pkt[23];
 let l4=pr===6?((pkt[14+ihl+12]>>4)*4):8;if(!(l4>=8&&l4<=60))l4=pr===6?20:8;
 const he=Math.min(14+ihl+l4,n),tl=(pkt[16]<<8)|pkt[17];return{he,pe:Math.max(he,Math.min(14+tl,n))}}
function guardDetail(e){const el=$('g-detail');
 if(!e){el.innerHTML='<h2>Packet detail</h2><p class="hint">Select a row above, open an alert, or send a packet from the lab to see one packet split into header, payload and tail.</p>';return}
 const F=e.findings,sp=e.pkt?partOf(e.pkt,e.fcs):null;
 const sec=(name,bytes,base)=>{const fs=F.filter(x=>x.part===name),bad=fs.length>0;
  return`<div class="part${bad?' fail':''}"><div class="ph"><b>${name}</b><span class="chip ${bad?'Dropped':'Pass'}">${bad?'Problem':'OK'}</span></div>
  ${bytes&&bytes.length?`<pre class="hex" tabindex="0">${esc(hexDump(bytes,48,base))}</pre>`:'<p class="hint">'+(bytes?'No bytes in this part.':'Bytes not kept for this packet.')+'</p>'}
  ${bad?`<ul>${fs.map(x=>`<li><b>${esc(x.name)}.</b> ${esc(x.msg)}</li>`).join('')}</ul>`:'<p class="hint">No problems found.</p>'}</div>`};
 const p=e.pkt;
 el.innerHTML=`<div class="ch"><h2>Packet detail</h2><span class="chip ${chipFor(e.action)}">${esc(e.action)}</span></div>
  <p class="mono">${e.src} → ${e.dst}:${e.port} ${e.proto}, ${e.len} bytes${e.truth?'. Injected fault: '+esc(e.truth):''}${e.lab?'. Sent from the packet lab':''}</p>
  <div class="parts">${sec('Header',p&&p.subarray(0,sp.he),0)}${sec('Payload',p&&p.subarray(sp.he,sp.pe),sp.he)}${sec('Tail',p&&p.subarray(sp.pe),sp.pe)}</div>
  <p class="hint">Header is the Ethernet, IP and TCP/UDP headers. Payload is the application data. Tail is anything after the IP packet ends: padding, hidden bytes and the frame check value. Each part shows its first 48 bytes.</p>`}
function renderGuard(){const G=eng.st.guard,m=eng.st.guardMode;
 $('g-stat').className='stat'+(m!=='off'?' on':'');$('g-stat').innerHTML='<i></i><span>'+(m==='off'?'Off':'Active')+'</span>';
 const st=(k,v,t,bad)=>`<div class="pst${bad&&v?' bad':''}"><span class="k">${k}</span><strong>${typeof v==='number'?fmtN(v):v}</strong><em>${t}</em></div>`;
 $('g-pipe').innerHTML=st('Packets inspected',G.inspected,'before flow building')+st('Header checks failed',G.byPart.Header,'IP, TCP, UDP, ICMP',1)+st('Payload checks failed',G.byPart.Payload,'attack strings, protocol',1)+st('Tail checks failed',G.byPart.Tail,'extra bytes, frame check',1)+st('Rejected / passed',fmtN(G.dropped)+' / '+fmtN(G.passed+G.flagged),G.blocked?fmtN(G.blocked)+' blocked by source':'passed go to scoring');
 $('g-count').textContent=fmtN(G.dropped)+' rejected in total';
 $('g-rows').innerHTML=G.log.length?G.log.slice(0,12).map(e=>{const w=e.findings.find(x=>x.sev==='drop')||e.findings[0];
  return`<tr class="go" data-id="${e.id}"${gSel===e?' aria-selected="true"':''}><td class="mono">${clk(e.t)}</td><td class="mono">${e.src}</td><td class="mono">${e.dst}:${e.port}</td><td><span class="chip ${e.part}">${e.part}</span></td><td>${esc(w.name)}</td><td><span class="chip ${chipFor(e.action)}">${esc(e.action)}</span></td></tr>`}).join(''):'<tr><td colspan="6" class="hint" style="white-space:normal">No packet has failed a check yet. Choose Malformed packets under Simulate attack, or use the packet lab.</td></tr>'}
$('g-rows').addEventListener('click',e=>{const tr=e.target.closest('tr');if(!tr||!tr.dataset.id)return;const x=eng.st.guard.log.find(v=>v.id===+tr.dataset.id);if(x){gSel=x;guardDetail(x);renderGuard()}});
function openGuard(e){gSel=e;go('guard')}

/* ---- predictions ---- */
function openPred(flow,n,src){pred={flow,n,src};go('predict')}
function flagsText(f){if(f.proto!=='TCP')return'n/a';const p=[];if(f.syn)p.push('SYN ×'+f.syn);if(f.rst)p.push('RST ×'+f.rst);return p.join(', ')||'none (mid-flow)'}
function drow(l,v,thr,right,hot){return`<div class="drow"><span>${l}</span><span class="tk"><b class="${hot?'hot':''}" style="width:${Math.round(v*100)}%"></b>${thr!==null?`<u style="left:${Math.round(thr*100)}%"></u>`:''}</span><span class="v">${right}</span></div>`}
$('ures').addEventListener('click',e=>{const tr=e.target.closest('tr');if(!tr)return;if(tr.dataset.g!==undefined){const e=upl.guard.log[+tr.dataset.g];if(e)openGuard(e);return}if(tr.dataset.i===undefined)return;const f=$('ures')._top[+tr.dataset.i];if(f)openPred(f,1,'Flow from '+upl.name)});
$('browse').addEventListener('click',()=>$('file').click());
$('file').addEventListener('change',e=>{handleFile(e.target.files[0]);e.target.value=''});
const dz=$('drop');['dragenter','dragover'].forEach(ev=>dz.addEventListener(ev,e=>{e.preventDefault();dz.classList.add('over')}));
['dragleave','drop'].forEach(ev=>dz.addEventListener(ev,e=>{e.preventDefault();dz.classList.remove('over')}));
dz.addEventListener('drop',e=>{handleFile(e.dataTransfer.files[0])});
/* ---- sign-in specimen: one declaration examined and stamped, on a loop ---- */
const SPEC=[['000251','192.0.2.10','10.0.1.53 : 25','TCP','397',3.5,'SYN flood signature: 350 SYNs in one flow',[1,1,1],'Attack','SYN flood','crit'],
 ['000252','10.0.0.18','10.0.1.33 : 993','TCP','125',1.0,'P(non-normal) 0.000, below the alert threshold 0.05',[1,1,1],'Normal','passed to the ledger','ok'],
 ['000253','198.51.100.131','10.0.1.25 : 8080','TCP','1',0.1,'Payload contains a ${jndi:} lookup (Log4Shell style)',[1,0,1],'Rejected','payload check failed','crit'],
 ['000254','192.0.2.101','10.0.1.33 : 22','TCP','231',26.9,'Unusual flow pattern not matching any trained class',[1,1,1],'Suspicious','held for review','warn'],
 ['000255','203.0.113.77','10.0.1.20 : 1-1024','TCP','1,024',8.2,'Port scan signature: 1,024 ports probed by one source',[1,1,1],'Attack','Port scan','crit']];
let specT=[],specI=0;
function specShow(s,anim){const st=$('sp-st'),parts=['sp-h','sp-p','sp-t'],later=(ms,fn)=>anim?specT.push(setTimeout(fn,ms)):fn();
 $('sp-no').textContent='No. '+s[0];$('sp-src').textContent=s[1];$('sp-dst').textContent=s[2];$('sp-pr').textContent=s[3];$('sp-pk').textContent=s[4];$('sp-dur').textContent=s[5].toFixed(1)+' s';$('sp-bar').style.width=Math.round(6+Math.min(s[5],30)*3.2)+'px';$('sp-gr').textContent=s[6];
 st.hidden=true;st.classList.remove('land');parts.forEach(id=>{$(id).className=''});
 parts.forEach((id,i)=>later(700+i*320,()=>{const e=$(id),ok=s[7][i];e.className='chip '+(ok?'Pass':'Rejected')+' on';e.textContent=ok?'OK':'Failed'}));
 later(1900,()=>{st.className='big-stamp '+s[10]+(anim?' land':'');st.innerHTML=esc(s[8])+'<small>'+esc(s[9])+'</small>';st.hidden=false})}
function startNet(){stopNet();if(window.matchMedia('(prefers-reduced-motion: reduce)').matches){specShow(SPEC[0],false);return}
 const run=()=>{if($('login').hidden)return;specShow(SPEC[specI++%SPEC.length],true);specT.push(setTimeout(run,5200))};run()}
function stopNet(){specT.forEach(clearTimeout);specT=[]}
