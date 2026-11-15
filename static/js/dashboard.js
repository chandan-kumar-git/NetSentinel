"use strict";
/* NetSentinel dashboard glue: replaces the original in-browser simulator with the FastAPI backend.
   Every number, flow, alert and metric shown comes from /ui/*, /stream, /model/*, /settings, /guard/* ... Nothing is generated in the browser. */
let TOKEN=sessionStorage.getItem('ns_token')||'',SETTINGS=null,MODEL=null,CAP={state:'STOPPED'},INTEL=[],QUAR=[],STATUS=null,es=null,sumTimer=0,simTimer=0,online=false,curJob=null,IFACES=null;
const WL=new Map(),sleep=ms=>new Promise(r=>setTimeout(r,ms));
const KIND={dos:'dos',scan:'port_scan',brute:'brute_force',beacon:'botnet',exfil:'exfiltration',mal:'malformed',normal:'normal',https:'normal'};
const RATE={dos:25,scan:20,brute:8,beacon:1,exfil:2,mal:4};
const SRC_TAG={LIVE_CAPTURE:'LIVE',PCAP_ANALYSIS:'PCAP',CSV_ANALYSIS:'CSV',SYNTHETIC_SIMULATION:'SYNTH',API_INPUT:'API'};
const MODE_NAME={LIVE_CAPTURE:'LIVE CAPTURE',PCAP_ANALYSIS:'PCAP ANALYSIS',CSV_ANALYSIS:'CSV ANALYSIS',SYNTHETIC_SIMULATION:'SYNTHETIC SIMULATION',API_INPUT:'API INPUT'};

/* ---------------- API ---------------- */
function setOnline(ok){online=ok;const b=document.querySelector('.sstat b');if(b){b.lastChild.textContent=ok?(window.NSDemo?'Demo mode, simulated traffic':'Backend connected'):'Backend disconnected';b.style.color=ok?'':'var(--crit)'}}
async function api(path,opts={}){if(window.NSDemo){setOnline(true);return window.NSDemo.api(path,opts)}const h={...(opts.headers||{})};if(TOKEN)h.Authorization='Bearer '+TOKEN;
 if(opts.body&&!(opts.body instanceof FormData)){h['Content-Type']='application/json';opts.body=JSON.stringify(opts.body)}
 let r;try{r=await fetch(path,{...opts,headers:h})}catch(e){setOnline(false);throw new Error('Backend disconnected. Is the server running?')}
 setOnline(true);if(r.status===401&&path!=='/auth/login'){logoutLocal();throw new Error('Session expired. Please sign in again.')}
 const ct=r.headers.get('content-type')||'',j=ct.includes('json')?await r.json().catch(()=>({})):await r.blob();
 if(!r.ok)throw new Error(typeof j.detail==='string'?j.detail:Array.isArray(j.detail)?j.detail.map(d=>d.msg).join('; '):'Request failed (HTTP '+r.status+')');return j}
const guardFn=fn=>async(...a)=>{try{return await fn(...a)}catch(e){toast(e.message)}};
function saveBlob(blob,name){const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1500)}
const hexToBytes=h=>{const b=new Uint8Array(h.length/2);for(let i=0;i<b.length;i++)b[i]=parseInt(h.substr(i*2,2),16);return b};
const srcTag=s=>`<span class="srct ${s}" title="${esc(MODE_NAME[s]||s)}">${SRC_TAG[s]||esc(s)}</span>`;

/* ---------------- engine facade (state filled from the backend) ---------------- */
function newEngine(){return{st:{t:Date.now()/1000,thr:.5,algo:'model',rules:true,guardMode:'drop',checksums:true,active:{},halted:null,hist:{},
  stats:{flows:0,packets:0,Normal:0,Suspicious:0,Attack:0,alerts:0,unscored:0,byCat:{DoS:0,'Port Scan':0,'Brute Force':0,Malformed:0,Other:0}},flows:[],alerts:[],
  guard:{inspected:0,passed:0,dropped:0,flagged:0,blocked:0,seq:0,byPart:{Header:0,Payload:0,Tail:0},byRule:{},log:[]}},
 step(){},cancel(type){delete this.st.active[type]},
 inject(type,secs){this.st.active[type]=this.st.t+secs;if(!simTimer)simTimer=setInterval(simTick,1000);simTick()},
 rates(){const f=this.st.flows.filter(x=>x.t>this.st.t-3);return{pps:f.reduce((a,x)=>a+x.pkts,0)/3,fps:f.length/3}},
 series(n){const cb=Math.floor(this.st.t/5),o=[];for(let b=cb-n;b<cb;b++){const h=this.st.hist[b]||{n:0,a:0};o.push({b,n:h.n,a:h.a})}return o}}}
function simTick(){const st=eng.st;st.t=Date.now()/1000;for(const k of Object.keys(st.active)){if(st.active[k]<=st.t){delete st.active[k];continue}
  api('/simulate',{method:'POST',body:{kind:KIND[k],n:RATE[k]}}).catch(e=>{st.active={};toast(e.message)})}
 if(!Object.keys(st.active).length&&simTimer){clearInterval(simTimer);simTimer=0}renderTop()}

function normFlow(u){u.t=u.ts;u.r=u.r||{};u.r.rf=u.r.p;u.r.ifN=u.r.ifN??0;u.r.aeN=u.r.risk;u.r.z=[];return u}
function normGuardEntry(e){e.pkt=e.pkt_hex?hexToBytes(e.pkt_hex):null;e.id=e.id||e.db_id;e.len=e.len||(e.pkt?e.pkt.length:0);return e}
function addAlertFromFlow(f){if(f.status!=='Attack')return;const st=eng.st,key=f.guess+'|'+(f.guess==='SYN flood'?f.dst:f.src);let a=st.alerts.find(x=>x.key===key&&f.t-x.last<6);
 if(!a){a={key,guess:f.guess,count:0,first:f.t,last:f.t,src:f.src,dst:f.dst,port:f.port,max:0,flow:f,sev:f.sev};st.alerts.unshift(a);st.stats.alerts++;if(st.alerts.length>60)st.alerts.pop()}
 a.count++;a.last=f.t;if(f.r.fused>=a.max){a.max=f.r.fused;a.flow=f;a.sev=f.sev;a.dst=f.dst;a.port=f.port}}
function addAlertFromGuard(e){const st=eng.st,w=e.findings.find(x=>x.sev==='drop')||e.findings[0];if(!w||e.action==='Warned'||e.action==='Passed')return;const key=w.part+'|'+e.src;
 let a=st.alerts.find(x=>x.key===key&&e.t-x.last<6);if(!a){a={key,kind:'guard',guess:e.title||w.part+' fault',detail:w.name+': '+w.msg,count:0,first:e.t,last:e.t,src:e.src,dst:e.dst,port:e.port,max:1,flow:null,entry:e,sev:e.severity||'High'};st.alerts.unshift(a);st.stats.alerts++;if(st.alerts.length>60)st.alerts.pop()}a.count++;a.last=e.t}
function onFlow(f){const st=eng.st;if(st.flows.some(x=>x.id===f.id))return;st.flows.push(f);if(st.flows.length>300)st.flows.shift();addAlertFromFlow(f);lastSrc={s:f.source,t:Date.now()}}
function onGuard(e){const G=eng.st.guard;if(G.log.some(x=>x.id===e.id&&x.t===e.t))return;G.log.unshift(e);if(G.log.length>150)G.log.pop();addAlertFromGuard(e);lastSrc={s:e.source,t:Date.now()}}
let lastSrc=null;
function applySummary(s){const st=eng.st;Object.assign(st.stats,{flows:s.flows,packets:s.packets,Normal:s.Normal,Suspicious:s.Suspicious,Attack:s.Attack,unscored:s.unscored});st.stats.byCat=s.byCat;
 st.hist={};for(const[b,status,n]of s.hist){const h=st.hist[b]||(st.hist[b]={n:0,a:0});if(status==='Attack')h.a+=n;else h.n+=n}
 const g=s.guard;Object.assign(st.guard,{inspected:g.inspected,passed:g.passed,dropped:g.rejected,flagged:g.flagged,blocked:g.blocked,byPart:g.byPart,byRule:g.byRule});st.guardMode=g.mode;
 if(s.capture)setCap(s.capture);if(s.last_source&&!lastSrc)lastSrc={s:s.last_source,t:(s.last_ts||0)*1000}}
async function refreshSummary(){const s=await api('/ui/summary');applySummary(s);renderAll()}
function schedSummary(){if(sumTimer)return;sumTimer=setTimeout(()=>{sumTimer=0;refreshSummary().catch(()=>{});renderAll()},500)}

function syncSettings(s){SETTINGS=s;cfg.guard=s.guard_mode;cfg.checksums=s.guard_checksums;cfg.rules=s.rules_enabled;cfg.thr=s.threshold;const st=eng.st;st.guardMode=s.guard_mode;st.checksums=s.guard_checksums;st.rules=s.rules_enabled;if(s.threshold)st.thr=s.threshold;badgesRefresh()}
async function pushSettings(patch){const s=await api('/settings',{method:'POST',body:patch});syncSettings(s);renderAll();return s}
function setCap(c){CAP=c;capturing=c.state==='RUNNING'||c.state==='PAUSED';if(c.state==='HALTED'&&!haltInfo)haltInfo={reason:c.error||'Packet Guard halted the capture',entry:eng.st.guard.log[0]||null};if(c.state==='RUNNING')haltInfo=null}
function badgesRefresh(){try{badges()}catch(e){}}

/* ---------------- boot / login ---------------- */
async function loadBootstrap(){const b=await api('/ui/bootstrap');eng=newEngine();eng.st.thr=.5;syncSettings(b.settings);
 for(const f of b.events)onFlow(normFlow(f));for(const e of b.guard.log.slice().reverse())onGuard(normGuardEntry(e));
 applySummary(b.summary);setCap(b.capture);INTEL=b.intel;QUAR=b.quarantine;WL.clear();for(const r of INTEL)WL.set(r.ip,r.origin+': '+r.reason);seenAlerts=eng.st.stats.alerts;
 MODEL=await api('/model/info');clockBase=0;modelNote()}
function modelNote(){let n=$('modelnote');if(!n){n=document.createElement('div');n.id='modelnote';n.className='note';n.setAttribute('role','status');const pg=$('pg-dashboard');pg.parentElement.insertBefore(n,pg.parentElement.firstChild)}
 const ok=MODEL&&MODEL.status==='READY';n.hidden=ok;if(!ok)n.innerHTML='<span><b>MODEL NOT TRAINED</b> for the selected profile. Flows are stored as INSPECTION_UNAVAILABLE and nothing is predicted until you train one: Settings → Train and evaluate (the synthetic profile takes about a minute).</span>'}
async function boot(cb){$('busy').hidden=false;$('busy').textContent='Loading from the backend…';
 try{await loadBootstrap();ready=true;const g=$('lgo');g.disabled=false;g.textContent='Sign in'}catch(e){ready=false;$('lgo').disabled=false;$('lgo').textContent='Sign in';toast(e.message)}
 $('busy').hidden=true;const f=eng&&eng.st.flows.slice().reverse().find(x=>x.status==='Normal');pred=f?{flow:f,n:1,src:'Latest stored flow'}:null;if(cb)cb();if(eng)renderAll()}
function logoutLocal(){TOKEN='';sessionStorage.removeItem('ns_token');if(es){es.close();es=null}$('app').hidden=true;$('login').hidden=false;startNet()}
$('logout').addEventListener('click',()=>{api('/auth/me').catch(()=>{});logoutLocal()});
$('lf').addEventListener('submit',async e=>{e.preventDefault();const g=$('lgo');g.disabled=true;g.textContent='Signing in…';
 try{const r=await api('/auth/login',{method:'POST',body:{username:$('lu').value.trim(),password:$('lp').value}});TOKEN=r.token;sessionStorage.setItem('ns_token',TOKEN);$('lp').value='';
  await boot();if(!ready)throw new Error('Could not load data');const u=r.user;$('aname').textContent=u.length>14?u.slice(0,14)+'…':u;$('av').textContent=u[0].toUpperCase();
  $('login').hidden=true;$('app').hidden=false;stopNet();startStream();loadIfaces();go('dashboard')}catch(err){toast(err.message);g.disabled=false;g.textContent='Sign in'}});
$('reg').addEventListener('click',()=>toast('Registration is disabled. The administrator account is configured on the server.'));
async function resume(){if(!TOKEN)return;try{await api('/auth/me');await boot();$('login').hidden=true;$('app').hidden=false;stopNet();startStream();loadIfaces();go('dashboard')}catch(e){logoutLocal()}}

/* ---------------- live stream ---------------- */
function startStream(){if(es)es.close();if(window.NSDemo){es=window.NSDemo.stream(u=>{try{if(u.kind==='guard')onGuard(normGuardEntry(u));else onFlow(normFlow(u));schedSummary()}catch(e){}});setOnline(true);return}es=new EventSource('/stream?token='+encodeURIComponent(TOKEN));
 es.onmessage=m=>{try{const u=JSON.parse(m.data);if(u.kind==='guard')onGuard(normGuardEntry(u));else onFlow(normFlow(u));schedSummary()}catch(e){}};es.onerror=()=>setOnline(false);es.onopen=()=>setOnline(true)}
setInterval(()=>{if(!eng||$('app').hidden)return;eng.st.t=Date.now()/1000;if(page==='dashboard'||page==='live'||page==='guard'||page==='alerts')renderAll()},1000);
setInterval(()=>{if(eng&&!$('app').hidden)refreshSummary().catch(()=>{})},4000);

/* ---------------- capture + simulate controls ---------------- */
async function loadIfaces(){try{IFACES=await api('/capture/interfaces')}catch(e){IFACES={available:false,interfaces:[],error:e.message}}
 $('iface').innerHTML=IFACES.interfaces.length?IFACES.interfaces.map(i=>`<option>${esc(i)}</option>`).join(''):'<option value="">No capture interface available</option>'}
async function setCapture(on){try{if(on){if(!$('iface').value){toast(IFACES&&IFACES.error?IFACES.error:'No capture interface is available on this server.');return}
  const r=await api('/capture/start',{method:'POST',body:{interface:$('iface').value}});setCap(r);if(r.error)toast(r.error)}
 else setCap(await api('/capture/stop',{method:'POST'}))}catch(e){toast(e.message)}renderAll()}
$('haltres').addEventListener('click',()=>{haltInfo=null;setCapture(true)});
$('haltgo').addEventListener('click',()=>{if(haltInfo&&haltInfo.entry)openGuard(haltInfo.entry);else go('guard')});
$('simgo').addEventListener('click',()=>{const k=$('sim').value;if(eng.st.active[k])eng.cancel(k);else eng.inject(k,12);renderAll()});
$('sim').addEventListener('change',renderTop);
$('cstart').addEventListener('click',()=>setCapture(true));$('cstop').addEventListener('click',()=>setCapture(false));
$('ulive').addEventListener('click',async()=>{await setCapture(true);go('live')});

/* ---------------- Packet Guard handlers ---------------- */
$('g-mode').addEventListener('change',guardFn(async e=>{await pushSettings({guard_mode:e.target.value});$('g-hint').textContent=GHINT[cfg.guard];toast('Packet Guard: '+GMODE[cfg.guard])}));
$('g-ck').addEventListener('change',guardFn(async e=>{await pushSettings({guard_checksums:e.target.checked});toast(cfg.checksums?'Checksums are now verified':'Checksums are no longer verified')}));
$('u-csum').addEventListener('change',guardFn(async e=>{await pushSettings({guard_checksums:e.target.checked})}));
function showLab(e){normGuardEntry(e);gSel=e;guardDetail(e);try{$('g-detail').scrollIntoView({block:'nearest',behavior:'smooth'})}catch(x){}}
$('g-send').addEventListener('click',guardFn(async()=>showLab(await api('/guard/lab/'+$('g-lab').value,{method:'POST'}))));
$('g-hexgo').addEventListener('click',guardFn(async()=>showLab(await api('/guard/inspect',{method:'POST',body:{hex:$('g-hex').value,fcs:$('g-hexfcs').checked,checksums:cfg.checksums}}))));
async function loadLab(){const lab=$('g-lab');if(lab.options.length)return;const k=await api('/guard/lab');
 lab.innerHTML='<option value="clean">Clean packet (no fault)</option>'+['Header','Payload','Tail'].map(p=>`<optgroup label="${p} faults">${k.filter(x=>x.part===p).map(x=>`<option value="${x.kind}">${esc(x.name)}</option>`).join('')}</optgroup>`).join('')}

/* ---------------- jobs (upload / train) ---------------- */
async function runJob(path,body,label,prog){const r=await api(path,{method:'POST',body});curJob=r.job_id;const box=$(prog);box.hidden=false;
 box.innerHTML=`<div class="prow2"><span>${esc(label)}</span><progress max="1" value="0"></progress><button class="btn" type="button" data-cancel>Cancel</button></div>`;
 box.querySelector('[data-cancel]').onclick=()=>api(`/jobs/${r.job_id}/cancel`,{method:'POST'}).catch(()=>{});
 for(;;){const j=await api('/jobs/'+r.job_id);const p=box.querySelector('progress');if(p)p.value=j.progress;if(j.status!=='RUNNING'){box.hidden=true;return j}await sleep(500)}}

/* ---------------- renderers that differ from the simulator version ---------------- */
function curMode(){if(capturing)return['LIVE CAPTURE','live'];if(lastSrc&&Date.now()-lastSrc.t<60000)return[MODE_NAME[lastSrc.s]||lastSrc.s,lastSrc.s==='LIVE_CAPTURE'?'live':'syn'];return['IDLE: stored data',''] }
function renderTop(){const S=eng.st,k=$('sim').value,on=S.active[k]!==undefined,b=$('simgo');b.textContent=on?'Stop ('+Math.max(0,Math.ceil(S.active[k]-S.t))+' s)':'Simulate attack';b.classList.toggle('on',on);
 const n=S.stats.alerts-seenAlerts,bb=$('bb');bb.hidden=n<=0;bb.textContent=n>99?'99+':n;$('sdate').textContent=new Date().toLocaleString([],{month:'short',day:'numeric',year:'numeric',hour:'2-digit',minute:'2-digit'});
 const[m,c]=curMode(),mb=$('modebadge');mb.lastChild.textContent=m;mb.className='simbadge '+c;$('halt').hidden=!haltInfo;if(haltInfo)$('halttxt').textContent=haltInfo.reason+'. The packet was rejected and the capture stopped.'}
const GMODE={drop:'reject the packet from analysis and alert',block:'reject the packet and its source for 30 s of capture time',halt:'reject the packet and stop the capture',alert:'alert only; the packet is still analysed',off:'off'};
const GHINT={drop:'A packet that fails any check is rejected before it becomes a flow: it never reaches the models, and an alert is raised. NetSentinel observes traffic passively, so nothing is removed from the network.',
 block:'Same as reject, and every later packet from that source is rejected for 30 seconds of capture time without being inspected.',halt:'The first failing packet is rejected and the live capture stops until you resume it.',
 alert:'Failing packets raise an alert but still continue to the models. Use this to see what would be rejected.',off:'No checks run. Packets go straight to flow building. The packet lab below still works.'};
const chipFor=a=>/reject|drop|would/i.test(a)?'Rejected':/warn|alert/i.test(a)?'Warned':'Pass';
function renderLive(){const s=eng.st.stats;
 $('l-kpis').innerHTML=kpi('blue','layers','Total',fmtN(s.flows),'',1)+kpi('green','check','Normal',fmtN(s.Normal),'',1)+kpi('red','alert','Attack',fmtN(s.Attack),'',1)+kpi('amber','eye','Suspicious',fmtN(s.Suspicious),'',1);
 const rows=eng.st.flows.slice(-12).reverse();
 $('l-rows').innerHTML=rows.length?rows.map(f=>`<tr class="go" data-id="${f.id}"><td>${f.id}</td><td>${clk(f.t)}</td><td class="mono">${esc(f.src)}</td><td class="mono">${esc(f.dst)}:${f.port}</td><td>${esc(f.proto)}</td><td>${Math.round(f.bytes/Math.max(f.pkts,1))}</td><td>${statusChip(f)}</td><td>${srcTag(f.source)}</td></tr>`).join(''):'<tr><td colspan="8" class="hint" style="white-space:normal">No flows stored yet. Start a capture, upload a PCAP, or run the Attack Simulator.</td></tr>';
 $('l-gd').textContent='Packets rejected by Packet Guard are excluded from flows ('+fmtN(eng.st.guard.dropped)+' so far).';
 const on=capturing,txt=CAP.state==='RUNNING'?'Capturing on '+CAP.interface:CAP.state==='PAUSED'?'Paused':CAP.state==='UNAVAILABLE'?'Unavailable':CAP.state==='ERROR'?'Error':CAP.state==='HALTED'?'Halted by Packet Guard':'Stopped';
 $('cstat').className='stat'+(on?' on':'');$('cstat').lastChild.textContent=txt;$('cstart').innerHTML=svg('play',16)+'Start Capture';$('cstop').innerHTML=svg('stop',16)+'Stop Capture';$('cstart').setAttribute('aria-disabled',on);$('cstop').setAttribute('aria-disabled',!on);
 const err=CAP.error||(IFACES&&!IFACES.available?IFACES.error:'');$('cerr').hidden=!err;$('cerr').textContent=err||'';
 $('cstats').textContent=CAP.state==='RUNNING'||CAP.packets_seen?`Packets seen ${fmtN(CAP.packets_seen||0)} · dropped by full queue ${fmtN(CAP.dropped_queue_full||0)} · flows emitted ${fmtN(CAP.flows_emitted||0)} · queue ${CAP.queue_depth||0}`:''}
function initGuard(){loadLab().catch(e=>toast(e.message));$('g-mode').value=cfg.guard;$('g-ck').checked=cfg.checksums;$('g-hint').textContent=GHINT[cfg.guard];
 if(!gRules){gRules=true;$('g-rules').innerHTML=['Header','Payload','Tail'].map(p=>`<div><h3>${p}</h3><ul>${GUARD_RULES.filter(r=>r[1]===p).map(r=>`<li><span>${r[3]}</span><span>${r[2]==='drop'?'rejects':'warns'}</span></li>`).join('')}</ul></div>`).join('')}guardDetail(gSel)}

/* ---------------- prediction page ---------------- */
function renderPred(){const el=$('pres');if(!pred){el.innerHTML='<p class="hint">Run an analysis above to see a prediction.</p>';return}
 const f=pred.flow,r=f.r,thr=r.thr??eng.st.thr,st=f.status,label=st==='Attack'?f.guess:st==='Suspicious'?f.guess:'Normal Traffic';
 const top=(f.explanation||[]).filter(x=>x.z!=null).sort((a,b)=>Math.abs(b.z)-Math.abs(a.z)).slice(0,3),m=f.model||{},v=f.validation||{};
 const cp=Object.entries(r.classProbs||{}).sort((a,b)=>b[1]-a[1]).slice(0,3).map(([k,p])=>esc(k)+' '+Math.round(p*100)+'%').join(', ');
 el.innerHTML=`<div class="res">
  <div class="card"><div class="rbox ${st}">${st==='Normal'?shield(46):shieldX(46)}<div><small>Prediction Result · ${esc(f.decision)}</small><strong>${esc(label)}</strong><small>P(non-normal) ${(r.p*100).toFixed(1)}% · not a calibrated probability</small></div></div>
   <div class="stack"><div class="drow"><span>Signatures</span><span style="grid-column:2 / 4;${r.rule?'color:var(--crit)':'color:var(--muted)'}">${r.rule?esc(r.rule.text):(eng.st.rules?'No rule matched':'Rules switched off')}</span></div>
    ${drow('Model probability',r.p,thr,Math.round(r.p*100)+'%',r.p>=thr)}${drow('Isolation Forest',r.ifN||0,null,(r.ifN||0).toFixed(2),(r.ifN||0)>=.8)}${drow('Risk score',r.risk,null,r.risk.toFixed(2),r.risk>=.85)}
   </div>
   <p class="hint"><b>Why:</b> ${esc(f.reason)}</p>
   <p class="hint">Model: ${esc(m.family||'?')} (${esc(m.profile||'?')}), version ${esc(m.version||'?')}. The black tick is the alert threshold (${thr.toFixed(2)}). Risk score is severity-weighted class probability, a different quantity from the model probability. Class probabilities: ${cp||'n/a'}.</p>
   ${top.length?`<p class="hint">Most unusual versus normal training flows: ${top.map(t=>esc(t.feature)+' '+(t.z>=0?'+':'')+t.z.toFixed(1)+'σ').join(', ')}</p>`:''}
   <p class="hint">Payload validation: <b>${esc(v.validation_status||'n/a')}</b>${v.reason?' – '+esc(v.reason):''}${f.response?'<br>Response: <b>'+esc(f.response.action)+'</b> ('+esc(f.response.status)+(f.response.real_action_executed?', REAL':', no traffic affected')+')':''}${f.intel?'<br>Reputation: '+esc(f.intel.kind)+' – '+esc(f.intel.reason)+' ['+esc(f.intel.origin)+']':''}</p>
   <div class="polr"><button class="btn" id="pr-cmp" type="button">Compare all trained models</button></div><div id="pr-cmp-out"></div></div>
  <div class="card"><h2>Extracted Features</h2><div class="scroll"><table><thead><tr><th>Feature</th><th>Value</th></tr></thead><tbody>
   <tr><td>Source mode</td><td>${srcTag(f.source)} ${esc(MODE_NAME[f.source]||f.source)}</td></tr><tr><td>Protocol</td><td>${esc(f.proto)}</td></tr><tr><td>Source</td><td class="mono">${esc(f.src)}:${f.sport||''}</td></tr><tr><td>Destination</td><td class="mono">${esc(f.dst)}:${f.port}</td></tr>
   <tr><td>Packet Size (mean)</td><td>${Math.round(f.bytes/Math.max(f.pkts,1))} B</td></tr><tr><td>Packet Count</td><td>${fmtN(f.pkts)}</td></tr><tr><td>Total Bytes</td><td>${fmtB(f.bytes)}</td></tr><tr><td>Duration</td><td>${fmtD(f.dur)}</td></tr><tr><td>TCP Flags</td><td>${flagsText(f)}</td></tr></tbody></table></div>
   <p class="hint">${esc(pred.src)}${pred.n>1?'. Built from '+pred.n+' flows; the highest-scoring one is shown.':''}${f.synthetic?' <b>SYNTHETIC</b> flow, generated by the simulator'+(f.label?' (truth label: '+esc(f.label)+')':'')+'.':''}</p></div></div>`;
 $('pr-cmp').onclick=guardFn(async()=>{const e=await api('/events/'+f.id);const c=await api('/model/compare',{method:'POST',body:{features:e.detail.features}});
  $('pr-cmp-out').innerHTML=c.length?`<div class="scroll"><table><thead><tr><th>Model</th><th>P(non-normal)</th><th>Own threshold</th><th>Verdict</th><th>Test FPR / FNR</th></tr></thead><tbody>${c.map(x=>`<tr><td>${esc(x.family)}</td><td class="mono">${x.p_nonnormal.toFixed(3)}</td><td class="mono">${x.threshold.toFixed(2)}</td><td><span class="chip ${x.flagged?'Attack':'Normal'}">${x.flagged?'Flagged':'Normal'}</span></td><td class="mono">${(x.test_fpr*100).toFixed(1)}% / ${(x.test_fnr*100).toFixed(1)}%</td></tr>`).join('')}</tbody></table></div>`:'<p class="hint">No trained models.</p>'})}
const urlVerdict={BLOCKED_TARGET:['HIGH RISK','crit'],SUSPICIOUS_PATTERNS:['SUSPICIOUS','warn'],NO_PATTERNS_MATCHED:['NO INDICATORS DETECTED','ok'],INVALID_URL:['INVALID URL','muted']};
let pBusy=false;
$('pf').addEventListener('submit',guardFn(async e=>{e.preventDefault();if(pBusy)return;const pe=$('perr'),raw=$('purl').value.trim(),type=$('pscn').value;pBusy=true;setTimeout(()=>pBusy=false,400);
 if(!raw){pe.textContent='Enter a URL first, for example https://example.com';pe.hidden=false;$('pres').innerHTML='';toast(pe.textContent);return}
 const u=await api('/analyze-url',{method:'POST',body:{url:raw}});renderUrl(u);
 if(u.verdict==='INVALID_URL'){pe.textContent=u.explanation;pe.hidden=false;$('pres').innerHTML='';return}pe.hidden=true;
 const n={normal:1,dos:3,scan:14,brute:8,beacon:4,exfil:3}[type]||1,s=await api('/simulate',{method:'POST',body:{kind:KIND[type],n,note:'Scenario labelled with '+(u.host||raw)}});
 const best=(s.events||[]).map(normFlow).sort((a,b)=>b.r.fused-a.r.fused)[0];if(!best){toast('No scored flow was produced (model not trained?)');return}
 pred={flow:best,n,src:'Synthetic '+TRUTH[type==='normal'?'normal':type].toLowerCase()+' scenario labelled with '+(u.host||raw)+'. No request is sent to that site.'};renderPred()}));
function renderUrl(u){const[l,c]=urlVerdict[u.verdict]||[u.verdict,'muted'];const ua=$('uanal');
 ua.innerHTML=`<div class="xc"><h2>URL analysis: ${esc(u.host||u.input)}</h2><p><b style="color:var(--${c==='ok'?'ok':c==='warn'?'warn':c==='crit'?'crit':'muted'})">${l}</b> · ${esc(u.mode)} · server never fetched this URL</p><p class="xs">${esc(u.explanation)}</p>
 <ul class="xs">${(u.indicators||[]).map(w=>'<li>'+esc(w)+'</li>').join('')||'<li>No suspicious lexical features found</li>'}</ul><p class="xs">Static indicator score ${u.score}. External reputation: ${esc(u.reputation.status)} (${esc(u.reputation.note)}).${u.intel?' Local reputation list: '+esc(u.intel.kind)+' ['+esc(u.intel.origin)+'].':''}</p></div>`}

/* ---------------- PCAP upload ---------------- */
function renderUploadStatic(){$('ulive').innerHTML=svg('wifi',18)+'Start Live Capture';
 $('unote').innerHTML=svg('info',18)+'<span>Every uploaded packet is checked by Packet Guard (header, payload, tail) on the server; failing packets are rejected from analysis. The rest are grouped into 5-tuple flows, the model\'s features are extracted, and the active trained model scores each flow. Results depend on the model profile selected in Settings; benchmark-trained models may not transfer to your network.</span>';
 $('u-csum').checked=cfg.checksums;renderUploadRes()}
function guardBlock(u){const g=u.guard;if(!g||g.mode==='off')return'<p class="hint">Packet Guard was off for this upload, so packets were not inspected.</p>';
 const cs=['ip-checksum','tcp-checksum','udp-checksum','icmp-checksum'].reduce((a,k)=>a+(g.byRule[k]||0),0);
 const rows=g.log.slice(0,8).map((e,i)=>{const w=e.findings.find(x=>x.sev==='drop')||e.findings[0];return`<tr class="go" data-g="${i}"><td>${e.id}</td><td class="mono">${esc(e.src)}</td><td class="mono">${esc(e.dst)}:${e.port}</td><td><span class="chip ${e.part}">${e.part}</span></td><td>${esc(w.name)}</td><td><span class="chip ${chipFor(e.action)}">${esc(e.action)}</span></td></tr>`}).join('');
 return`<div class="ch"><h2>Packet Guard</h2><span class="hint">${fmtN(g.inspected)} packets inspected: ${fmtN(g.dropped)} rejected, ${fmtN(g.flagged)} flagged but kept. Header ${g.byPart.Header}, payload ${g.byPart.Payload}, tail ${g.byPart.Tail}.</span></div>
 ${rows?`<div class="scroll"><table><thead><tr><th>Packet</th><th>Source</th><th>Destination</th><th>Failed</th><th>Reason</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table></div><p class="hint">Rejected packets are left out of the flows below. Select one to see it split into header, payload and tail.${g.log.length>8?' Showing the first 8 of '+g.log.length+' kept in the log.':''}</p>`:'<p class="hint">Every packet passed all checks.</p>'}
 ${cs>g.inspected*.25?'<div class="note"><span>Many packets fail only the checksum checks. Captures taken on the sending machine often look like this because the network card fills in checksums after the capture point. Turn off Verify checksums and upload the file again.</span></div>':''}`}
function renderUploadRes(){const el=$('ures');if(!upl){el.hidden=true;return}el.hidden=false;
 const u=upl,ps=u.stats,top=u.flows.slice(0,8),d=u.decisions;
 el.innerHTML=`<div class="ch"><h2>Analysis: ${esc(u.name)}</h2><span class="hint">${esc(u.label)} · ${fmtB(u.size||0)} · ${fmtN(ps.packets_read)} packets read → ${fmtN(u.total)} flows${u.skipped?', '+fmtN(u.skipped)+' packets skipped (non-IP, unsupported link type or malformed)':''}</span></div>
 <div class="kpis">${kpi('blue','layers','Flows',fmtN(u.total),fmtD(u.duration)+' of traffic',1)+kpi('green','check','Normal',fmtN(u.nor),pct(u.nor,u.total),1)+kpi('amber','eye','Suspicious',fmtN(u.sus),pct(u.sus,u.total),1)+kpi('red','alert','Attack',fmtN(u.att),pct(u.att,u.total),1)}</div>
 <p class="hint">Format ${esc(ps.format||'?')}${ps.byte_order?', '+ps.byte_order+'-endian':''}${ps.ts_precision?', '+ps.ts_precision+' timestamps':''} · malformed ${fmtN(ps.malformed)} · non-IP ${fmtN(ps.non_ip)} · fragments ${fmtN(ps.fragments)} · truncated file: ${ps.truncated_file?'<b>yes</b>':'no'} · model: ${esc(u.model)} · decisions ${esc(Object.entries(d).map(([k,v])=>k+' '+v).join(', ')||'none')}</p>
 ${ps.errors&&ps.errors.length?'<div class="note"><span>Parser notes: '+ps.errors.slice(0,3).map(esc).join(' | ')+'</span></div>':''}
 ${guardBlock(u)}<h2>Highest-scoring flows</h2>${top.length?`<div class="scroll"><table><thead><tr><th>Source</th><th>Destination</th><th>Proto</th><th>Packets</th><th>Score</th><th>Verdict</th></tr></thead><tbody>${top.map((f,i)=>`<tr class="go" data-i="${i}"><td class="mono">${esc(f.src)}</td><td class="mono">${esc(f.dst)}:${f.port}</td><td>${esc(f.proto)}</td><td>${fmtN(f.pkts)}</td><td class="mono">${f.r.fused.toFixed(2)}</td><td><span class="chip ${f.status}">${f.status==='Attack'?esc(f.guess):f.status}</span></td></tr>`).join('')}</tbody></table></div>
 <p class="hint">Top ${top.length} flows by score. Select one to open it in Predictions.</p>`:'<p class="hint">No flows were scored'+(u.model!=='READY'?' because the model is not trained.':'.')+'</p>'}`;el._top=top}
$('ures').addEventListener('click',e=>{const tr=e.target.closest('tr');if(!tr||!upl)return;if(tr.dataset.g!==undefined){const x=upl.guard.log[+tr.dataset.g];if(x)openGuard(x);return}if(tr.dataset.i===undefined)return;const f=upl.flows[+tr.dataset.i];if(f)openPred(f,1,'Flow from '+upl.name)});
function mapPcap(res){const g=res.guard;g.dropped=g.rejected;g.log=g.log.map(normGuardEntry);const ps=res.parse_stats;
 return{name:res.name,label:res.label,size:res.size,stats:ps,flows:res.flows.map(normFlow),total:res.flows_total,packets:ps.packets_read,skipped:ps.non_ip+ps.unsupported_linktype+ps.malformed,duration:res.duration,nor:res.counts.Normal,sus:res.counts.Suspicious,att:res.counts.Attack,guard:g,decisions:res.decisions,model:res.model}}
async function pcapJob(start){upl=null;renderUploadRes();uerr('');try{const j=await start();if(j.status==='COMPLETE'||j.status==='CANCELLED'){upl=mapPcap(j.result);renderUploadRes();toast((j.status==='CANCELLED'?'Cancelled. Partial: ':'Analyzed ')+fmtN(upl.total)+' flows'+(upl.guard.dropped?'. Packet Guard rejected '+fmtN(upl.guard.dropped)+' packets':''));refreshSummary().catch(()=>{})}else uerr(j.error||'Analysis failed')}catch(e){uerr(e.message)}}
async function handleFile(file){if(!file)return;uerr('');if(!/\.(pcap|pcapng|cap)$/i.test(file.name)){uerr('Unsupported file type. Use a .pcap, .pcapng or .cap file.');return}
 if(file.size===0){uerr('That file is empty.');return}if(file.size>50*1024*1024){uerr('That file is over the 50 MB limit. Trim it to a shorter capture first.');return}
 await pcapJob(()=>{const fd=new FormData();fd.append('file',file);return runJob('/upload/pcap',fd,'Analyzing '+file.name,'uprog')})}
$('sample').addEventListener('click',()=>pcapJob(()=>runJob('/sample/pcap',undefined,'Analyzing generated sample capture','uprog')));

/* ---------------- settings page (real model state) ---------------- */
const p1=x=>x==null?'n/a':(x*100).toFixed(1)+'%';
async function renderSettings(){const el=$('pg-settings');el.innerHTML='<div class="card"><p class="hint">Loading…</p></div>';
 let s,m,ds;try{[s,m,ds]=await Promise.all([api('/settings'),api('/model/info'),api('/datasets/info')]);syncSettings(s);MODEL=m}catch(e){el.innerHTML='<div class="card"><p class="hint">'+esc(e.message)+'</p></div>';return}
 const ready=m.status==='READY',mt=ready?m.metrics:null,b=ready?mt.binary_at_threshold:null,pc=ready?mt.per_class:null;
 const prof=s.profiles.map(p=>`<option value="${p.profile}"${p.profile===s.profile?' selected':''}${p.status!=='READY'?' disabled':''}>${p.profile} (${p.status==='READY'?esc(p.algorithm):'MODEL NOT TRAINED'})</option>`).join('');
 const dsr=Object.entries(ds).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${esc(v.status)}</td><td class="mono">${esc((v.files_found||[]).join(', ')||'none in datasets/')}</td><td><a href="${esc(v.official_url)}" target="_blank" rel="noopener noreferrer">official page</a></td></tr>`).join('');
 el.innerHTML=`<div class="two">
  <div class="card"><h2>Model Configuration</h2><div class="frm">
   <label for="s-prof">Model profile</label><select id="s-prof">${prof}</select>
   <label for="s-algo">Algorithm</label><select id="s-algo">${(s.families||[]).map(f=>`<option${f===s.family?' selected':''}>${esc(f)}</option>`).join('')||'<option>MODEL NOT TRAINED</option>'}</select>
   <label for="s-thr">Alert threshold</label><div class="rg"><input id="s-thr" type="range" min="0.05" max="0.95" step="0.01" value="${s.threshold??0.5}" style="accent-color:var(--brand)"><output id="s-thrv" class="mono">${s.threshold!=null?s.threshold.toFixed(2):'n/a'}</output></div>
   <label for="s-rules">Signature rules</label><select id="s-rules"><option value="1"${s.rules_enabled?' selected':''}>On</option><option value="0"${s.rules_enabled?'':' selected'}>Off</option></select>
   <label for="s-resp">Response mode</label><select id="s-resp">${['MONITOR_ONLY','ALERT_ONLY','SIMULATED_QUARANTINE','AUTHORIZED_ENFORCEMENT'].map(r=>`<option${r===s.response_mode?' selected':''}>${r}</option>`).join('')}</select></div>
   <div class="polr"><button class="btn primary" id="s-save" type="button">Save Changes</button><button class="btn" id="s-reset" type="button">Use calibrated threshold${s.calibrated_threshold!=null?' ('+s.calibrated_threshold.toFixed(2)+')':''}</button></div>
   <p class="hint">Applies immediately. Threshold is on P(non-normal); the calibrated value was chosen on validation data to meet the target false-positive rate. Real enforcement stays off: ${s.enforcement_enabled?'<b>enabled in server config</b> (needs a registered enforcer)':'disabled in server config'}.</p></div>
  <div class="card"><h2>Train a model</h2><div class="frm">
   <label for="t-prof">Profile</label><select id="t-prof"><option>synthetic</option><option>cicids2017</option><option>unsw-nb15</option><option>custom</option></select>
   <label for="t-ds">Dataset (file or folder in datasets/)</label><input id="t-ds" type="text" value="synthetic" spellcheck="false">
   <label for="t-fpr">Target false-positive rate</label><input id="t-fpr" type="number" min="0.001" max="0.5" step="0.005" value="0.02">
   <label for="t-ts">Test size</label><input id="t-ts" type="number" min="0.1" max="0.5" step="0.05" value="0.2">
   <label for="t-seed">Random state</label><input id="t-seed" type="number" min="0" step="1" value="42">
   <label for="t-rows">Max rows (benchmarks)</label><input id="t-rows" type="number" min="1000" step="10000" value="300000">
   <label for="t-smote">SMOTE (train split only)</label><select id="t-smote"><option value="0">Off</option><option value="1">On</option></select></div>
   <button class="btn primary" id="t-go" type="button">Train and evaluate</button><div id="tprog" hidden></div>
   <p class="hint">Compares RandomForest, ExtraTrees, HistGradientBoosting and LogisticRegression on the same split, tunes a small grid on validation data, calibrates the threshold, and reports held-out test metrics. Benchmark profiles need the CSV files you downloaded (see datasets/README.md).</p></div></div>
  <div class="card"><h2>Datasets</h2><div class="scroll"><table><thead><tr><th>Adapter</th><th>Status</th><th>Files</th><th>Source</th></tr></thead><tbody>${dsr}</tbody></table></div>
   <p class="hint">Datasets are never bundled. ${ready?'Active model trained on: <b>'+esc((m.data_origin||[]).join(', '))+'</b>, '+fmtN(m.split_sizes.train)+' train / '+fmtN(m.split_sizes.val)+' validation / '+fmtN(m.split_sizes.test)+' test rows. '+esc(m.limitations||''):'No model is trained for this profile.'}</p></div>
  ${ready?`<div class="card"><h2>Model evaluation on the held-out test split</h2><p class="hint">${esc(m.active_family)} · version ${esc(m.model_version)} · threshold ${m.active_threshold.toFixed(2)} · ${fmtN(mt.test_rows)} test rows (never used for selection). Probabilities are not calibrated.</p>
   <div class="met"><div><span>Accuracy</span><strong>${p1(pc.accuracy)}</strong></div><div><span>Macro precision</span><strong>${p1(pc['macro avg'].precision)}</strong></div><div><span>Macro recall</span><strong>${p1(pc['macro avg'].recall)}</strong></div><div><span>Macro F1</span><strong>${p1(pc['macro avg']['f1-score'])}</strong></div></div>
   <div class="met"><div><span>False-positive rate</span><strong>${p1(b.false_positive_rate)}</strong></div><div><span>False-negative rate</span><strong>${p1(b.false_negative_rate)}</strong></div><div><span>ROC-AUC</span><strong>${mt.roc_auc_nonnormal!=null?mt.roc_auc_nonnormal.toFixed(4):'n/a'}</strong></div><div><span>PR-AUC</span><strong>${mt.pr_auc_nonnormal!=null?mt.pr_auc_nonnormal.toFixed(4):'n/a'}</strong></div></div>
   <h3>Per class</h3><div class="scroll"><table><thead><tr><th>Class</th><th>Precision</th><th>Recall</th><th>F1</th><th>Support</th></tr></thead><tbody>${mt.labels.filter(l=>pc[l]).map(l=>`<tr><td>${esc(l)}</td><td>${p1(pc[l].precision)}</td><td>${p1(pc[l].recall)}</td><td>${p1(pc[l]['f1-score'])}</td><td>${pc[l].support}</td></tr>`).join('')}<tr><td><b>weighted avg</b></td><td>${p1(pc['weighted avg'].precision)}</td><td>${p1(pc['weighted avg'].recall)}</td><td>${p1(pc['weighted avg']['f1-score'])}</td><td>${pc['weighted avg'].support}</td></tr></tbody></table></div>
   <h3>Confusion matrix (rows = true, columns = predicted)</h3><div class="scroll"><table><thead><tr><th></th>${mt.labels.map(l=>`<th>${esc(l)}</th>`).join('')}</tr></thead><tbody>${mt.labels.map((l,i)=>`<tr><td><b>${esc(l)}</b></td>${mt.confusion_matrix[i].map(v=>`<td>${fmtN(v)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>
   <h3>Threshold comparison (test split)</h3><div class="scroll"><table><thead><tr><th>Threshold</th><th>False-positive rate</th><th>False-negative rate</th></tr></thead><tbody>${mt.threshold_comparison.map(t=>`<tr><td>${t.threshold}</td><td>${p1(t.fpr)}</td><td>${p1(t.fnr)}</td></tr>`).join('')}</tbody></table></div>
   <h3>Candidate comparison (validation split)</h3><div class="scroll"><table><thead><tr><th>Model</th><th>Macro-F1</th><th>FPR</th><th>FNR</th><th>Threshold</th><th>Fit (s)</th></tr></thead><tbody>${m.candidates.map(c=>`<tr><td>${esc(c.model)} #${c.variant}</td><td>${p1(c.val_macro_f1)}</td><td>${p1(c.val_fpr_at_threshold)}</td><td>${p1(c.val_fnr_at_threshold)}</td><td>${c.threshold}</td><td>${c.fit_seconds}</td></tr>`).join('')}</tbody></table></div>
   <p class="hint">Isolation Forest (unsupervised, normal-only training) ROC-AUC: ${mt.isolation_forest_roc_auc_nonnormal!=null?mt.isolation_forest_roc_auc_nonnormal.toFixed(4):'n/a'}. SMOTE: ${esc(m.smote)}.</p></div>`:'<div class="card"><h2>Model evaluation</h2><p><b>MODEL NOT TRAINED</b> for this profile. Use “Train and evaluate”.</p></div>'}`;
 $('s-thr').addEventListener('input',e=>{$('s-thrv').textContent=(+e.target.value).toFixed(2)});
 $('s-save').onclick=guardFn(async()=>{const next=$('s-prof').value;if(next!==s.profile)await api('/model/profile',{method:'POST',body:{profile:next}});
  await pushSettings({threshold:s.threshold!=null||ready?+$('s-thr').value:null,rules_enabled:$('s-rules').value==='1',response_mode:$('s-resp').value,family:ready&&$('s-algo').value!=='MODEL NOT TRAINED'?$('s-algo').value:null});toast('Settings saved');renderSettings()});
 $('s-reset').onclick=guardFn(async()=>{await pushSettings({reset_threshold:true});toast('Using the calibrated threshold');renderSettings()});
 $('t-prof').onchange=e=>{$('t-ds').value=e.target.value==='synthetic'?'synthetic':e.target.value==='cicids2017'?'cicids2017/':e.target.value==='unsw-nb15'?'unsw-nb15/':''};
 $('t-go').onclick=guardFn(async()=>{$('t-go').disabled=true;try{const j=await runJob('/model/train',{profile:$('t-prof').value,dataset:$('t-ds').value.trim(),target_fpr:+$('t-fpr').value,test_size:+$('t-ts').value,seed:Math.round(+$('t-seed').value),max_rows:Math.round(+$('t-rows').value),smote:$('t-smote').value==='1'},'Training '+$('t-prof').value,'tprog');
   if(j.status==='COMPLETE'){toast('Trained '+j.result.algorithm+' (held-out FPR '+p1(j.result.binary_at_threshold.false_positive_rate)+')');await loadBootstrap();renderSettings()}else toast(j.error||'Training failed')}finally{$('t-go').disabled=false}})}
async function saveSettings(){}
function uerr(m){const e=$('uerr');if(e){e.textContent=m||'';e.hidden=!m}if(m)toast(m)}
