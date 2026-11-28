'use strict';
const pages=[['Dashboard','◈'],['RADIUS-clients','▣'],['VLANs','▤'],['Certificaten','◇'],['EAP-profielen','◎'],['Active Directory','⌘'],['Lokale gebruikers','♙'],['Netwerkbeleid','☷'],['Live logging','↗'],['Configuratie','≡'],['Instellingen','⚙']];
let state=null,page='Dashboard';
const $=id=>document.getElementById(id);
const esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function message(text,error=false){$('message').textContent=text;$('message').className=error?'error':'';$('message').hidden=false;}
async function api(url,method='GET',body,signal){const headers={};if(method!=='GET'){headers['X-CSRF-Token']=state.csrf;headers['Content-Type']='application/json';}const r=await fetch(url,{method,headers,body:body===undefined?undefined:JSON.stringify(body),cache:'no-store',signal});let d;try{d=await r.json()}catch{throw Error('Serverantwoord niet beschikbaar.')}if(!r.ok)throw Error(typeof d.detail==='string'?d.detail:'Ongeldige invoer.');return d;}
async function refresh(){state=await api('/api/state');render();}
function render(){ $('title').textContent=page; $('nav').replaceChildren();for(const [p,icon] of pages){const b=document.createElement('button');b.textContent=icon+'  '+p;b.className=p===page?'active':'';b.onclick=()=>{page=p;$('message').hidden=true;render()};$('nav').append(b);}const root=$('content');if(!state)return;
if(page==='Dashboard'){root.innerHTML=`<div class="grid"><div class="card"><span class="muted">RADIUS-service</span><span id="radius-health-value" class="metric radius-health" role="status">Status ophalen…</span><span id="radius-health-detail" class="muted">Geïsoleerde testservice</span></div>${[['AD-integratie',state.ad_status==='draft'?'Concept':'Niet ingesteld'],['RADIUS-clients',state.clients.length],['VLANs',state.vlans.length],['Lokale gebruikers',state.users.length]].map(([k,v])=>`<div class="card"><span class="muted">${k}</span><span class="metric">${esc(v)}</span><span class="muted">Conceptomgeving</span></div>`).join('')}</div><div class="card"><h2>Configuratiestatus</h2><p>Beheer clients, VLANs en lokale gebruikers. De geïsoleerde RADIUS-testservice gebruikt uitsluitend expliciet geactiveerde versies. Bekijk de actieve versie bij Configuratie.</p></div>`;paintRadiusHealth(state.radius_health);pollRadiusHealth();return;}
if(page==='RADIUS-clients'||page==='VLANs'){const client=page==='RADIUS-clients',items=client?state.clients:state.vlans;root.innerHTML=`<div class="card"><div class="toolbar"><div><h2>${page}</h2><span class="muted">${items.length} conceptrecords</span></div><button id="add">+ Toevoegen</button></div><div class="tablewrap"><table><thead><tr>${(client?['Naam','IP / CIDR','Secret','Acties']:['VLAN ID','Naam','Omschrijving','Acties']).map(v=>`<th>${v}</th>`).join('')}</tr></thead><tbody>${items.map(r=>`<tr>${(client?[r.name,r.address,'••••••••']:[r.id,r.name,r.description]).map(v=>`<td>${esc(v)}</td>`).join('')}<td><button class="small secondary" data-edit="${r.id}">Bewerken</button><button class="small danger" data-delete="${r.id}">Verwijder</button></td></tr>`).join('')}</tbody></table></div>${items.length?'':'<p>Nog geen records. Voeg er een toe om te beginnen.</p>'}</div>`;$('add').onclick=()=>edit(client);root.querySelectorAll('[data-edit]').forEach(b=>b.onclick=()=>edit(client,items.find(r=>r.id===Number(b.dataset.edit))));root.querySelectorAll('[data-delete]').forEach(b=>b.onclick=async()=>{if(!confirm('Dit conceptrecord verwijderen?'))return;try{await api('/api/'+(client?'clients':'vlans')+'/'+b.dataset.delete,'DELETE');await refresh();message('Record verwijderd.')}catch(e){message(e.message,true)}});return;}
if(page==='Certificaten'){renderCertificates(root);return;}
if(page==='EAP-profielen'){renderEap(root);return;}
if(page==='Active Directory'){renderAD(root);return;}
if(page==='Netwerkbeleid'){renderPolicies(root);return;}
if(page==='Lokale gebruikers'){renderUsers(root);return;}
if(page==='Configuratie'){renderConfig(root);return;}
const descriptions={'Certificaten':'Importeren, ketens, sleutelbeheer en CSR-generatie.','EAP-profielen':'EAP-TLS en PEAP-MSCHAPv2, later eventueel EAP-TTLS.','Active Directory':'Optionele domeinkoppeling en groepsselectie.','Lokale gebruikers':'Lokale accounts onafhankelijk van AD.','Netwerkbeleid':'Geordende allow/deny-regels en VLAN-toewijzing.','Live logging':'Authenticatieresultaten en foutdiagnose.','Instellingen':'HTTPS, beheeraccounts en back-ups.'};root.innerHTML=`<div class="card"><h2>${page}</h2><p>${esc(descriptions[page])}</p><span class="tag">GEPLAND · nog niet geïmplementeerd</span></div>`;
}

let adRequest=0;
async function renderAD(root){
  const token=++adRequest;
  root.innerHTML=`<div class="card"><h2>Active Directory</h2><p>Optionele domeinkoppeling voor PEAP-MSCHAPv2. Lokale PAP-gebruikers en EAP-TLS blijven onafhankelijk werken.</p><span class="tag">CONCEPT · NIET GEKOPPELD</span></div><div class="card" id="ad-settings-panel">Domeininstellingen ophalen…</div><div class="card"><h2>Verbindingsstatus</h2><p>DNS / Kerberos / Winbind / domeinlidmaatschap: nog niet getest. Er worden geen domeinreferenties of wachtwoorden gevraagd of opgeslagen.</p><p>Opslaan wijzigt geen DNS-instellingen, RADIUS-configuratie of domeinobjecten.</p></div>`;
  try{
    const data=await api('/api/ad-settings');
    if(page!=='Active Directory'||token!==adRequest)return;
    const d=data.draft||{};
    const target=$('ad-settings-panel');
    target.innerHTML=`<h2>Domeininstellingen</h2><p class="muted">${data.configured?'Concept opgeslagen · niet gekoppeld':'Nog niet ingesteld'}</p><form id="ad-form"><label for="ad-domain">DNS-domein (FQDN)</label><input id="ad-domain" name="domain" maxlength="253" required placeholder="ad.example.test" value="${esc(d.domain)}"><label for="ad-netbios">NetBIOS-domeinnaam</label><input id="ad-netbios" name="netbios" maxlength="15" required placeholder="EXAMPLE" value="${esc(d.netbios)}"><label for="ad-computer">Computernaam (machineaccount)</label><input id="ad-computer" name="computer" maxlength="15" required placeholder="RADIUS-LAB" value="${esc(d.computer)}"><label for="ad-realm">Kerberos-realm (afgeleid)</label><input id="ad-realm" readonly value="${esc(d.realm)}"><label for="ad-dns">AD DNS-servers (optioneel; maximaal 3 IP-adressen, gescheiden door komma's)</label><input id="ad-dns" name="dns" maxlength="140" placeholder="192.0.2.10, 192.0.2.11" value="${esc((d.dns_servers||[]).join(', '))}"><label for="ad-dc">Voorkeurs-domain-controller (optioneel FQDN)</label><input id="ad-dc" name="preferred_dc" maxlength="253" placeholder="dc01.ad.example.test" value="${esc(d.preferred_dc)}"><div class="actions"><button type="submit" id="ad-save">Concept opslaan</button>${data.configured?'<button type="button" class="danger" id="ad-remove">Concept verwijderen</button>':''}</div></form>`;
    $('ad-domain').oninput=()=>$('ad-realm').value=$('ad-domain').value.trim().replace(/\.$/,'').toUpperCase();
    $('ad-form').onsubmit=async e=>{
      e.preventDefault();
      const f=Object.fromEntries(new FormData(e.target));
      const button=$('ad-save');button.disabled=true;
      try{
        await api('/api/ad-settings','PUT',{domain:f.domain,netbios:f.netbios,computer:f.computer,dns_servers:f.dns.split(',').map(x=>x.trim()).filter(Boolean),preferred_dc:f.preferred_dc});
        if(page==='Active Directory'&&token===adRequest){await refresh();message('AD-concept opgeslagen. Nog niet gekoppeld.')}
      }catch(err){if(page==='Active Directory'&&token===adRequest)message(err.message,true)}
      finally{button.disabled=false}
    };
    if($('ad-remove'))$('ad-remove').onclick=async()=>{
      if(!confirm('Alleen de opgeslagen domeininstellingen verwijderen? Er is nog geen domeinlidmaatschap.'))return;
      try{await api('/api/ad-settings','DELETE');if(page==='Active Directory'&&token===adRequest){await refresh();message('AD-concept verwijderd.')}}
      catch(err){if(page==='Active Directory'&&token===adRequest)message(err.message,true)}
    };
  }catch(e){if(page==='Active Directory'&&token===adRequest)$('ad-settings-panel').textContent=e.message}
}

function edit(client,record){$('modal-title').textContent=(record?'Bewerken':'Toevoegen')+' · '+(client?'RADIUS-client':'VLAN');const fields=client?[['name','Naam',record?.name,'text',true],['address','IP / CIDR',record?.address,'text',true],['secret',record?'Nieuw shared secret (leeg = behouden)':'Shared secret (leeg = genereren)','','password',false]]:[['id','VLAN ID',record?.id,'number',true],['name','Naam',record?.name,'text',true],['description','Omschrijving',record?.description,'text',false]];$('fields').innerHTML=fields.map(([n,l,v,t,req])=>`<label for="f-${n}">${esc(l)}</label><input id="f-${n}" name="${n}" type="${t}" value="${esc(v)}" ${req?'required':''} ${t==='number'?'min="1" max="4094"':''} autocomplete="off">`).join('');$('editor').onsubmit=async e=>{e.preventDefault();const body=Object.fromEntries(new FormData(e.target));if(!client)body.id=Number(body.id);try{const result=await api('/api/'+(client?'clients':'vlans')+(record?'/'+record.id:''),record?'PUT':'POST',body);$('modal').close();await refresh();if(result.secret){message('Record opgeslagen. Gegenereerd shared secret (eenmalig zichtbaar; kopieer veilig): '+result.secret);}else{message('Concept opgeslagen.');}}catch(e){$('modal').close();message(e.message,true)}};$('modal').showModal();}
$('cancel').onclick=()=>$('modal').close();refresh().catch(e=>message(e.message,true));

function renderUsers(root){
  root.innerHTML=`<div class="card"><div class="toolbar"><div><h2>Lokale gebruikers</h2><span class="muted">${state.users.length} conceptrecords · PAP</span></div><button id="add-user">+ Toevoegen</button></div><p>Accounts voor lokale RADIUS-authenticatie, geen beheeraccounts. Wachtwoorden kunnen uitsluitend worden vervangen.</p><div class="tablewrap"><table><thead><tr><th>Gebruikersnaam</th><th>Status</th><th>Wachtwoord</th><th>Acties</th></tr></thead><tbody>${state.users.map(u=>`<tr><td>${esc(u.username)}</td><td>${u.enabled?'Ingeschakeld':'Uitgeschakeld'}</td><td>••••••••</td><td><button class="small secondary" data-user-edit="${u.id}">Bewerken</button><button class="small danger" data-user-delete="${u.id}">Verwijder</button></td></tr>`).join('')}</tbody></table></div>${state.users.length?'':'<p>Nog geen lokale gebruikers.</p>'}</div>`;
  $('add-user').onclick=()=>editUser();
  root.querySelectorAll('[data-user-edit]').forEach(b=>b.onclick=()=>editUser(state.users.find(u=>u.id===Number(b.dataset.userEdit))));
  root.querySelectorAll('[data-user-delete]').forEach(b=>b.onclick=async()=>{if(!confirm('Lokale gebruiker uit concept verwijderen?'))return;try{await api('/api/users/'+b.dataset.userDelete,'DELETE');await refresh();message('Gebruiker verwijderd.')}catch(e){message(e.message,true)}});
}
function editUser(record){
  $('modal-title').textContent=record?'Lokale gebruiker bewerken':'Lokale gebruiker toevoegen';
  $('fields').innerHTML=`<label for="username">Gebruikersnaam</label><input id="username" name="username" value="${esc(record?.username)}" maxlength="64" required autocomplete="off"><label for="password">${record?'Nieuw wachtwoord (leeg = behouden)':'Wachtwoord (minimaal 12 bytes)'}</label><input id="password" name="password" type="password" ${record?'':'required'} autocomplete="new-password"><label for="enabled">Ingeschakeld (PAP)</label><input id="enabled" name="enabled" type="checkbox" ${!record||record.enabled?'checked':''}>`;
  $('editor').onsubmit=async e=>{e.preventDefault();const body={username:$('username').value,password:$('password').value,enabled:$('enabled').checked};try{await api('/api/users'+(record?'/'+record.id:''),record?'PUT':'POST',body);$('password').value='';$('modal').close();await refresh();message('Lokale gebruiker opgeslagen als concept.')}catch(e){$('password').value='';$('modal').close();message(e.message,true)}};
  $('modal').showModal();
}

const healthLabels={healthy:['Online (test)','ok'],unhealthy:['Test mislukt','bad'],starting:['Starten','pending'],stale:['Geen recente status','pending'],not_connected:['Niet aangesloten','pending'],unknown:['Status onbekend','pending']};
function paintRadiusHealth(health){
  const value=$('radius-health-value'),detail=$('radius-health-detail');
  if(!value||!detail)return;
  const [label,style]=healthLabels[health?.status]||healthLabels.unknown;
  value.textContent=label;
  value.className='metric radius-health health-'+style;
  detail.textContent=health?.checked_at?'Laatste melding: '+new Date(health.checked_at*1000).toLocaleTimeString():'Geïsoleerde testservice';
}
let healthPending=false;
async function pollRadiusHealth(){
  if(!state||page!=='Dashboard'||healthPending)return;
  healthPending=true;
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),5000);
  try{
    const response=await fetch('/api/radius-status',{cache:'no-store',signal:controller.signal});
    if(!response.ok)throw Error('Status niet beschikbaar');
    state.radius_health=await response.json();
  }catch{state.radius_health={status:'unknown',checked_at:null};}
  finally{clearTimeout(timer);healthPending=false;paintRadiusHealth(state.radius_health);}
}
setInterval(pollRadiusHealth,15000);

let configRequest=0;
function renderConfig(root){
  const requestId=++configRequest;
  root.innerHTML=`<div class="card"><div class="toolbar"><div><h2>Kandidaatconfiguratie</h2><span class="muted">Stap 3 van 3 · gecontroleerd activeren</span></div><button id="generate-version">Kandidaat genereren</button></div><p>Maak een vaste versie van clients en lokale gebruikers, optioneel met één EAP-TLS-profiel en bijbehorende netwerkregels. Een EAP-kandidaat wordt versleuteld opgeslagen, gevalideerd en pas na expliciete bevestiging geactiveerd.</p><label for="candidate-profile">Configuratietype / EAP-profiel</label><select id="candidate-profile"><option value="">Alleen PAP (bestaande werking)</option></select><p class="muted" id="candidate-profile-status">EAP-profielen ophalen…</p><span class="tag">GEÏSOLEERDE TESTOMGEVING</span></div><div class="card"><h2>Configuratiehistorie</h2><p id="active-config" class="muted">Actieve versie ophalen…</p><div id="version-list" class="muted">Versies ophalen…</div></div><div id="version-detail"></div><div class="card"><h2>Huidig concept · clients.conf</h2><pre>${esc(state.preview)}</pre></div><div class="card"><h2>Huidig concept · files / authorize</h2><pre>${esc(state.users_preview)}</pre></div><div class="card"><h2>Geavanceerde editor</h2><p>Gepland: afzonderlijke custom blocks, validatie en rollback.</p></div>`;
  loadCandidateProfiles(requestId);
  $('generate-version').onclick=async()=>{
    const button=$('generate-version');button.disabled=true;
    try{
      const selection=$('candidate-profile').value;
      const data=await api('/api/config/versions','POST',selection?{profile_id:Number(selection)}:{});
      if(page!=='Configuratie'||requestId!==configRequest)return;
      message(data.created?'Kandidaatversie '+data.version.id+' opgeslagen.':'Geen wijzigingen: bestaande kandidaatversie '+data.version.id+'.');
      await loadVersions(requestId);
      if(page==='Configuratie'&&requestId===configRequest)showVersion(data.version);
    }catch(e){if(page==='Configuratie'&&requestId===configRequest)message(e.message,true)}
    finally{button.disabled=false;}
  };
  loadVersions(requestId);
}
async function loadCandidateProfiles(requestId){
  try{
    const data=await api('/api/eap-profiles');
    if(page!=='Configuratie'||requestId!==configRequest)return;
    const select=$('candidate-profile');
    for(const p of data.profiles){
      const option=document.createElement('option');
      option.value=String(p.id);option.textContent='PAP + EAP-TLS · '+p.name;
      option.disabled=!p.references_eligible;select.append(option);
    }
    $('candidate-profile-status').textContent=data.profiles.length?'Kies expliciet een profiel voor een EAP-kandidaat.':'Nog geen EAP-profielen.';
  }catch(e){if(page==='Configuratie'&&requestId===configRequest)$('candidate-profile-status').textContent=e.message}
}
async function loadVersions(requestId){
  try{
    const data=await api('/api/config/versions');
    if(page!=='Configuratie'||requestId!==configRequest||!$('version-list'))return;
    loadActive(requestId);
    const target=$('version-list');
    target.innerHTML=data.versions.length?`<div class="tablewrap"><table><thead><tr><th>Versie</th><th>Type</th><th>Aangemaakt</th><th>Clients</th><th>Gebruikers</th><th>Status</th><th></th></tr></thead><tbody>${data.versions.map(v=>`<tr><td>v${v.id}</td><td>${v.mode==='eap_tls'?'PAP + EAP-TLS':'PAP'}</td><td>${esc(new Date(v.created_at).toLocaleString())}</td><td>${v.clients}</td><td>${v.users}</td><td>${esc(validationLabel(v.status))}</td><td><button class="small secondary" data-version="${v.id}">Bekijken</button></td></tr>`).join('')}</tbody></table></div>`:'Nog geen kandidaatversies.';
    target.querySelectorAll('[data-version]').forEach(b=>b.onclick=async()=>{
      try{const version=await api('/api/config/versions/'+b.dataset.version);if(page==='Configuratie'&&requestId===configRequest)showVersion(version)}
      catch(e){if(page==='Configuratie'&&requestId===configRequest)message(e.message,true)}
    });
  }catch(e){if(page==='Configuratie'&&requestId===configRequest&&$('version-list'))$('version-list').textContent=e.message}
}
function showVersion(v){
  const target=$('version-detail');if(!target)return;
  target.innerHTML=`<div class="card"><div class="toolbar"><h2>Versie ${v.id} · wijzigingen</h2><button id="validate-version">Configuratie valideren</button></div><p><strong>${esc(validationLabel(v.status))}</strong>${v.checked_at?" · "+esc(new Date(v.checked_at).toLocaleString())+" · FreeRADIUS "+esc(v.engine):""}</p><p>Validatie controleert de syntaxis, niet de werking van authenticatie. Activering is afzonderlijk.</p><p>Vergelijking met de vorige opgeslagen kandidaat, niet met de actieve RADIUS-configuratie. Gegevens voor authenticatie zijn gemaskeerd.</p><pre class="config-diff"></pre><h2>clients.conf</h2><pre>${esc(v.preview['clients.conf'])}</pre><h2>authorize</h2><pre>${esc(v.preview.authorize)}</pre>${v.mode==='eap_tls'?`<h2>EAP-TLS en netwerkbeleid</h2><p class="muted">Vastgelegde certificaatfingerprints, profiel en regels. Het volledige materiaal is versleuteld opgeslagen.</p><pre>${esc(v.preview.eap)}</pre>`:''}<div id="activation-panel"></div></div>`;
  renderActivation(v);
  const button=$('validate-version');
  button.onclick=async()=>{
    button.disabled=true;button.textContent='Valideren…';
    const requestId=configRequest;
    const controller=new AbortController();
    const timer=setTimeout(()=>controller.abort(),40000);
    try{
      const updated=await api('/api/config/versions/'+v.id+'/validate','POST',{},controller.signal);
      if(page==='Configuratie'&&requestId===configRequest){
        message(validationLabel(updated.status),updated.status!=='valid');
        await loadVersions(requestId);
        if(page==='Configuratie'&&requestId===configRequest&&$('validate-version')===button)showVersion(updated);
      }
    }catch(e){if(page==='Configuratie'&&requestId===configRequest)message(e.name==='AbortError'?'Validatie duurt te lang. Controleer de validator en open de versie opnieuw.':e.message,true)}
    finally{clearTimeout(timer);button.disabled=false;button.textContent='Configuratie valideren';}
  };
  const pre=target.querySelector('.config-diff');
  for(const line of v.diff.split('\n')){
    const span=document.createElement('span');span.textContent=line+'\n';
    if(line.startsWith('+'))span.className='diff-add';
    else if(line.startsWith('-'))span.className='diff-remove';
    pre.append(span);
  }
}

function validationLabel(status){return ({valid:'Syntax geldig',invalid:'Validatie mislukt',unvalidated:'Niet gevalideerd'})[status]||'Status onbekend';}

async function loadActive(requestId){
  try{
    const data=await api('/api/config/active');
    if(page==='Configuratie'&&requestId===configRequest&&$('active-config'))
      $('active-config').textContent=data.active_version?'Actieve versie: v'+data.active_version:'Actief: lege testbaseline';
  }catch{if(page==='Configuratie'&&requestId===configRequest&&$('active-config'))$('active-config').textContent='Actieve versie onbekend · runtime niet beschikbaar of bezig';}
}
function renderActivation(v){
  const panel=$('activation-panel');if(!panel)return;
  panel.innerHTML=`<h2>Activeren / terugrollen</h2><p>Bekijk het verschil met de werkelijk actieve configuratie. De geïsoleerde RADIUS-service wordt kort herstart. Een eerdere geldige kandidaat kan op dezelfde manier worden teruggezet.</p><button id="review-activation" class="secondary">Vergelijk met actief</button><div id="activation-review"></div>`;
  $('review-activation').onclick=async()=>{
    const review=$('activation-review');
    review.textContent='Vergelijking ophalen…';
    try{
      const data=await api('/api/config/versions/'+v.id+'/activation-preview');
      if(!review.isConnected)return;
      review.replaceChildren();
      const p=document.createElement('p');p.textContent='Actief: '+(data.active_version?'v'+data.active_version:'lege testbaseline')+' → kandidaat v'+v.id;review.append(p);
      const pre=document.createElement('pre');pre.textContent=data.diff;review.append(pre);
      if(!data.can_activate){const note=document.createElement('p');note.textContent='Valideer de kandidaat eerst, of deze versie is al actief.';review.append(note);return;}
      const b=document.createElement('button');b.textContent='Configuratie v'+v.id+' activeren';review.append(b);
      b.onclick=async()=>{
        if(!confirm('Versie '+v.id+' activeren in de geïsoleerde testservice? RADIUS wordt kort herstart.'))return;
        b.disabled=true;b.textContent='Activeren…';
        try{
          const result=await api('/api/config/versions/'+v.id+'/activate','POST',{expected_version:data.active_version});
          const labels={applied:'Configuratie geactiveerd; basis-healthcheck geslaagd. EAP-authenticatie apart testen.',rolled_back:'Activatie mislukt; vorige versie hersteld.',rejected:'Kandidaat geweigerd door runtime (controleer certificaten, gereserveerde namen, loopback-adressen en runtime-opslag).',conflict:'Actieve versie gewijzigd; vergelijk opnieuw.',error:'Runtimeherstel mislukt; controleer de service.'};
          if(page==='Configuratie'){
            message((labels[result.status]||'Uitkomst onbekend')+' Actieve versie: '+(result.active_version===0?'baseline':result.active_version??'onbekend'),result.status!=='applied');
            await loadActive(configRequest);
            if(review.isConnected)b.remove();
          }
        }catch(e){if(page==='Configuratie')message(e.message,true)}
        finally{b.disabled=false;b.textContent='Configuratie v'+v.id+' activeren';}
      };
    }catch(e){if(review.isConnected)review.textContent=e.message}
  };
}

let certificateRequest=0;
const certStatus={current:'Binnen geldigheid',expiring:'Verloopt binnenkort',expired:'Verlopen',not_yet_valid:'Nog niet geldig'};
async function renderCertificates(root){
  const token=++certificateRequest;
  root.innerHTML=`<div class="card"><div class="toolbar"><div><h2>Certificaten en ketens</h2><span class="muted">Publieke X.509-inventaris</span></div><button id="cert-add">+ Importeren</button></div><p>Importeer een PEM-bundel of een DER-certificaat. Voor een keten: servercertificaat eerst, daarna de uitgevende CA's. Importeren stelt nog geen vertrouwen in en wijzigt de actieve RADIUS-configuratie niet.</p><span class="tag">PUBLIEKE INVENTARIS · GEEN EAP-ACTIVATIE</span></div><div id="cert-list" class="card">Certificaten ophalen…</div><div class="card"><div class="toolbar"><div><h2>Serveridentiteiten</h2><span class="muted">Certificaat + bijbehorende privésleutel</span></div><button id="identity-add">+ Importeren</button></div><p>Importeer PFX/P12 of een certificaatbundel met een afzonderlijke PEM-sleutel. Sleutels worden versleuteld opgeslagen, niet geëxporteerd en nog niet actief gebruikt.</p><div id="identity-list">Serveridentiteiten ophalen…</div></div><div class="card"><div class="toolbar"><div><h2>Certificaataanvragen (CSR)</h2><span class="muted">Openstaande aanvragen</span></div><button id="csr-add">+ CSR genereren</button></div><p>Genereer een aanvraag, download deze en importeer het door je CA ondertekende servercertificaat. De privésleutel blijft in de kluis.</p><div id="csr-list">Aanvragen ophalen…</div></div>`;
  $('csr-add').onclick=()=>editCSR();
  loadCSRs(token);
  $('identity-add').onclick=()=>editIdentity();
  loadIdentities(token);
  $('cert-add').onclick=()=>editCertificate();
  try{
    const data=await api('/api/certificates');
    if(page!=='Certificaten'||token!==certificateRequest)return;
    const target=$('cert-list');
    target.innerHTML=data.bundles.length?data.bundles.map(b=>`<details class="cert-bundle"><summary><strong>${esc(b.name)}</strong> · ${b.certificates.length} certifica(a)t(en)</summary><div class="toolbar"><span class="muted">Geen automatisch vertrouwen</span><div><button class="small secondary" data-cert-edit="${b.id}">Naam wijzigen</button> <button class="small danger" data-cert-delete="${b.id}">Verwijder</button></div></div>${b.certificates.map((c,i)=>`<div class="cert-entry"><strong>${i+1}. ${esc(c.subject||'(leeg subject)')}</strong><p class="muted">${c.is_ca?'CA-certificaat':'Eindcertificaat'} · ${esc(certStatus[c.status])}</p><dl><dt>Uitgever</dt><dd>${esc(c.issuer)}</dd><dt>Geldig vanaf</dt><dd>${esc(new Date(c.not_before).toLocaleString())}</dd><dt>Geldig tot</dt><dd>${esc(new Date(c.not_after).toLocaleString())}</dd><dt>Serienummer</dt><dd>${esc(c.serial)}</dd><dt>SHA-256</dt><dd>${esc(c.sha256)}</dd></dl>${i<b.chain_links.length?`<p>Handtekening naar volgende certificaat: <strong class="${b.chain_links[i]?'health-ok':'health-bad'}">${b.chain_links[i]?'Gecontroleerd':'Niet bevestigd'}</strong></p>`:''}</div>`).join('')}<p class="muted">Handtekeningcontroles bewijzen geen vertrouwde keten; trust anchors, CA-beperkingen en intrekking worden nog niet gevalideerd.</p></details>`).join(''):'Nog geen certificaten geïmporteerd.';
    target.querySelectorAll('[data-cert-edit]').forEach(b=>b.onclick=()=>editCertificate(data.bundles.find(x=>x.id===Number(b.dataset.certEdit))));
    target.querySelectorAll('[data-cert-delete]').forEach(b=>b.onclick=async()=>{if(!confirm('Deze publieke certificaatbundel verwijderen?'))return;try{await api('/api/certificates/'+b.dataset.certDelete,'DELETE');if(page==='Certificaten'){render();message('Bundel verwijderd.')}}catch(e){if(page==='Certificaten')message(e.message,true)}});
  }catch(e){if(page==='Certificaten'&&token===certificateRequest)$('cert-list').textContent=e.message}
}
function editCertificate(record){
  $('modal-title').textContent=record?'Naam van certificaatbundel wijzigen':'Publiek certificaat importeren';
  $('fields').innerHTML=`<label for="cert-name">Naam</label><input id="cert-name" maxlength="80" required value="${esc(record?.name)}">${record?'':`<label for="cert-file">Certificaatbestand (PEM, CRT, CER, DER)</label><input id="cert-file" type="file" accept=".pem,.crt,.cer,.der" required><p class="muted">Maximaal 256 KiB / 16 certificaten. Geen PFX of privésleutels.</p>`}`;
  $('editor').onsubmit=async e=>{
    e.preventDefault();
    const button=$('editor').querySelector('[type=submit]');
    button.disabled=true;
    try{
      const payload={name:$('cert-name').value};
      if(!record){
        const file=$('cert-file').files[0];
        if(!file||file.size>262144)throw Error('Kies een certificaatbestand van maximaal 256 KiB.');
        const bytes=new Uint8Array(await file.arrayBuffer());let binary='';
        for(let i=0;i<bytes.length;i+=8192)binary+=String.fromCharCode(...bytes.subarray(i,i+8192));
        payload.data=btoa(binary);
      }
      await api('/api/certificates'+(record?'/'+record.id:''),record?'PUT':'POST',payload);
      $('modal').close();
      if(page==='Certificaten'){render();message(record?'Naam gewijzigd.':'Publieke certificaten geïmporteerd. Nog niet actief.');}
    }catch(e){$('modal').close();if(page==='Certificaten')message(e.message,true)}
    finally{button.disabled=false;}
  };
  $('modal').showModal();
}

async function loadIdentities(token){
  try{
    const data=await api('/api/server-identities');
    if(page!=='Certificaten'||token!==certificateRequest)return;
    const target=$('identity-list');
    target.innerHTML=data.identities.length?data.identities.map(b=>`<details class="cert-bundle"><summary><strong>${esc(b.name)}</strong> · ${esc(b.certificates[0].subject)} · ${esc(certStatus[b.certificates[0].status])}</summary><p class="health-ok">Sleutelpaar gecontroleerd bij import · versleuteld opgeslagen</p><p class="muted">${b.certificates.length} certificaten · niet actief · geen trust-toewijzing</p>${b.certificates.map(c=>`<div class="cert-entry"><strong>${esc(c.subject)}</strong><dl><dt>Uitgever</dt><dd>${esc(c.issuer)}</dd><dt>Geldig tot</dt><dd>${esc(new Date(c.not_after).toLocaleString())}</dd><dt>SHA-256</dt><dd>${esc(c.sha256)}</dd></dl></div>`).join('')}<button class="small secondary" data-identity-edit="${b.id}">Naam wijzigen</button> <button class="small danger" data-identity-delete="${b.id}">Verwijder</button></details>`).join(''):'Nog geen serveridentiteiten.';
    target.querySelectorAll('[data-identity-edit]').forEach(b=>b.onclick=()=>editIdentity(data.identities.find(x=>x.id===Number(b.dataset.identityEdit))));
    target.querySelectorAll('[data-identity-delete]').forEach(b=>b.onclick=async()=>{if(!confirm('Serveridentiteit inclusief opgeslagen privésleutel verwijderen?'))return;try{await api('/api/server-identities/'+b.dataset.identityDelete,'DELETE');if(page==='Certificaten'){render();message('Serveridentiteit verwijderd.')}}catch(e){if(page==='Certificaten')message(e.message,true)}});
  }catch(e){if(page==='Certificaten'&&token===certificateRequest)$('identity-list').textContent=e.message}
}
async function identityFile(id){
  const f=$(id).files[0];
  if(!f||f.size>262144)throw Error('Kies een bestand van maximaal 256 KiB.');
  const bytes=new Uint8Array(await f.arrayBuffer());let binary='';
  for(let i=0;i<bytes.length;i+=8192)binary+=String.fromCharCode(...bytes.subarray(i,i+8192));
  return btoa(binary);
}
function editIdentity(record){
  $('modal-title').textContent=record?'Serveridentiteit hernoemen':'Serveridentiteit importeren';
  $('fields').innerHTML=`<label for="identity-name">Naam</label><input id="identity-name" required maxlength="80" value="${esc(record?.name)}">${record?'':`<label for="identity-format">Bestandsformaat</label><select id="identity-format"><option value="pkcs12">PFX / P12</option><option value="pem">Certificaat + PEM-sleutel</option></select><label for="identity-data" id="identity-data-label">PFX / P12 bestand</label><input id="identity-data" type="file" required accept=".pfx,.p12"><div id="identity-key-row" hidden><label for="identity-key">PEM-privésleutel</label><input id="identity-key" type="file" accept=".key,.pem"></div><label for="identity-password">Bestandswachtwoord (indien ingesteld)</label><input id="identity-password" type="password" maxlength="1024" autocomplete="new-password"><p class="muted">Alleen testgegevens. Import is geen activatie. Wachtwoord wordt niet bewaard.</p>`}`;
  if(!record)$('identity-format').onchange=()=>{
    const pem=$('identity-format').value==='pem';
    $('identity-data').value='';$('identity-key').value='';
    $('identity-data').accept=pem?'.pem,.crt,.cer,.der':'.pfx,.p12';
    $('identity-data-label').textContent=pem?'Certificaat / keten (server eerst)':'PFX / P12 bestand';
    $('identity-key-row').hidden=!pem;$('identity-key').required=pem;
  };
  $('editor').onsubmit=async e=>{
    e.preventDefault();const button=$('editor').querySelector('[type=submit]');button.disabled=true;
    try{
      const payload={name:$('identity-name').value};
      if(!record){
        payload.format=$('identity-format').value;
        payload.password=$('identity-password').value;
        payload.data=await identityFile('identity-data');
        if(payload.format==='pem')payload.key=await identityFile('identity-key');
      }
      await api('/api/server-identities'+(record?'/'+record.id:''),record?'PUT':'POST',payload);
      $('modal').close();$('fields').replaceChildren();
      if(page==='Certificaten'){render();message(record?'Naam gewijzigd.':'Serveridentiteit geïmporteerd. Nog niet actief.');}
    }catch(e){if($('identity-password'))$('identity-password').value='';if(page==='Certificaten')message(e.message,true);alert(e.message)}
    finally{button.disabled=false;}
  };
  $('modal').showModal();
}

async function loadCSRs(token){
  try{
    const data=await api('/api/csr-requests');
    if(page!=='Certificaten'||token!==certificateRequest)return;
    const target=$('csr-list');
    target.innerHTML=data.requests.length?data.requests.map(r=>`<div class="cert-entry"><strong>${esc(r.name)} · ${esc(r.common_name)}</strong><p class="muted">${esc(r.algorithm.toUpperCase())} · SAN: ${esc(r.dns_names.join(', '))}</p><p class="health-pending">Wacht op ondertekend certificaat</p><div><a class="small csr-download" href="/api/csr-requests/${r.id}/download">CSR downloaden</a> <button class="small secondary" data-csr-complete="${r.id}">Certificaat importeren</button> <button class="small danger" data-csr-delete="${r.id}">Verwijder</button></div></div>`).join(''):'Geen openstaande aanvragen.';
    target.querySelectorAll('[data-csr-complete]').forEach(b=>b.onclick=()=>editCSR(data.requests.find(r=>r.id===Number(b.dataset.csrComplete))));
    target.querySelectorAll('[data-csr-delete]').forEach(b=>b.onclick=async()=>{if(!confirm('Aanvraag inclusief privésleutel verwijderen?'))return;try{await api('/api/csr-requests/'+b.dataset.csrDelete,'DELETE');if(page==='Certificaten'){render();message('Aanvraag verwijderd.')}}catch(e){if(page==='Certificaten')message(e.message,true)}});
  }catch(e){if(page==='Certificaten'&&token===certificateRequest)$('csr-list').textContent=e.message}
}
function editCSR(record){
  $('modal-title').textContent=record?'Ondertekend certificaat importeren':'CSR genereren';
  $('fields').innerHTML=record?`<p>${esc(record.common_name)} · ${esc(record.name)}</p><label for="csr-file">Servercertificaat / PEM-keten (server eerst)</label><input id="csr-file" type="file" accept=".pem,.crt,.cer,.der" required><p class="muted">De bijbehorende sleutel is al opgeslagen.</p>`:`<label for="csr-name">Naam</label><input id="csr-name" maxlength="80" required><label for="csr-cn">Common Name (FQDN)</label><input id="csr-cn" placeholder="radius.example.test" maxlength="64" required><label for="csr-san">Extra DNS-namen (komma-gescheiden)</label><input id="csr-san" placeholder="radius2.example.test" maxlength="2048"><label for="csr-algorithm">Sleuteltype</label><select id="csr-algorithm"><option value="rsa2048">RSA 2048</option><option value="rsa3072" selected>RSA 3072</option><option value="rsa4096">RSA 4096</option><option value="ec256">ECDSA P-256</option><option value="ec384">ECDSA P-384</option></select><p class="muted">De Common Name wordt automatisch opgenomen als SAN. De sleutel blijft versleuteld in FreeradiusUI.</p>`;
  $('editor').onsubmit=async e=>{
    e.preventDefault();const button=$('editor').querySelector('[type=submit]');button.disabled=true;
    try{
      if(record)await api('/api/csr-requests/'+record.id+'/complete','POST',{data:await identityFile('csr-file')});
      else await api('/api/csr-requests','POST',{name:$('csr-name').value,common_name:$('csr-cn').value,dns_names:$('csr-san').value.split(',').map(s=>s.trim()).filter(Boolean),algorithm:$('csr-algorithm').value});
      $('modal').close();$('fields').replaceChildren();
      if(page==='Certificaten'){render();message(record?'Serveridentiteit voltooid. Nog niet actief.':'CSR aangemaakt. Download de aanvraag om deze te laten ondertekenen.');}
    }catch(e){alert(e.message)}
    finally{button.disabled=false;}
  };
  $('modal').showModal();
}

let eapRequest=0;
async function renderEap(root){
  const token=++eapRequest;
  root.innerHTML=`<div class="card"><div class="toolbar"><div><h2>EAP-profielen</h2><span class="muted">EAP-TLS · certificaatauthenticatie</span></div><button id="eap-add" disabled>+ Profiel toevoegen</button></div><p>Selecteer een serveridentiteit en expliciete vertrouwde root-CA’s voor clientcertificaten. TLS minimaal 1.2; clientcertificaat verplicht. Een geldig certificaat alleen geeft geen toegang.</p><span class="tag">CONCEPT · GEEN RUNTIME-KOPPELING</span></div><div class="card" id="eap-list">Profielen ophalen…</div>`;
  try{
    const data=await api('/api/eap-profiles');
    if(page!=='EAP-profielen'||token!==eapRequest)return;
    $('eap-add').disabled=false;$('eap-add').onclick=()=>editEap(data);
    const target=$('eap-list');
    target.innerHTML=data.profiles.length?data.profiles.map(p=>`<div class="cert-entry"><div class="toolbar"><strong>${esc(p.name)}</strong><div><button class="small secondary" data-eap-check="${p.id}">EAP valideren</button> <button class="small secondary" data-eap-edit="${p.id}">Bewerken</button> <button class="small danger" data-eap-delete="${p.id}">Verwijder</button></div></div><p class="muted">EAP-TLS · TLS minimaal 1.2 · clientcertificaat verplicht</p><dl><dt>Serveridentiteit</dt><dd>${esc(p.identity_name)}</dd><dt>Root-CA’s</dt><dd>${esc(p.ca_names.join(', '))}</dd><dt>Status</dt><dd>Concept · ${p.references_eligible?'certificaatselectie beschikbaar':'controleer certificaatselectie'}</dd></dl><p class="muted">Identiteitsbinding, autorisatie en runtimekoppeling moeten nog worden ingericht.</p><p id="eap-check-${p.id}" role="status" class="muted">Nog niet gecontroleerd in deze weergave.</p></div>`).join(''):'Nog geen EAP-profielen.';
    target.querySelectorAll('[data-eap-check]').forEach(b=>b.onclick=async()=>{
      const output=$('eap-check-'+b.dataset.eapCheck);b.disabled=true;output.textContent='Geïsoleerde syntaxcontrole…';
      try{
        const result=await api('/api/eap-profiles/'+b.dataset.eapCheck+'/validate','POST',{});
        if(output.isConnected){
          output.textContent=(result.status==='valid'?'EAP-TLS syntax geldig':'EAP-TLS validatie mislukt')+' · FreeRADIUS '+result.engine+' · geen activatie of authenticatietest';
          output.className=result.status==='valid'?'health-ok':'health-bad';
        }
      }catch(e){if(output.isConnected){output.textContent=e.message;output.className='health-bad'}}
      finally{b.disabled=false;}
    });
    target.querySelectorAll('[data-eap-edit]').forEach(b=>b.onclick=()=>editEap(data,data.profiles.find(p=>p.id===Number(b.dataset.eapEdit))));
    target.querySelectorAll('[data-eap-delete]').forEach(b=>b.onclick=async()=>{if(!confirm('Dit EAP-conceptprofiel verwijderen?'))return;try{await api('/api/eap-profiles/'+b.dataset.eapDelete,'DELETE');if(page==='EAP-profielen'){render();message('Profiel verwijderd.')}}catch(e){if(page==='EAP-profielen')message(e.message,true)}});
  }catch(e){if(page==='EAP-profielen'&&token===eapRequest)$('eap-list').textContent=e.message}
}
function editEap(data,record){
  const identities=data.identities.filter(x=>x.eligible);
  const roots=data.roots.filter(x=>x.eligible);
  if(!identities.length||!roots.length){message('Importeer eerst een geldig servercertificaat met serverAuth en een afzonderlijk geldig root-CA-certificaat.',true);return;}
  $('modal-title').textContent=record?'EAP-TLS-profiel bewerken':'EAP-TLS-profiel toevoegen';
  $('fields').innerHTML=`<label for="eap-name">Profielnaam</label><input id="eap-name" required maxlength="80" value="${esc(record?.name)}"><label for="eap-identity">Serveridentiteit</label><select id="eap-identity" required><option value="">Selecteer servercertificaat</option>${identities.map(x=>`<option value="${x.id}" ${record?.identity_id===x.id?'selected':''}>${esc(x.name+' · '+x.subject)}</option>`).join('')}</select><p><strong>Vertrouwde root-CA’s (clientcertificaten)</strong></p><p class="muted">Selecteer expliciet maximaal acht CA’s. De serverketen wordt niet automatisch vertrouwd.</p>${roots.map(x=>`<label class="eap-ca-option"><input type="checkbox" name="eap-ca" value="${x.id}" ${record?.ca_ids.includes(x.id)?'checked':''}> ${esc(x.name+' · '+x.subject)}<small>${esc(x.sha256)}</small></label>`).join('')}<p class="muted">EAP-TLS · TLS minimaal 1.2 · clientcertificaat verplicht. Opslaan maakt alleen een concept.</p>`;
  $('editor').onsubmit=async e=>{
    e.preventDefault();const button=$('editor').querySelector('[type=submit]');button.disabled=true;
    try{
      const payload={name:$('eap-name').value,identity_id:Number($('eap-identity').value),ca_ids:[...$('fields').querySelectorAll('[name=eap-ca]:checked')].map(x=>Number(x.value))};
      if(!payload.ca_ids.length)throw Error('Selecteer minimaal één root-CA.');
      await api('/api/eap-profiles'+(record?'/'+record.id:''),record?'PUT':'POST',payload);
      $('modal').close();$('fields').replaceChildren();
      if(page==='EAP-profielen'){render();message('EAP-profiel opgeslagen als concept.');}
    }catch(e){alert(e.message)}finally{button.disabled=false;}
  };
  $('modal').showModal();
}

let policyRequest=0;
async function renderPolicies(root){
  const token=++policyRequest;
  root.innerHTML=`<div class="card"><div class="toolbar"><div><h2>Netwerkbeleid</h2><span class="muted">EAP-TLS · eerste passende regel wint</span></div><button id="policy-add" disabled>+ Regel toevoegen</button></div><p>Regels gelden per EAP-profiel, van laag naar hoog prioriteitsnummer. De opgegeven identiteit moet exact overeenkomen met de gebruikersnaam én de Common Name van het clientcertificaat. Geen passende regel betekent weigeren.</p><span class="tag">CONCEPT · GEEN ACTIVATIE</span></div><div class="card" id="policy-list">Regels ophalen…</div><div class="card" id="policy-simulation"></div>`;
  try{
    const data=await api('/api/network-policies');
    if(page!=='Netwerkbeleid'||token!==policyRequest)return;
    $('policy-add').disabled=false;$('policy-add').onclick=()=>editPolicy(data);
    const target=$('policy-list');
    target.innerHTML=data.rules.length?`<div class="tablewrap"><table><thead><tr><th>Prioriteit</th><th>Naam / profiel</th><th>Identiteit</th><th>Actie</th><th>VLAN</th><th>Status</th><th></th></tr></thead><tbody>${data.rules.map(r=>`<tr><td>${r.priority}</td><td>${esc(r.name)} · <span class="muted">${esc(r.profile_name)}</span></td><td>${esc(r.identity)}</td><td class="${r.action==='allow'?'health-ok':'health-bad'}">${r.action==='allow'?'Toestaan':'Weigeren'}</td><td>${r.vlan_id??'—'}</td><td>${r.enabled?'Aan':'Uit'}</td><td><button class="small secondary" data-policy-edit="${r.id}">Bewerken</button> <button class="small danger" data-policy-delete="${r.id}">Verwijder</button></td></tr>`).join('')}</tbody></table></div>`:'Geen regels. Standaardbeslissing: weigeren.';
    target.querySelectorAll('[data-policy-edit]').forEach(b=>b.onclick=()=>editPolicy(data,data.rules.find(x=>x.id===Number(b.dataset.policyEdit))));
    target.querySelectorAll('[data-policy-delete]').forEach(b=>b.onclick=async()=>{if(!confirm('Conceptregel verwijderen?'))return;try{await api('/api/network-policies/'+b.dataset.policyDelete,'DELETE');if(page==='Netwerkbeleid'){render();message('Regel verwijderd.')}}catch(e){if(page==='Netwerkbeleid')message(e.message,true)}});
    const sim=$('policy-simulation');
    sim.innerHTML=`<h2>Beleid simuleren</h2><p class="muted">Controleert alleen de conceptregels, niet de geldigheid van een certificaat of echte authenticatie.</p><form id="policy-sim-form"><label for="sim-profile">EAP-profiel</label><select id="sim-profile" required><option value="">Selecteer profiel</option>${data.profiles.map(p=>`<option value="${p.id}">${esc(p.name)}</option>`).join('')}</select><label for="sim-user">Gebruikersnaam</label><input id="sim-user" required maxlength="64"><label for="sim-cn">Common Name clientcertificaat</label><input id="sim-cn" required maxlength="64"><p><button type="submit">Simuleren</button></p></form><p id="sim-result" role="status"></p>`;
    $('policy-sim-form').onsubmit=async e=>{
      e.preventDefault();const output=$('sim-result');output.textContent='Controleren…';
      try{const r=await api('/api/network-policies/simulate','POST',{profile_id:Number($('sim-profile').value),username:$('sim-user').value,certificate_cn:$('sim-cn').value});if(output.isConnected){output.textContent='Simulatie: '+(r.decision==='allow'?'Toestaan':'Weigeren')+' · '+(r.rule_name||'Geen passende regel')+(r.vlan_id?' · VLAN '+r.vlan_id:'');output.className=r.decision==='allow'?'health-ok':'health-bad';}}
      catch(e){if(output.isConnected)output.textContent=e.message}
    };
  }catch(e){if(page==='Netwerkbeleid'&&token===policyRequest)$('policy-list').textContent=e.message}
}
function editPolicy(data,r){
  if(!data.profiles.length){message('Maak eerst een EAP-profiel aan.',true);return;}
  $('modal-title').textContent=r?'Netwerkregel bewerken':'Netwerkregel toevoegen';
  $('fields').innerHTML=`<label for="policy-name">Naam</label><input id="policy-name" required maxlength="80" value="${esc(r?.name)}"><label for="policy-profile">EAP-profiel</label><select id="policy-profile" required><option value="">Selecteer profiel</option>${data.profiles.map(p=>`<option value="${p.id}" ${r?.profile_id===p.id?'selected':''}>${esc(p.name)}</option>`).join('')}</select><label for="policy-priority">Prioriteit (laagste eerst)</label><input id="policy-priority" type="number" min="1" max="10000" required value="${r?.priority??100}"><label for="policy-identity">Exacte identiteit = gebruikersnaam en certificaat-CN</label><input id="policy-identity" required maxlength="64" value="${esc(r?.identity)}"><label for="policy-action">Actie</label><select id="policy-action"><option value="deny" ${r?.action==='deny'||!r?'selected':''}>Weigeren</option><option value="allow" ${r?.action==='allow'?'selected':''}>Toestaan</option></select><label for="policy-vlan">VLAN (optioneel, alleen bij toestaan)</label><select id="policy-vlan"><option value="">Geen VLAN</option>${data.vlans.map(v=>`<option value="${v.id}" ${r?.vlan_id===v.id?'selected':''}>${v.id} · ${esc(v.name)}</option>`).join('')}</select><label class="eap-ca-option"><input id="policy-enabled" type="checkbox" ${!r||r.enabled?'checked':''}> Ingeschakeld</label>`;
  const sync=()=>{const deny=$('policy-action').value==='deny';$('policy-vlan').disabled=deny;if(deny)$('policy-vlan').value='';};
  $('policy-action').onchange=sync;sync();
  $('editor').onsubmit=async e=>{
    e.preventDefault();const button=$('editor').querySelector('[type=submit]');button.disabled=true;
    try{const body={name:$('policy-name').value,profile_id:Number($('policy-profile').value),priority:Number($('policy-priority').value),identity:$('policy-identity').value,action:$('policy-action').value,enabled:$('policy-enabled').checked,vlan_id:$('policy-vlan').value?Number($('policy-vlan').value):null};
      await api('/api/network-policies'+(r?'/'+r.id:''),r?'PUT':'POST',body);$('modal').close();$('fields').replaceChildren();if(page==='Netwerkbeleid'){render();message('Netwerkregel opgeslagen als concept.');}}
    catch(e){alert(e.message)}finally{button.disabled=false;}
  };
  $('modal').showModal();
}
