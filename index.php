<?php
declare(strict_types=1);
// NetPrivacy | Developed By Maloy Roy Orko
$nonce = base64_encode(random_bytes(18));
header('Cache-Control: no-store');
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$nonce'; style-src 'nonce-$nonce'; connect-src 'self' https://api64.ipify.org https://api.ipify.org https://api6.ipify.org https://icanhazip.com https://bash.ws https://*.bash.ws; img-src 'self' https://*.bash.ws; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
function jsonResponse(array $body, int $code = 200): never {
    http_response_code($code); header('Content-Type: application/json; charset=utf-8');
    echo json_encode($body, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES); exit;
}
function publicIp(string $ip): bool {
    return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) !== false;
}
function upstream(string $url, string $accept = 'application/json', int $timeout = 10): string {
    $context = stream_context_create(['http'=>['method'=>'GET','timeout'=>$timeout,'follow_location'=>0,'ignore_errors'=>true,'header'=>"Accept: $accept\r\n"], 'ssl'=>['verify_peer'=>true,'verify_peer_name'=>true]]);
    if (function_exists('curl_init')) {
        $ch=curl_init($url);
        curl_setopt_array($ch,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_CONNECTTIMEOUT=>4,CURLOPT_TIMEOUT=>$timeout,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,CURLOPT_HTTPHEADER=>['Accept: '.$accept]]);
        $body=curl_exec($ch); $status=curl_getinfo($ch,CURLINFO_RESPONSE_CODE); curl_close($ch);
    } else {
        $body=@file_get_contents($url,false,$context);
        preg_match('/^HTTP\/\S+ (\d+)/',$http_response_header[0]??'', $m); $status=(int)($m[1]??0);
    }
    if ($body===false || $status!==200) throw new RuntimeException('Provider unavailable'.($status?' (HTTP '.$status.')': ' (network or TLS failure)').'.');
    return $body;
}
function localPeer(string $ip): bool {
    return $ip === '::1' || str_starts_with($ip, '127.') || str_starts_with(strtolower($ip), '::ffff:127.');
}
function serverEgress(): array {
    $providers = [
        'https://api64.ipify.org/?format=json' => ['ipify', true],
        'https://icanhazip.com/' => ['icanhazip', false],
        'https://checkip.amazonaws.com/' => ['AWS Check IP', false],
    ];
    foreach ($providers as $url => [$name, $json]) {
        try {
            $body = upstream($url, $json ? 'application/json' : 'text/plain', 5);
            $decoded = $json ? json_decode($body, true) : null;
            $candidate = $json ? ($decoded['ip'] ?? '') : trim($body);
            if (is_string($candidate) && publicIp($candidate)) return [$candidate, $name];
        } catch (RuntimeException $e) { /* try another fixed provider */ }
    }
    throw new RuntimeException('All server IP providers failed. Check outbound HTTPS, proxy, DNS and TLS configuration.');
}
function findip(string $ip, string $token): array {
    $body=upstream('https://api.findip.net/'.rawurlencode($ip).'/?token='.rawurlencode($token));
    $data=json_decode($body,true);
    if (!is_array($data) || (!isset($data['traits']) && !isset($data['country']))) throw new RuntimeException('FindIP returned an unexpected response. Check token and service access.');
    return $data;
}
$ip = $_SERVER['REMOTE_ADDR'] ?? '';
if (filter_var($ip, FILTER_VALIDATE_IP) === false) $ip = '';
if (isset($_GET['check']) || isset($_GET['dns_start'])) {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST' || ($_SERVER['HTTP_X_PRIVACY_CHECK'] ?? '') !== '1' ||
        !in_array($_SERVER['HTTP_SEC_FETCH_SITE'] ?? 'same-origin', ['same-origin','none'], true)) {
        jsonResponse(['error'=>'Use the dashboard to start a self-test.'], 405);
    }
    if (isset($_GET['dns_start'])) {
        try {
            $id=trim(upstream('https://bash.ws/id','text/plain'));
            if (!preg_match('/^[a-zA-Z0-9-]{1,64}$/D',$id)) throw new RuntimeException('Unexpected DNS provider response.');
            jsonResponse(['id'=>$id]);
        } catch (RuntimeException $e) { jsonResponse(['error'=>$e->getMessage()],502); }
    }
    $reported = $_POST['public_ip'] ?? '';
    if (!is_string($reported) || strlen($reported) > 45) jsonResponse(['error'=>'Invalid public IP.'], 400);
    $source = 'browser'; $provider = '';
    $lookupIp = $reported;
    if ($lookupIp === '') {
        if (publicIp($ip)) { $lookupIp = $ip; $source = 'http-peer'; }
        elseif (localPeer($ip)) {
            try { [$lookupIp, $provider] = serverEgress(); $source = 'local-server-egress'; }
            catch (RuntimeException $e) { jsonResponse(['error'=>$e->getMessage()], 502); }
        } else jsonResponse(['error'=>'Browser lookup failed and the server sees a private network peer. Use the browser test without blocking the IP providers.'], 502);
    }
    if (!publicIp($lookupIp)) jsonResponse(['error'=>'No valid public IP available.'], 400);
    $meta = ['ip'=>$lookupIp, 'source'=>$source, 'provider'=>$provider];
    // Server-side token only. Configure FINDIP_TOKEN in the environment.
    $token = trim((string)(getenv('FINDIP_TOKEN') ?: ''));
    if ($token === '') jsonResponse($meta + ['error'=>'FINDIP_TOKEN is not configured on the server.']);
    try { jsonResponse($meta + ['data'=>findip($lookupIp,$token)]); }
    catch (RuntimeException $e) { jsonResponse($meta + ['error'=>$e->getMessage()]); }
}
function e(string $s): string { return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
?>
<!doctype html>
<html lang="en"><head>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%230b1220'/%3E%3Cpath d='M32 8L52 17V32C52 44 42 53 32 58C22 53 12 44 12 32V17Z' fill='none' stroke='%2300e5a0' stroke-width='4'/%3E%3Cpath d='M22 32L29 39L43 25' fill='none' stroke='%2300e5a0' stroke-width='5' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NetPrivacy | Network & Browser Diagnostics</title>
<style nonce="<?=e($nonce)?>">
:root{color-scheme:dark;--bg:#090e18;--panel:#111a29;--line:#25354a;--muted:#98acc4;--text:#e9f2ff;--accent:#65e8cf;--warn:#ffcd80}*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 85% 0,#153040 0,transparent 43%),var(--bg);font:15px/1.55 system-ui,sans-serif;color:var(--text)}main{max-width:1120px;margin:auto;padding:30px 22px 56px}header{display:flex;align-items:center;justify-content:space-between;gap:16px;border-bottom:1px solid var(--line);padding-bottom:20px}.brand{font-size:21px;font-weight:800;letter-spacing:-.6px}.brand span{color:var(--accent)}.tag{font:12px ui-monospace,monospace;color:var(--accent);letter-spacing:1px}.hero{padding:34px 0 25px}h1{font-size:clamp(32px,5vw,56px);line-height:1.1;letter-spacing:-2px;margin:10px 0}h2{font-size:19px;margin:0}p{color:var(--muted);margin:8px 0 14px}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px;min-width:0}.full{grid-column:1/-1}.eyebrow{font:12px ui-monospace,monospace;letter-spacing:1.5px;color:var(--accent);margin-bottom:8px}.ip{font:700 clamp(19px,4vw,34px) ui-monospace,monospace;overflow-wrap:anywhere;margin:10px 0}.controls{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin:15px 0}button,.link{border:1px solid #38635f;border-radius:9px;background:#173d3d;color:#b2fff0;padding:10px 14px;font:600 14px system-ui;text-decoration:none;cursor:pointer}button:hover,.link:hover{background:#20514c}button:disabled{opacity:.55;cursor:wait}button:focus-visible,.link:focus-visible{outline:2px solid var(--accent);outline-offset:3px}.status{font-size:13px;color:var(--warn);overflow-wrap:anywhere}.rows{margin:10px 0 0}.entry{display:grid;grid-template-columns:minmax(100px,40%) 1fr;gap:12px;padding:8px 0;border-bottom:1px solid var(--line)}.entry:last-child{border:0}.entry dt{color:var(--muted)}.entry dd{margin:0;overflow-wrap:anywhere;font-weight:550}.tablewrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:9px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}th{color:var(--muted)}td:first-child{font-family:ui-monospace,monospace}pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:300px;overflow:auto;background:var(--bg);padding:12px;border-radius:8px;font-size:12px}summary{cursor:pointer;color:var(--muted);margin-top:16px}footer{margin-top:25px;color:var(--muted);font-size:13px}a{color:var(--accent)}.note{font-size:13px}.muted{color:var(--muted)}.ipgrid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.ipgroup{padding:14px;border:1px solid var(--line);border-radius:10px;margin:12px 0}.ipgroup h3{font-size:15px;color:var(--accent);margin:0 0 8px}.ipgroup .entry{grid-template-columns:minmax(100px,42%) 1fr}.credit{font-size:12px;color:var(--muted)}@media(max-width:700px){.ipgrid{grid-template-columns:1fr}}@media(max-width:700px){.grid{grid-template-columns:1fr}main{padding:20px 14px}.panel{padding:16px}.tag{display:none}}

:root{--bg:#0a101c;--panel:#111d2d;--line:#26384e;--accent:#52e0c4}main{max-width:1320px;padding:30px 28px 50px}.hero{padding:32px 0 24px}header{border-bottom:1px solid var(--line)}.brand{font-size:27px}.credit{font-size:13px;color:#b6c9dd}.primary{background:var(--accent);color:#06231e;border-color:var(--accent);font-size:15px;padding:13px 20px}.primary:hover{background:#83f4dc;color:#06231e}.panel{box-shadow:0 8px 30px #0002}.summarygrid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:18px 0}.metric{background:#0a1422;border:1px solid var(--line);border-radius:11px;padding:13px;min-width:0}.metric span{display:block;color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.7px}.metric strong{display:block;font-size:19px;overflow-wrap:anywhere;margin-top:6px}.metric.good strong{color:#65e8cf}.metric.warn strong{color:#ffcd80}.metric.bad strong{color:#ff9696}#ip-results{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.ipgroup{margin:0;background:#0e1927}.ipgroup summary{margin:0;color:var(--accent);font-weight:650}.ipgroup h3{font-size:15px}.ipgroup .entry{grid-template-columns:minmax(0,43%) minmax(0,1fr)}.entry dt{overflow-wrap:anywhere}footer strong{font-size:16px;color:var(--text)}@media(max-width:700px){main{padding:20px 12px}.summarygrid{grid-template-columns:repeat(2,minmax(0,1fr))}#ip-results{grid-template-columns:1fr}.ip{font-size:23px}}
.credit-link{text-decoration:none;font-weight:650;color:var(--accent)}.credit-link:hover{text-decoration:underline}.credit-link:focus-visible{outline:2px solid var(--accent);outline-offset:4px;border-radius:2px}.footer-credit{display:flex;align-items:center;flex-wrap:wrap;gap:10px 24px;justify-content:space-between;border-top:1px solid var(--line);padding-top:20px}.site-credit{font-size:15px}footer .note{margin-top:10px}

#server-connection-panel { display: none !important; }
.ipgrid { grid-template-columns: minmax(0, 1fr) !important; }
</style></head><body><main>
<header><div><div class="brand">Net<span>Privacy</span> <small class="credit">v3.2</small></div><div class="credit"><a class="credit-link" href="https://www.linkedin.com/in/maloyroyorko/" target="_blank" rel="noopener noreferrer">Developed By Maloy Roy Orko</a></div></div><div class="tag">SELF-TEST / NETWORK INTELLIGENCE</div></header>
<section class="hero"><div class="eyebrow">NETWORK DIAGNOSTICS</div><h1>Your network. Your privacy.</h1><p>A unified dashboard for your public IP, network intelligence, browser and leak diagnostics.</p><div class="controls"><button id="all-run" class="primary">Run all privacy tests</button><span class="status" id="all-status" role="status">External providers are contacted only when you start a test.</span></div></section>
<div class="grid">
<section class="panel full"><div class="eyebrow">01 / CONNECTION</div><h2>Public IP &amp; network intelligence</h2><div class="ipgrid"><div><div class="eyebrow">DETECTED PUBLIC IP</div><div class="ip" id="public-ip">Not tested</div><p class="note" id="ip-source">Run the test to identify the address and its source.</p></div><div id="server-connection-panel" hidden aria-hidden="true"><div class="eyebrow">SERVER CONNECTION IP</div><div class="ip" id="http-ip"><?=e($ip ?: 'Unavailable')?></div><p class="note" id="connection-note">Local HTTP peer; not necessarily your public Internet address.</p></div></div><div class="controls"><button id="ip-run">Refresh public IP &amp; intelligence</button><span class="status" id="ip-status" role="status">Not run</span></div><p class="note">On request, your browser tries ipify and icanhazip. If those fail, PHP uses the observed public HTTP peer or, on localhost only, checks its own Internet egress through ipify, icanhazip or AWS Check IP. FindIP then looks up the detected address. Server egress can differ from browser egress. No reports are stored; the API key stays server-side.</p><div id="ip-summary" class="summarygrid"></div><div id="ip-results"></div><details id="ip-raw-wrap" hidden><summary>Complete raw FindIP JSON response</summary><pre id="ip-raw"></pre></details></section>
<section class="panel"><div class="eyebrow">02 / BROWSER</div><h2>Browser information</h2><p class="note">Browser and device settings displayed locally in your browser; not submitted to the server.</p><div class="controls"><button id="browser-run">Inspect browser</button><span class="status" id="browser-status" role="status">Not run</span></div><dl class="rows" id="browser-results"></dl></section>
<section class="panel"><div class="eyebrow">03 / WEBRTC</div><h2>WebRTC exposure</h2><p class="note">Starts an ICE gathering test using Google's public STUN service. This sends network requests to that service; candidates stay in this page. No camera or microphone is accessed.</p><div class="controls"><button id="rtc-run">Run WebRTC test</button><span class="status" id="rtc-status" role="status">Not run</span></div><div class="tablewrap"><table><thead><tr><th>Address</th><th>Type</th><th>Protocol</th></tr></thead><tbody id="rtc-results"></tbody></table></div><p class="note" id="rtc-verdict"></p></section>
<section class="panel full"><div class="eyebrow">04 / DNS</div><h2>DNS resolver exposure</h2><p>Check which recursive resolvers answer your browser’s unique DNS queries using bash.ws. The provider receives network data for this test.</p><div class="controls"><button id="dns-run">Run DNS test</button><a class="link" href="https://bash.ws/dnsleak" target="_blank" rel="noopener noreferrer">Standalone DNS test ↗</a><span class="status" id="dns-status" role="status">Not run</span></div><div class="tablewrap"><table><thead><tr><th>Resolver IP</th><th>ASN / operator</th><th>City / region</th><th>Country</th></tr></thead><tbody id="dns-table"></tbody></table></div><p class="note">Compare the observed resolver network with the DNS or VPN provider you expect. No resolver results means the test is inconclusive, not leak-free.</p></section>
</div><footer><div class="footer-credit"><strong><a class="credit-link" href="https://www.linkedin.com/in/maloyroyorko/" target="_blank" rel="noopener noreferrer">Developed By Maloy Roy Orko</a></strong><a class="credit-link site-credit" href="https://www.websecurityinsights.my.id/" target="_blank" rel="noopener noreferrer">Web Security Insights ↗</a></div><p class="note">No application-side visitor database, tracking IDs, or stored reports. Your web host may still keep normal access logs. IP geolocation is approximate and risk flags are not proof of misconduct.</p></footer>
</main><script nonce="<?=e($nonce)?>">
'use strict';
const $=id=>document.getElementById(id);
const show=(id,v)=>{$(id).textContent=v};
const fmt=v=>v===undefined||v===null||v===''?'Unavailable':typeof v==='boolean'?(v?'Yes':'No'):Array.isArray(v)?(v.join(', ')||'None'):String(v);
function rows(id,items){const root=$(id);root.replaceChildren();for(const [label,val] of items){const line=document.createElement('div');line.className='entry';const dt=document.createElement('dt'),dd=document.createElement('dd');dt.textContent=label;dd.textContent=fmt(val);line.append(dt,dd);root.append(line)}}
function tableRow(root,values){const tr=document.createElement('tr');for(const v of values){const td=document.createElement('td');td.textContent=fmt(v);tr.append(td)}root.append(tr)}
async function request(url,options={}){const r=await fetch(url,{cache:'no-store',...options});const d=await r.json().catch(()=>null);if(!r.ok)throw Error(d?.error||'HTTP '+r.status);if(d===null)throw Error('Invalid JSON response');return d}
let httpIp=$('http-ip').textContent.trim(), publicIp='', publicSource='';
if(httpIp==='::1'||httpIp.startsWith('127.')||httpIp.toLowerCase().startsWith('::ffff:127.'))show('connection-note','Local loopback address — normal on localhost. Not your Internet IP.');
function fieldLabel(k){return String(k).replace(/_/g,' ').replace(/\b\w/g,c=>c.toUpperCase())}
function flatten(value,prefix='',out=[]){
  if(value===null||typeof value!=='object'){out.push([prefix,value]);return out}
  if(Array.isArray(value)&&value.every(x=>x===null||typeof x!=='object')){out.push([prefix,value]);return out}
  const pairs=Object.entries(value);if(!pairs.length){out.push([prefix,'None']);return out}
  for(const [k,v] of pairs)flatten(v,prefix?prefix+' / '+(Array.isArray(value)?Number(k)+1:fieldLabel(k)):fieldLabel(k),out);
  return out;
}
function metric(label,val,tone=''){const box=document.createElement('div');box.className='metric '+tone;const s=document.createElement('span'),v=document.createElement('strong');s.textContent=label;v.textContent=fmt(val);box.append(s,v);$('ip-summary').append(box)}
function ipGroup(title,items,expanded=true){const section=document.createElement(expanded?'section':'details');section.className='ipgroup';const h=document.createElement(expanded?'h3':'summary');h.textContent=title;const dl=document.createElement('dl');dl.className='rows';for(const [label,value] of items){const line=document.createElement('div');line.className='entry';const dt=document.createElement('dt'),dd=document.createElement('dd');dt.textContent=label;dd.textContent=fmt(value);line.append(dt,dd);dl.append(line)}section.append(h,dl);$('ip-results').append(section)}
$('ip-run').onclick=async()=>{const b=$('ip-run');b.disabled=true;show('ip-status','Detecting browser public IP…');$('ip-results').replaceChildren();$('ip-summary').replaceChildren();$('ip-raw-wrap').hidden=true;publicIp='';show('public-ip','Detecting…');try{
let detected='', provider='';publicSource='';show('ip-source','Trying browser IP providers…');
for(const [url,name,isJson] of [['https://api64.ipify.org/?format=json','ipify dual-stack',true],['https://api.ipify.org/?format=json','ipify IPv4',true],['https://icanhazip.com/','icanhazip',false]]){
  try{const res=await fetch(url,{cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(4500)});if(!res.ok)throw Error('HTTP '+res.status);const candidate=isJson?(await res.json()).ip:(await res.text()).trim();if(typeof candidate==='string'&&addressKind(candidate)==='public'){detected=candidate;provider=name;break}}catch{/* fallback */}
}
if(detected){publicIp=detected;publicSource='browser';show('public-ip',publicIp);show('ip-source','Browser HTTPS observation via '+provider+'.');show('ip-status','Retrieving FindIP intelligence…')}
else {show('ip-status','Browser providers unavailable; trying PHP fallback…');show('ip-source','Checking the server connection / localhost egress.')}
const r=await request('?check=1',{method:'POST',headers:{'X-Privacy-Check':'1'},body:new URLSearchParams({public_ip:detected}),signal:AbortSignal.timeout(35000)});
publicIp=r.ip||detected;publicSource=r.source||publicSource;if(publicIp)show('public-ip',publicIp);
if(publicSource==='local-server-egress')show('ip-source','Local PHP server egress via '+r.provider+'. Browser VPN/proxy egress may differ.');
else if(publicSource==='http-peer')show('ip-source','Public HTTP peer seen by PHP; may be a reverse proxy.');
if(r.error){show('ip-status','IP detected; FindIP unavailable: '+r.error);return}
const d=r.data||{},l=d.location||{},t=d.traits||{},i=d.intelligence||{},f=i.flags||{};
const cc=d.country?.iso_code;const flag=typeof cc==='string'&&/^[A-Z]{2}$/.test(cc)?String.fromCodePoint(...[...cc].map(c=>127397+c.charCodeAt(0)))+' ':'';metric('Country',flag+(d.country?.names?.en||'Unknown'));metric('ISP',t.isp);metric('Risk score / 100',i.risk?.score,typeof i.risk?.score!=='number'?'':i.risk.score>=70?'bad':i.risk.score>=40?'warn':'good');metric('Verdict',i.summary?.verdict);metric('City',d.city?.names?.en);metric('ASN',t.autonomous_system_number);metric('VPN',f.is_vpn,f.is_vpn===true?'warn':'');metric('Proxy / Tor',f.is_proxy===undefined||f.is_tor===undefined?'Unknown':(f.is_proxy?'Proxy':f.is_tor?'Tor':'Not detected'),f.is_proxy||f.is_tor?'warn':'');
ipGroup('IP overview',[['Public IP',publicIp],['Detection source',publicSource],['IP version',publicIp.includes(':')?'IPv6':'IPv4'],['Country',d.country?.names?.en],['Country code',d.country?.iso_code],['City',d.city?.names?.en],['Region',Array.isArray(d.subdivisions)?d.subdivisions.map(s=>s?.names?.en||s?.iso_code):undefined],['Continent',d.continent?.names?.en||d.continent?.code],['Postal code',d.postal?.code],['Latitude',l.latitude],['Longitude',l.longitude],['Accuracy radius (km)',l.accuracy_radius],['Time zone',l.time_zone],['ISP',t.isp],['Organization',t.organization],['ASN',t.autonomous_system_number],['ASN organization',t.autonomous_system_organization],['Connection type',t.connection_type],['Verdict',i.summary?.verdict],['Risk score / 100',i.risk?.score],['Risk level',i.risk?.level],['VPN',f.is_vpn],['Proxy',f.is_proxy],['Tor',f.is_tor],['Hosting',f.is_hosting],['Malicious',f.is_malicious]]);
ipGroup('Security & network signals',[['Description',i.summary?.description],['Anonymous',f.is_anonymous],['Relay',f.is_relay],['Network service',f.is_network_service],['Public DNS',i.network_services?.is_public_dns],['Public DoH',i.network_services?.is_public_doh],['Scanner',i.network_services?.is_scanner],['Threat score',i.security?.threat_score],['Threat types',i.security?.threat_types],['Confidence',i.security?.confidence],['Tags',i.tags],['Source count',i.evidence?.source_count],['Signal count',i.evidence?.signal_count],['Last seen',i.evidence?.last_seen]]);
for(const [k,v] of Object.entries(d)){if(k==='intelligence'&&v&&typeof v==='object'&&!Array.isArray(v)){for(const [ik,iv] of Object.entries(v))ipGroup('Intelligence / '+fieldLabel(ik),flatten(iv,fieldLabel(ik)),false)}else ipGroup(fieldLabel(k),flatten(v,fieldLabel(k)),false)}
show('ip-raw',JSON.stringify(d,null,2));$('ip-raw-wrap').hidden=false;show('ip-status','Lookup complete — all returned fields displayed.');
}catch(err){if(!publicIp){show('public-ip','Unavailable');show('ip-source','No verified public IP. WebRTC may still show a separate public candidate.')}show('ip-status','Lookup unavailable: '+err.message)}finally{b.disabled=false}};
$('browser-run').onclick=()=>{const n=navigator,ua=n.userAgent;const browser=ua.match(/Edg\/([\d.]+)/)?['Edge',ua.match(/Edg\/([\d.]+)/)[1]]:ua.match(/Firefox\/([\d.]+)/)?['Firefox',ua.match(/Firefox\/([\d.]+)/)[1]]:ua.match(/Chrome\/([\d.]+)/)?['Chrome',ua.match(/Chrome\/([\d.]+)/)[1]]:ua.match(/Version\/([\d.]+).*Safari/)?['Safari',ua.match(/Version\/([\d.]+).*Safari/)[1]]:['Unknown','Unavailable'];rows('browser-results',[
['Browser',browser[0]],['Reported version',browser[1]],['Operating system / platform',n.userAgentData?.platform||n.platform],['Device type',n.userAgentData?.mobile===undefined?(/Mobi|Android/i.test(ua)?'Mobile (estimated)':'Desktop / other (estimated)'):n.userAgentData.mobile?'Mobile':'Desktop / other'],['User agent',ua],['Screen resolution',screen.width+' × '+screen.height],['Viewport',innerWidth+' × '+innerHeight],['Pixel ratio',devicePixelRatio],['Color depth',screen.colorDepth+' bits'],['Logical CPU threads',n.hardwareConcurrency],['Reported RAM (GB)',n.deviceMemory],['Language',n.language],['Preferred languages',n.languages],['Browser time zone',Intl.DateTimeFormat().resolvedOptions().timeZone],['UTC offset (minutes)',-new Date().getTimezoneOffset()],['Cookies enabled',n.cookieEnabled],['Do Not Track',n.doNotTrack],['Global Privacy Control',n.globalPrivacyControl],['Secure context',window.isSecureContext],['WebRTC supported',typeof RTCPeerConnection==='function'],['Online',n.onLine]]);show('browser-status','Local inspection complete.')};
function ipv6Key(addr){if(!/^[0-9a-f:]+$/i.test(addr)||!addr.includes(':'))return null;const halves=addr.toLowerCase().split('::');if(halves.length>2)return null;const a=halves[0]?halves[0].split(':'):[],b=halves[1]?halves[1].split(':'):[];const missing=8-a.length-b.length;if(halves.length===1&&missing!==0||halves.length===2&&missing<1)return null;const p=[...a,...Array(halves.length===2?missing:0).fill('0'),...b];if(p.length!==8||p.some(x=>!/^[0-9a-f]{1,4}$/.test(x)))return null;return p.map(x=>x.padStart(4,'0')).join(':')}
function key(addr){return ipv6Key(addr)||addr.toLowerCase()}
function addressKind(a){if(/\.local\.?$/i.test(a))return 'mDNS masked';if(a.includes(':')){const k=ipv6Key(a);if(!k)return 'unknown';if(/^0000:0000:0000:0000:0000:ffff:/.test(k)){const p=k.split(':');return addressKind([parseInt(p[6].slice(0,2),16),parseInt(p[6].slice(2),16),parseInt(p[7].slice(0,2),16),parseInt(p[7].slice(2),16)].join('.'))}if(/^[23]/.test(k)&&!/^2001:0db8:/.test(k))return 'public';return 'local / special'}if(!/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(a))return 'unknown';const p=a.split('.').map(Number);if(p.length!==4||p.some(x=>!Number.isInteger(x)||x<0||x>255))return 'unknown';const [x,y,z]=p;if(x===0||x===10||x===127||x>=224||(x===169&&y===254)||(x===172&&y>=16&&y<=31)||(x===192&&y===168)||(x===100&&y>=64&&y<=127)||(x===192&&y===0&&(z===0||z===2))||(x===198&&(y===18||y===19||y===51&&z===100))||(x===203&&y===0&&z===113))return 'local / special';return 'public'}
$('rtc-run').onclick=async()=>{const b=$('rtc-run'),root=$('rtc-results');b.disabled=true;root.replaceChildren();show('rtc-status','Gathering ICE candidates…');show('rtc-verdict','');let pc,timer,finished=false,problem=false;const seen=new Set(),publics=new Set();try{if(typeof RTCPeerConnection!=='function')throw Error('WebRTC unavailable in this browser');pc=new RTCPeerConnection({iceServers:[{urls:'stun:stun.l.google.com:19302'}]});pc.createDataChannel('self-test');const done=new Promise(resolve=>{const finish=()=>{if(!finished){finished=true;resolve()}};timer=setTimeout(finish,10000);pc.onicecandidateerror=()=>{problem=true};pc.onicegatheringstatechange=()=>{if(pc.iceGatheringState==='complete')finish()};pc.onicecandidate=ev=>{if(!ev.candidate){finish();return}const c=ev.candidate,parts=c.candidate.split(/\s+/);const addr=c.address||parts[4],type=c.type||parts[7],protocol=c.protocol||parts[2];if(!addr)return;const id=[addr,type,protocol].join('|');if(seen.has(id))return;seen.add(id);const kind=addressKind(addr);tableRow(root,[addr,type+' / '+kind,protocol]);if(kind==='public'&&type!=='relay')publics.add(addr)}});await pc.setLocalDescription(await pc.createOffer());await done;const comparisonIp=publicSource==='browser'?publicIp:'';const comparable=!!comparisonIp;const family=a=>a.includes(':')?6:4;const sameFamily=[...publics].filter(a=>comparable&&family(a)===family(comparisonIp));const different=sameFamily.filter(a=>key(a)!==key(comparisonIp));const otherFamily=[...publics].filter(a=>comparable&&family(a)!==family(comparisonIp));const incomplete=pc.iceGatheringState!=='complete'||problem;show('rtc-status',incomplete?'Partial gathering / STUN error':seen.size+' candidate(s) observed');show('rtc-verdict',!comparable?'Inconclusive: no independently observed browser HTTPS IP. Server egress is not a browser leak baseline.':different.length?'Different same-family public candidate(s): '+different.join(', ')+'. Check whether these belong to your expected VPN route.':otherFamily.length?'Additional IP family observed: '+otherFamily.join(', ')+'. A separate HTTPS observation for that family is needed before determining a mismatch.':sameFamily.length&&!incomplete?'Observed public candidates match the observed browser HTTPS address. This is not a guarantee of no leaks.':'Inconclusive: no complete public candidate comparison.')}catch(err){show('rtc-status',err.message)}finally{clearTimeout(timer);if(pc)pc.close();b.disabled=false}};
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
$('dns-run').onclick=async()=>{const b=$('dns-run');b.disabled=true;$('dns-table').replaceChildren();show('dns-status','Creating DNS test…');try{const s=await request('?dns_start=1',{method:'POST',headers:{'X-Privacy-Check':'1'},signal:AbortSignal.timeout(15000)});if(!/^[a-zA-Z0-9-]{1,64}$/.test(s.id||''))throw Error('Unexpected test ID');show('dns-status','Resolving 10 one-time DNS names…');await Promise.allSettled(Array.from({length:10},(_,i)=>fetch('https://'+(i+1)+'.'+s.id+'.bash.ws/',{mode:'no-cors',credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(4500)})));await wait(1200);let list=[];for(let i=0;i<4;i++){const result=await request('https://bash.ws/dnsleak/test/'+encodeURIComponent(s.id)+'?json=2',{credentials:'omit',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(7000)});if(!Array.isArray(result))throw Error('Unexpected DNS response');list=result.filter(r=>r&&r.type==='dns'&&typeof r.ip==='string');if(list.length)break;await wait(1400)}for(const r of list)tableRow($('dns-table'),[r.ip,r.asn||r.isp||r.organization,[r.city_name,r.region_name].filter(Boolean).join(', '),r.country_name||r.country]);show('dns-status',list.length?list.length+' resolver record(s) observed.':'No resolvers returned — inconclusive. Try the standalone test.')}catch(err){show('dns-status','DNS provider unavailable: '+err.message+'. Use the standalone test.')}finally{b.disabled=false}};
$('all-run').onclick=async()=>{const b=$('all-run');b.disabled=true;show('all-status','Running selected self-tests…');try{$('browser-run').click();if(!$('ip-run').disabled)await $('ip-run').onclick();await Promise.allSettled([$('rtc-run').disabled?null:$('rtc-run').onclick(),$('dns-run').disabled?null:$('dns-run').onclick()]);show('all-status','Test requests finished. Review individual results, including unavailable or inconclusive tests.')}finally{b.disabled=false}};
$('browser-run').click();
</script></body></html>
