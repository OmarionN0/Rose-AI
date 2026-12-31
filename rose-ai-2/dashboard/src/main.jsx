import React, { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { Activity, ArrowUpRight, Bot, BrainCircuit, Check, CheckCircle2, ChevronRight, CircleDot, Command, Cpu, Fingerprint, KeyRound, LockKeyhole, Mail, Menu, MessageCircle, Orbit, PanelLeftClose, RefreshCw, Search, Send, ShieldCheck, Sparkles, Terminal, WandSparkles, X, XCircle } from 'lucide-react';
import './style.css';
import NetworkLab from './NetworkLab.jsx';

const starters = [
  { icon: BrainCircuit, label: 'Explore an idea', prompt: 'Help me brainstorm an innovative software project.' },
  { icon: ShieldCheck, label: 'Security insight', prompt: 'Explain how a zero-trust security architecture works.' },
  { icon: Terminal, label: 'Build something', prompt: 'Help me design a clean Python API architecture.' },
  { icon: Sparkles, label: 'Learn something', prompt: 'Teach me a useful computer science concept with an example.' },
];

function App() {
  const [token, setToken] = useState('');
  const [devNoAuth, setDevNoAuth] = useState(false);
  const needsToken = !token && !devNoAuth;
  const [draft, setDraft] = useState('');
  const [busy, setBusy] = useState(false);
  const [messages, setMessages] = useState([]);
  const [approvals, setApprovals] = useState([]);
  const [error, setError] = useState('');
  const [active, setActive] = useState('workspace');
  const [sidebar, setSidebar] = useState(false);
  const [settings, setSettings] = useState(false);
  const [health, setHealth] = useState('checking');
  const [tilt, setTilt] = useState({ x: 0, y: 0 });
  const [flightKey, setFlightKey] = useState(0);
  const [socTab, setSocTab] = useState('ip');
  const [ops, setOps] = useState(null);
  const [opsFile, setOpsFile] = useState(null);
  const [opsTitle, setOpsTitle] = useState('');
  const [opsAnalysisId, setOpsAnalysisId] = useState('');
  const [opsSeverity, setOpsSeverity] = useState('low');
  const [opsCaseStatus, setOpsCaseStatus] = useState('investigating');
  const [opsCaseNote, setOpsCaseNote] = useState('');
  const [opsCaseDetails, setOpsCaseDetails] = useState({});
  async function updateOpsCase(id) {
    try { await request('/soc/operations/cases/'+id+'/update',{method:'POST',body:JSON.stringify({status:opsCaseStatus,note:opsCaseNote})});await refreshOps(); }
    catch(e){setError(e.message);}
  }
  async function linkOpsCase(id) {
    if(!opsAnalysisId){setError('Select a capture analysis before linking a case.');return;}
    try{await request('/soc/operations/cases/'+id+'/link-analysis',{method:'POST',body:JSON.stringify({analysis_id:Number(opsAnalysisId)})});await refreshOps();}
    catch(e){setError(e.message);}
  }
  async function showOpsReport(id) {
    try {const data=await request('/soc/operations/cases/'+id+'/report');setOpsCaseDetails(prev=>({...prev,[id]:JSON.stringify(data,null,2)}));}
    catch(e){setError(e.message);}
  }
  async function reviewOpsCase(id) {
    try {const data=await request('/soc/operations/ai/review',{method:'POST',body:JSON.stringify({case_id:id})});setOpsCaseDetails(prev=>({...prev,[id]:data.answer}));}
    catch(e){setError(e.message);}
  }
  const [opsQuestion, setOpsQuestion] = useState('');
  const [opsAnswer, setOpsAnswer] = useState('');
  async function refreshOps() {
    try { setOps(await request('/soc/operations/overview')); setError(''); }
    catch(e) { setError(e.message); }
  }
  async function importOps(e) {
    e.preventDefault();
    if (!opsFile || opsFile.size > 4194304) { setError('Choose a capture up to 4 MiB.'); return; }
    try {
      const bytes = new Uint8Array(await opsFile.arrayBuffer());
      let binary = '';
      for (let i=0; i<bytes.length; i+=8192) binary += String.fromCharCode(...bytes.subarray(i,i+8192));
      const result=await request('/soc/operations/analyze',{method:'POST',body:JSON.stringify({filename:opsFile.name,content_base64:btoa(binary)})});
      setOpsAnalysisId(String(result.analysis_id));
      await refreshOps();
    } catch(e) { setError(e.message); }
  }
  async function createOpsCase(e) {
    e.preventDefault();
    try {
      await request('/soc/operations/cases',{method:'POST',body:JSON.stringify({title:opsTitle,severity:opsSeverity,analysis_id:opsAnalysisId?Number(opsAnalysisId):null})});
      setOpsTitle(''); await refreshOps();
    } catch(e) { setError(e.message); }
  }
  async function askOps(e) {
    e.preventDefault();
    try {
      setOpsAnswer('');setError('');
      const response = await fetch('/api/soc/analyst/stream',{method:'POST',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},body:JSON.stringify({question:opsQuestion,analysis_id:opsAnalysisId?Number(opsAnalysisId):null})});
      if (!response.ok) throw Error('Analyst unavailable');
      if (!response.body) throw Error('Streaming unavailable');
      const reader=response.body.getReader(), decoder=new TextDecoder();
      let pending='';
      while(true){
        const {done,value}=await reader.read();
        pending+=decoder.decode(value||new Uint8Array(),{stream:!done});
        const lines=pending.split(String.fromCharCode(10));pending=lines.pop();
        if(done&&pending.trim()){lines.push(pending);pending='';}
        for(const line of lines){if(!line.trim())continue;const item=JSON.parse(line);
          if(item.error)throw Error(item.error);
          if(item.token)setOpsAnswer(prev=>prev+item.token);}
        if(done)break;
      }
    } catch(e) { setError(e.message); }
  }
  const [correlation, setCorrelation] = useState(null);
  const [baselineMac, setBaselineMac] = useState('');
  const [baselineIp, setBaselineIp] = useState('');
  const [baselineAlias, setBaselineAlias] = useState('');
  const [investigationStatus, setInvestigationStatus] = useState('investigating');
  const [investigationNote, setInvestigationNote] = useState('');
  async function refreshCorrelation() {
    if (needsToken) { setSettings(true); return; }
    try { setCorrelation(await request('/soc/correlation/overview')); setError(''); }
    catch(e) { setError(e.message); }
  }
  async function saveBaseline(e) {
    e.preventDefault();
    if (needsToken) { setSettings(true); return; }
    if (!window.confirm('Record this manual device baseline? This does not verify ownership or trust.')) return;
    try {
      await request('/soc/correlation/baseline',{method:'POST',body:JSON.stringify({mac:baselineMac,address:baselineIp,alias:baselineAlias})});
      await refreshCorrelation();
    } catch(e) { setError(e.message); }
  }
  async function saveInvestigation(mac) {
    if (needsToken) { setSettings(true); return; }
    try {
      await request('/soc/correlation/investigation',{method:'POST',body:JSON.stringify({mac,status:investigationStatus,note:investigationNote})});
      await refreshCorrelation();
    } catch(e) { setError(e.message); }
  }
  const [packetFile, setPacketFile] = useState(null);
  const [packetResult, setPacketResult] = useState(null);
  const [packetHistory, setPacketHistory] = useState([]);
  const [packetBusy, setPacketBusy] = useState(false);
  async function loadPacketHistory() {
    if (needsToken) { setSettings(true); return; }
    try { const data = await request('/soc/packets/history'); setPacketHistory(data.analyses || []); setError(''); }
    catch (e) { setError(e.message); }
  }
  async function analyzePacketFile(e) {
    e.preventDefault();
    if (needsToken) { setSettings(true); return; }
    if (!packetFile) { setError('Choose a PCAP or PCAPNG file.'); return; }
    if (packetFile.size > 4*1024*1024) { setError('Capture must be 4 MiB or smaller.'); return; }
    setPacketBusy(true); setError('');
    try {
      const bytes = new Uint8Array(await packetFile.arrayBuffer());
      let binary = '';
      for (let i=0; i<bytes.length; i+=8192) binary += String.fromCharCode(...bytes.subarray(i,i+8192));
      const result = await request('/soc/packets/analyze',{method:'POST',body:JSON.stringify({filename:packetFile.name,content_base64:btoa(binary)})});
      setPacketResult(result);
      await loadPacketHistory();
    } catch(e) { setError(e.message); } finally { setPacketBusy(false); }
  }
  const [networkInfo, setNetworkInfo] = useState(null);
  const [ghostInfo, setGhostInfo] = useState(null);
  async function refreshNetworkIntelligence() {
    if (needsToken) { setSettings(true); return; }
    try {
      const [network, ghost] = await Promise.all([request('/soc/network/local'),request('/soc/ghost/assessment')]);
      setNetworkInfo(network); setGhostInfo(ghost); setError('');
    } catch (e) { setError(e.message); }
  }
  const [kaliTarget, setKaliTarget] = useState('127.0.0.1');
  const [kaliStatus, setKaliStatus] = useState(null);
  const [kaliHistory, setKaliHistory] = useState([]);
  const [kaliBusy, setKaliBusy] = useState(false);
  const [kaliAnalysis, setKaliAnalysis] = useState({});
  const [kaliComparisons, setKaliComparisons] = useState({});
  const [kaliAnalyzing, setKaliAnalyzing] = useState(null);
  async function analyzeKaliScan(scanId) {
    if (needsToken) { setSettings(true); return; }
    setKaliAnalyzing(scanId); setError('');
    try {
      const result = await request('/soc/kali/analyze', {method:'POST',body:JSON.stringify({scan_id:scanId})});
      setKaliAnalysis(prev => ({...prev,[scanId]:result}));
    } catch (e) { setError(e.message); } finally { setKaliAnalyzing(null); }
  }
  async function compareKaliScan(scanId) {
    if (needsToken) { setSettings(true); return; }
    try {
      const result = await request('/soc/kali/compare/'+encodeURIComponent(scanId));
      setKaliComparisons(prev => ({...prev,[scanId]:result}));
      setError('');
    } catch (e) { setError(e.message); }
  }

  async function refreshKali() {
    if (needsToken) { setSettings(true); return; }
    try {
      const [status, history] = await Promise.all([request('/soc/kali/status'), request('/soc/kali/history')]);
      setKaliStatus(status); setKaliHistory(history.scans || []); setError('');
    } catch (e) { setError(e.message); }
  }
  async function runKaliScan(e) {
    e.preventDefault();
    if (needsToken) { setSettings(true); return; }
    if (!window.confirm('Run an active Nmap scan against ' + kaliTarget + '? Confirm you own or are authorized to test this host.')) return;
    setKaliBusy(true); setError('');
    try {
      await request('/soc/kali/scan', {method:'POST', body:JSON.stringify({target:kaliTarget})});
      await refreshKali();
    } catch (e) { setError(e.message); } finally { setKaliBusy(false); }
  }
  const [socIp, setSocIp] = useState('192.168.1.1');
  const [socResult, setSocResult] = useState(null);
  const [socLoading, setSocLoading] = useState(false);
  const [socEvents, setSocEvents] = useState([]);
  const [windowsTelemetry, setWindowsTelemetry] = useState(null);
  const [windowsAssessment, setWindowsAssessment] = useState(null);
  const [windowsDevices, setWindowsDevices] = useState([]);
  const [windowsAnomalies, setWindowsAnomalies] = useState([]);
  const [windowsHistory, setWindowsHistory] = useState([]);
  const [intelligenceDevices, setIntelligenceDevices] = useState([]);
  const [intelligenceAlerts, setIntelligenceAlerts] = useState([]);
  const [intelligenceAnalytics, setIntelligenceAnalytics] = useState(null);
  const [detectionSettings, setDetectionSettings] = useState({enabled:true,minimum_severity:'info'});
  const [analystQuestion, setAnalystQuestion] = useState('');
  const [analystAnswer, setAnalystAnswer] = useState('');
  const [analystStale, setAnalystStale] = useState(false);
  const [analystBusy, setAnalystBusy] = useState(false);
  async function refreshIntelligence() {
    const [d,a,stats,settings] = await Promise.all([
      request('/soc/intelligence/devices'),request('/soc/intelligence/alerts'),
      request('/soc/intelligence/analytics'),request('/soc/intelligence/settings')
    ]);
    setIntelligenceDevices(d.devices||[]);
    setIntelligenceAlerts(a.alerts||[]);
    setIntelligenceAnalytics(stats);
    setDetectionSettings(settings);
  }
  async function labelIntelligenceDevice(mac, currentAlias, currentTrusted) {
    const alias = window.prompt('Name this device', currentAlias || '');
    if (!alias || !alias.trim()) return;
    try {
      await request('/soc/intelligence/devices/label',{method:'POST',body:JSON.stringify({mac,alias:alias.trim(),trusted:currentTrusted})});
      await refreshIntelligence();
    } catch(e) { setError(e.message); }
  }
  async function triageIntelligenceAlert(id,status) {
    try {
      await request('/soc/intelligence/alerts/triage',{method:'POST',body:JSON.stringify({observation_id:id,status,note:''})});
      await refreshIntelligence();
    } catch(e) { setError(e.message); }
  }
  async function askSocAnalyst() {
    if(!analystQuestion.trim()) return;
    setAnalystBusy(true);setAnalystAnswer('');
    try { const r=await request('/soc/intelligence/analyst',{method:'POST',body:JSON.stringify({question:analystQuestion})});setAnalystAnswer(r.answer);setAnalystStale(!!r.telemetry_stale); }
    catch(e){setError(e.message);} finally{setAnalystBusy(false);}
  }
  const [windowsFilter, setWindowsFilter] = useState('');
  const [socForm, setSocForm] = useState({protocol:'tcp',port:'443',direction:'outbound',expected:'allow',observed:'unknown',tunnel_up:true,public_ip_before:'1.1.1.1',public_ip_after:'1.1.1.1',dns_resolvers:'',flows:'[{"source":"192.168.1.10","destination":"1.1.1.1","protocol":"tcp","bytes":2048}]',category:'network',severity:'info',source:'',destination:'',summary:''});
  const setSocField = (name, value) => setSocForm(s => ({...s,[name]:value}));
  async function socCall(path, payload) {
    if (needsToken) { setSettings(true); return; }
    setSocLoading(true); setError('');
    try { setSocResult(await request('/soc/'+path,{method:'POST',body:JSON.stringify(payload)})); if(path==='events') await socRefresh(); }
    catch(e) { setError(e.message); } finally { setSocLoading(false); }
  }
  async function windowsRefresh() { if(needsToken){setSettings(true);return;} try {const [snapshot, assessment, devices, anomalies, history] = await Promise.all([request('/soc/windows/latest'),request('/soc/windows/assessment'),request('/soc/windows/devices'),request('/soc/windows/anomalies'),request('/soc/windows/history')]);setWindowsTelemetry(snapshot);setWindowsAssessment(assessment);setWindowsDevices(devices.devices||[]);setWindowsAnomalies(anomalies.observations||[]);setWindowsHistory(history.snapshots||[]);await refreshIntelligence();setError('');}catch(e){setError(e.message);} }
  async function socRefresh() {
    if (needsToken) { setSettings(true); return; }
    try { setSocEvents(await request('/soc/events')); } catch(e) { setError(e.message); }
  }
  function socSubmit(e) {
    e.preventDefault();
    if(socTab==='ip') return socCall('ip',{address:socIp});
    if(socTab==='firewall') return socCall('firewall/evaluate',{protocol:socForm.protocol,port:Number(socForm.port),direction:socForm.direction,expected:socForm.expected,observed:socForm.observed});
    if(socTab==='vpn') return socCall('vpn/evaluate',{tunnel_up:socForm.tunnel_up,public_ip_before:socForm.public_ip_before,public_ip_after:socForm.public_ip_after,dns_resolvers:socForm.dns_resolvers.split(',').map(s=>s.trim()).filter(Boolean)});
    if(socTab==='traffic') {try{return socCall('traffic/summarize',{flows:JSON.parse(socForm.flows)});}catch(e){setError('Enter a valid JSON array of flows.');return;}}
    if(socTab==='events') return socCall('events',{category:socForm.category,severity:socForm.severity,source:socForm.source,destination:socForm.destination,summary:socForm.summary});
  }
  const endRef = useRef(null);

  useEffect(() => { endRef.current?.scrollIntoView({ behavior: 'smooth' }); }, [messages, busy]);
  useEffect(() => {
    fetch('/api/health').then(r => { if (!r.ok) throw Error(); return r.json(); }).then(data => { setHealth('online'); setDevNoAuth(!!data.dev_no_auth); }).catch(() => setHealth('offline'));
  }, []);

  async function request(path, options = {}) {
    const response = await fetch('/api' + path, { ...options, headers: { ...(token ? {Authorization: 'Bearer ' + token} : {}), 'Content-Type': 'application/json', ...(options.headers || {}) } });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw Error(typeof data.detail === 'string' ? data.detail : 'Request failed');
    return data;
  }
  async function send(e) {
    e?.preventDefault();
    if (needsToken || !draft.trim() || busy) { if (needsToken) setSettings(true); return; }
    const text = draft.trim(); setDraft(''); setError(''); setBusy(true);
    setMessages(m => [...m, { role: 'user', content: text }]);
    try {
      const result = await request('/chat', { method: 'POST', body: JSON.stringify({ message: text }) });
      setMessages(m => [...m, { role: 'assistant', content: result.answer }]);
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  }
  async function refresh() {
    if (needsToken) { setSettings(true); return; }
    try { setApprovals(await request('/approvals')); setError(''); } catch (err) { setError(err.message); }
  }
  async function decide(item, approve) {
    try {
      await request('/approvals/' + encodeURIComponent(item.id) + '/decision', { method: 'POST', body: JSON.stringify({ digest: item.digest, approve }) });
      await refresh();
    } catch (err) { setError(err.message); }
  }
  function start(prompt) { setDraft(prompt); document.getElementById('chat-input')?.focus(); }
  function navigate(page) { setActive(page); setSidebar(false); if (page === 'approvals') refresh(); if(page === 'soc') {socRefresh();windowsRefresh();} }
  const pending = approvals.filter(a => a.status === 'pending').length;

  return <div className="app">
    <div className="phoenix-flight" key={flightKey} aria-hidden="true"><div className="flight-trail"/><div className="flight-embers"/><img src="/phoenix-sigil.webp" alt=""/></div><div className="ambient ambient-a" /><div className="ambient ambient-b" /><div className="noise" /><div className="cosmic-veil" aria-hidden="true"/><div className="depth-grid" aria-hidden="true"/>
    <aside className={'sidebar ' + (sidebar ? 'sidebar-open' : '')}>
      <div className="brand"><div className="brand-symbol"><Orbit size={23} strokeWidth={1.65}/></div><div className="brand-copy"><strong>R.O.S.E.</strong><span>INTELLIGENCE OS <i>2.0</i></span></div><button className="icon-btn close-sidebar" onClick={() => setSidebar(false)} aria-label="Close navigation"><PanelLeftClose size={19}/></button></div>
      <div className="side-label">WORKSPACE</div>
      <nav className="nav">
        <button className={active === 'workspace' ? 'nav-item selected' : 'nav-item'} onClick={() => navigate('workspace')}><MessageCircle size={18}/> AI Workspace <ChevronRight className="nav-arrow" size={15}/></button>
        <button className={active === 'soc' ? 'nav-item selected' : 'nav-item'} onClick={() => navigate('soc')}><ShieldCheck size={18}/> Cybersecurity SOC <ChevronRight className="nav-arrow" size={15}/></button>
        <button className={active === 'approvals' ? 'nav-item selected' : 'nav-item'} onClick={() => navigate('approvals')}><Fingerprint size={18}/> Action approvals {pending > 0 && <span className="count">{pending}</span>}</button>
      </nav>
      <div className="side-label integrations-label">MODULES <span>COMING SOON</span></div>
      <div className="module-link"><Mail size={17}/> Communications <span className="module-dot"/></div>
      <div className="module-link"><Search size={17}/> Research agent <span className="module-dot"/></div>
      <div className="module-link"><Activity size={17}/> Career agent <span className="module-dot"/></div>
      <div className="sidebar-bottom"><div className="secure-card"><div className="secure-icon"><ShieldCheck size={17}/></div><div><strong>Private by design</strong><p>Local inference. SOC Lab isolated.</p></div></div><button className="account" onClick={() => setSettings(true)}><div className="avatar"><KeyRound size={17}/></div><div><strong>Local session</strong><span>{token ? 'Token configured' : 'Authentication required'}</span></div><ArrowUpRight size={16}/></button></div>
    </aside>
    {sidebar && <button className="mobile-scrim" onClick={() => setSidebar(false)} aria-label="Close menu"/>}
    <div className="main-area">
      <header className="topbar"><div className="top-left"><button className="icon-btn menu-toggle" onClick={() => setSidebar(true)} aria-label="Open navigation"><Menu size={21}/></button><span className="breadcrumb">ROSE <ChevronRight size={13}/> {active === 'workspace' ? 'Workspace' : active === 'soc' ? 'Cybersecurity SOC' : 'Approvals'}</span></div><div className="top-actions"><span className="model-chip"><span className="chip-light"/> QWEN3 4B <span className="chip-muted">/ LOCAL</span></span><span className={'health-chip ' + health}><span className="live-dot"/>{health === 'online' ? 'SYSTEM ONLINE' : health === 'checking' ? 'CHECKING' : 'API OFFLINE'}</span><button className="icon-btn settings-btn" onClick={() => setSettings(true)} aria-label="Connection settings"><KeyRound size={18}/></button></div></header>
      {active === 'soc' ? <main className="workspace soc-view">
        <div className="workspace-head"><div className="eyebrow"><span className="eyebrow-line"/> NETWORK DEFENSE SUITE · READ-ONLY</div><h1>Cybersecurity <span>command.</span></h1><p>Inspect IPs, evaluate firewall observations, review VPN routing, summarize flow records and log incidents. No active scans or blocking actions are performed.</p></div>
        <div className="soc-tabs">{[['ip','IP Intelligence'],['firewall','Firewall Lab'],['vpn','VPN Diagnostics'],['traffic','Traffic Inspector'],['packets','Packet Analysis'],['events','Event Log'],['windows','Windows Live'],['network','Network Discovery'],['ghost','Ghost Detection'],['correlation','SOC Correlation'],['operations','Threat Operations'],['kali','Kali Security Lab'],['hybrid','IP & Spoof Lab']].map(([id,label])=><button key={id} className={socTab===id?'soc-tab active':'soc-tab'} onClick={()=>{setSocTab(id);setSocResult(null);setError('');}}>{label}</button>)}</div>
        <section className="soc-card">
          <h2>{({ip:'IP Intelligence',firewall:'Firewall Rule Comparison',vpn:'VPN Observation Review',traffic:'Traffic Flow Summary',packets:'Offline Packet Analysis',events:'Security Event Log',windows:'Windows Host Telemetry',network:'Network Discovery',ghost:'Ghost Detection',correlation:'SOC Correlation',operations:'Threat Operations',kali:'Kali Security Lab',hybrid:'IP & Spoofing Lab'})[socTab]}</h2>
          <p className="soc-hint">All data is processed by your authenticated local backend. Only authorized lab data should be submitted.</p>
          {socTab==='hybrid'&&<NetworkLab request={request}/>}
          {socTab==='operations'&&<div className="soc-result">
            <h3>Offline threat operations</h3>
            <p>ARP and DNS anomalies, SYN volume, traffic spikes, incident cases and local AI. All findings require review.</p>
            <form onSubmit={importOps}><input type="file" accept=".pcap,.pcapng" onChange={e=>setOpsFile(e.target.files[0])}/><button>Analyze offline capture</button></form>
            <button onClick={refreshOps}>Refresh findings and cases</button>
            <form onSubmit={createOpsCase}><input value={opsTitle} onChange={e=>setOpsTitle(e.target.value)} placeholder="New investigation title" required/>
              <select value={opsSeverity} onChange={e=>setOpsSeverity(e.target.value)}><option value="info">Info</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option></select>
              <select value={opsAnalysisId} onChange={e=>setOpsAnalysisId(e.target.value)}><option value="">No linked analysis</option>{(ops?.analyses||[]).map(a=><option key={a.id} value={a.id}>Analysis #{a.id}: {a.filename}</option>)}</select>
              <button>Create case</button></form>
            <label>Update status<select value={opsCaseStatus} onChange={e=>setOpsCaseStatus(e.target.value)}><option value="open">Open</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="dismissed">Dismissed</option></select></label>
            <label>Investigation note<input value={opsCaseNote} onChange={e=>setOpsCaseNote(e.target.value)} maxLength={1000}/></label>
            <p>Analyst context: {opsAnalysisId?'Analysis #'+opsAnalysisId:'No capture selected; general guidance only'}</p>
            <form onSubmit={askOps}><input value={opsQuestion} onChange={e=>setOpsQuestion(e.target.value)} placeholder="Ask local defensive analyst" required/><button>Stream analyst response</button></form>
            <pre style={{whiteSpace:'pre-wrap'}}>{opsAnswer}</pre>
            {(ops?.analyses||[]).map(a=><div className="soc-event" key={a.id}><strong>{a.filename}: {a.packet_count} packets</strong>
              <small>Peak: {a.peak_packets_per_second} packets/s · Protocols: {JSON.stringify(a.protocols)}</small>
              <small>Timeline: {(a.timeline||[]).slice(0,30).map(t=>t.packets).join(' · ')||'No packet samples'} (packets per second, first 30 buckets)</small>
              {a.findings.map((f,i)=><small key={i}>{f.kind}: {f.explanation}</small>)}</div>)}
            {(ops?.cases||[]).map(c=><div className="soc-event" key={c.id}><strong>Case {c.id}: {c.title}</strong><small>{c.status} · {c.severity} · linked analysis {c.analysis_id||'none'}</small>
              <button onClick={()=>updateOpsCase(c.id)}>Update case</button>
              <button onClick={()=>linkOpsCase(c.id)}>Link selected analysis</button>
              <button onClick={()=>showOpsReport(c.id)}>View JSON report</button>
              <button onClick={()=>reviewOpsCase(c.id)}>Local AI case review</button>
              {opsCaseDetails[c.id]&&<pre style={{whiteSpace:'pre-wrap',overflowWrap:'anywhere'}}>{opsCaseDetails[c.id]}</pre>}</div>)}
          </div>}
          {socTab==='correlation'&&<div className="soc-result">
            <div className="soc-events-title"><strong>Device baselines and offline evidence correlation</strong><button onClick={refreshCorrelation}>Refresh correlation</button></div>
            <p>Manual baselines are assertions, not proof of device identity. Packet IP matches are not verified attribution.</p>
            <form onSubmit={saveBaseline}>
              <label>MAC address<input value={baselineMac} onChange={e=>setBaselineMac(e.target.value)} placeholder="AA:BB:CC:DD:EE:FF" required/></label>
              <label>Baseline IP<input value={baselineIp} onChange={e=>setBaselineIp(e.target.value)} placeholder="192.168.56.10" required/></label>
              <label>Device alias<input value={baselineAlias} onChange={e=>setBaselineAlias(e.target.value)} placeholder="Lab workstation"/></label>
              <button type="submit">Record manual baseline</button>
            </form>
            {correlation&&<div>
              <p>{correlation.baselines.length} baselines · {correlation.packet_links.length} packet/IP links · {correlation.findings.length} observations</p>
              {correlation.baselines.map(b=><div className="soc-event" key={b.mac}><strong>{b.alias||b.mac}</strong><small>{b.mac} · baseline IP {b.address}</small>
                <button onClick={()=>{setBaselineMac(b.mac);setBaselineIp(b.address);setBaselineAlias(b.alias);}}>Edit in form</button>
                <button onClick={()=>saveInvestigation(b.mac)}>Record investigation update</button></div>)}
              <label>Investigation status<select value={investigationStatus} onChange={e=>setInvestigationStatus(e.target.value)}><option value="open">Open</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="dismissed">Dismissed</option></select></label>
              <label>Investigation note<input value={investigationNote} onChange={e=>setInvestigationNote(e.target.value)}/></label>
              {correlation.findings.map((f,i)=><div className="soc-event" key={i}><strong>{f.kind} · {f.address}</strong><small>{f.explanation}</small></div>)}
              {correlation.packet_links.slice(0,50).map((link,i)=><div className="soc-event" key={i}><strong>{link.address} · {link.filename}</strong><small>{link.baseline_candidates.length} baseline candidate(s). {link.explanation}</small></div>)}
              {correlation.investigations.map(item=><div className="soc-event" key={item.id}><strong>{item.mac} · {item.status}</strong><small>{item.note||'No note'}</small></div>)}
              <small>{correlation.note}</small>
            </div>}
          </div>}
          {socTab==='packets'&&<div className="soc-result">
            <strong>Offline PCAP / PCAPNG Inspector</strong>
            <p>Analyze up to 4 MiB of authorized capture data. Metadata only; no live capture or packet payload storage.</p>
            <form onSubmit={analyzePacketFile}>
              <input type="file" accept=".pcap,.pcapng" onChange={e=>setPacketFile(e.target.files?.[0]||null)}/>
              <button type="submit" disabled={packetBusy}>{packetBusy?'Analyzing...':'Analyze capture'}</button>
            </form>
            <button onClick={loadPacketHistory}>Refresh analysis history</button>
            {packetResult&&<div><p>{packetResult.packet_count} packets · {packetResult.duration_seconds}s · {packetResult.findings.length} observations</p>
              <p>Protocols: {JSON.stringify(packetResult.protocols)}</p>
              <p>DNS destination-port packets: {packetResult.dns_destination_port_53_packets}</p>
              {packetResult.findings.map((f,i)=><div className="soc-event" key={i}><strong>{f.kind} · {f.source}</strong><small>{f.explanation}</small></div>)}
              <small>{packetResult.note}</small>
            </div>}
            {packetHistory.slice(0,10).map((item)=><div className="soc-event" key={item.id}><strong>{item.filename} · {item.packet_count} packets</strong><small>{item.findings.length} observations · {new Date(item.created*1000).toLocaleString()}</small></div>)}
          </div>}
          {(socTab==='network'||socTab==='ghost')&&<div className="soc-result">
            <div className="soc-events-title"><strong>Passive network intelligence</strong><button onClick={refreshNetworkIntelligence}>Refresh observations</button></div>
            <p>No active probing or allowlist changes. Windows inventory depends on existing sensor snapshots.</p>
            {socTab==='network'&&<div>
              {!networkInfo&&<p>Select Refresh observations to read local Ubuntu WSL2 interfaces.</p>}
              {(networkInfo?.interfaces||[]).map((item,i)=><div className="soc-event" key={i}><strong>{item.name} · {item.state}</strong><small>MAC: {item.mac||'Unavailable'}</small>{item.addresses.map((a,j)=><small key={j}>{a.address}/{a.prefix} · {a.network}</small>)}</div>)}
              {(networkInfo?.default_routes||[]).map((route,i)=><p key={i}>Gateway: {route.gateway} via {route.interface}</p>)}
              {networkInfo&&<small>{networkInfo.note}</small>}
            </div>}
            {socTab==='ghost'&&<div>
              {!ghostInfo&&<p>Select Refresh observations to review the existing Windows device inventory.</p>}
              {ghostInfo&&<p>{ghostInfo.devices.length} historical device identities · {ghostInfo.unrecognized_count} unrecognized · {ghostInfo.findings.length} identity observations</p>}
              {(ghostInfo?.findings||[]).map((f,i)=><div className="soc-event" key={i}><strong>{f.kind} · {f.address||f.mac}</strong><small>{f.explanation}</small></div>)}
              {(ghostInfo?.devices||[]).map((d,i)=><div className="soc-event" key={i}><strong>{d.alias||d.hostname||d.address} · {d.classification}</strong><small>{d.address} · {d.mac} · seen {d.observations} time(s)</small></div>)}
              {ghostInfo&&<small>{ghostInfo.note}</small>}
            </div>}
          </div>}
          {socTab==='kali'&&<div className="soc-result">
            <div className="soc-events-title"><strong>Kali WSL2 · {kaliStatus?.available?'Nmap available':'Not checked'}</strong><button onClick={refreshKali}>Check connection / Refresh</button></div>
            <p>Active service discovery is limited to loopback or explicitly configured authorized IP ranges. Scans run in Kali WSL2, not Ubuntu.</p>
            {kaliStatus?.version&&<p>{kaliStatus.version}</p>}
            <form onSubmit={runKaliScan}><label htmlFor="kali-target">Authorized target IP</label><input id="kali-target" value={kaliTarget} onChange={e=>setKaliTarget(e.target.value)} placeholder="127.0.0.1" required/><button type="submit" disabled={kaliBusy}>{kaliBusy?'Scanning…':'Run authorized Nmap scan'}</button></form>
            <div className="soc-result"><strong>Scan history · {kaliHistory.length} recent</strong>
              {!kaliHistory.length&&<p>No scans recorded yet. Select Check connection / Refresh to load existing results.</p>}
              {kaliHistory.map(scan=><div className="soc-event" key={scan.id}><strong>{scan.target} · {new Date(scan.scanned_at*1000).toLocaleString()}</strong>
                {(scan.ports||[]).map((p,i)=><small key={i}>{p.port}/{p.protocol} · {p.state} · {p.service} {p.product}</small>)}
                <div><button type="button" disabled={kaliAnalyzing!==null} onClick={()=>analyzeKaliScan(scan.id)}>{kaliAnalyzing===scan.id?'Analyzing…':'Analyze with R.O.S.E.'}</button> <button type="button" onClick={()=>compareKaliScan(scan.id)}>Compare to previous</button></div>
                {kaliAnalysis[scan.id]&&<div className="soc-result"><strong>R.O.S.E. AI Analysis · {kaliAnalysis[scan.id].model}</strong><p style={{whiteSpace:'pre-wrap'}}>{kaliAnalysis[scan.id].analysis}</p><small>{kaliAnalysis[scan.id].note}</small></div>}
                {kaliComparisons[scan.id]&&<div className="soc-result"><strong>Changes since previous scan</strong><p>{kaliComparisons[scan.id].previous_scan_id?'Previous scan #'+kaliComparisons[scan.id].previous_scan_id:'No previous scan available'}</p><small>Newly open: {kaliComparisons[scan.id].newly_open.join(', ')||'None detected'}</small><small>Newly closed: {kaliComparisons[scan.id].newly_closed.join(', ')||'None detected'}</small><small>{kaliComparisons[scan.id].note}</small></div>}
                <small>Port and service observations are not proof of vulnerabilities.</small>
              </div>)}
            </div>
          </div>}
          {socTab==='windows'&&<div className="soc-result"><div className="soc-events-title"><strong>{windowsTelemetry?.connected?'Sensor reporting':'Sensor offline / stale'}</strong><button onClick={windowsRefresh}>Refresh</button></div><p>{windowsTelemetry?.hostname||'No Windows sensor has reported yet.'} · {windowsTelemetry?.connection_count??0} connections · {windowsTelemetry?.age_seconds??'—'} seconds since last snapshot</p><p>Read-only Windows TCP/UDP connection metadata. No packet contents, scanning, or firewall changes.</p><div className="soc-result"><strong>Device management · {intelligenceDevices.length} observed</strong><p>Assign friendly names. Trusted labels are manual and do not prove a device is safe.</p>{intelligenceDevices.slice(0,30).map((d,i)=><div className="soc-event" key={i}><strong>{d.alias||d.hostname||'Unknown device'} · {d.address}</strong><small>{d.mac} · {d.trusted?'Marked trusted':'Unverified'}</small><button onClick={()=>labelIntelligenceDevice(d.mac,d.alias,!!d.trusted)}>Rename</button><button onClick={async()=>{try{await request('/soc/intelligence/devices/label',{method:'POST',body:JSON.stringify({mac:d.mac,alias:d.alias||d.hostname||d.address,trusted:!d.trusted})});await refreshIntelligence();}catch(e){setError(e.message);}}}>{d.trusted?'Unmark trusted':'Mark trusted'}</button></div>)}</div><div className="soc-result"><strong>Detection display settings</strong><p>Changes filter displayed alerts only. Collection and rule evaluation continue.</p><label><input type="checkbox" checked={detectionSettings.enabled} onChange={async e=>{try{await request('/soc/intelligence/settings',{method:'POST',body:JSON.stringify({...detectionSettings,enabled:e.target.checked})});await refreshIntelligence();}catch(err){setError(err.message);}}}/> Show alerts</label><label>Minimum severity <select value={detectionSettings.minimum_severity} onChange={async e=>{try{await request('/soc/intelligence/settings',{method:'POST',body:JSON.stringify({...detectionSettings,minimum_severity:e.target.value})});await refreshIntelligence();}catch(err){setError(err.message);}}}>{['info','low','medium','high','critical'].map(v=><option key={v} value={v}>{v}</option>)}</select></label></div><div className="soc-result"><strong>Alert triage · {intelligenceAlerts.length} recent</strong>{intelligenceAlerts.slice(0,20).map(a=><div className="soc-event" key={a.id}><strong>{a.severity?.toUpperCase()||"INFO"} · {a.kind} · {a.subject}</strong><small>{a.description} · {a.status} · priority {a.score}/100 (not probability)</small><button onClick={()=>triageIntelligenceAlert(a.id,'acknowledged')}>Acknowledge</button><button onClick={()=>triageIntelligenceAlert(a.id,'dismissed')}>Dismiss</button><button onClick={()=>triageIntelligenceAlert(a.id,'open')}>Reopen</button></div>)}</div><div className="soc-result"><strong>Network analytics</strong><p>Latest snapshot processes: {intelligenceAnalytics?.top_processes?.map(p=>p[0]+' ('+p[1]+')').join(', ')||'No data'}</p><p>Protocols: {JSON.stringify(intelligenceAnalytics?.protocols||{})}</p><p>History samples: {intelligenceAnalytics?.timeline?.length||0}</p><div role="img" aria-label="Recent connection count history" style={{display:'flex',alignItems:'end',gap:3,height:110,marginTop:12,borderBottom:'1px solid #777'}}>{(intelligenceAnalytics?.timeline||[]).slice(-40).map((point,i,all)=><div key={i} title={new Date(point.time*1000).toLocaleString()+' · '+point.connections+' connections'} style={{flex:1,minWidth:2,height:Math.max(2,100*point.connections/Math.max(1,...all.map(p=>p.connections)))+'%',background:'currentColor',opacity:.65,borderRadius:'3px 3px 0 0'}} />)}</div><small>Connection records per snapshot (latest 40). Not bandwidth or packet volume.</small></div><div className="soc-result"><strong>Local AI security analyst</strong><p>Answers use summarized Windows telemetry and your configured local Ollama model. No commands are executed.</p><input value={analystQuestion} onChange={e=>setAnalystQuestion(e.target.value)} placeholder="What looks unusual in my connections?" /><button disabled={analystBusy} onClick={askSocAnalyst}>{analystBusy?'Analyzing...':'Ask R.O.S.E.'}</button>{analystStale&&<p>Warning: latest sensor snapshot is stale; analysis may not reflect current connections.</p>}{analystAnswer&&<p>{analystAnswer}</p>}</div><div className="soc-result"><strong>Recent activity · {windowsHistory.length} snapshots</strong><p>Historical connection and neighbor counts (up to 120 snapshots).</p>{windowsHistory.slice(-12).reverse().map((h,i)=><div className="soc-event" key={i}><span>{new Date(h.collected_at*1000).toLocaleString()}</span><strong>{h.connection_count} connections · {h.neighbor_count} neighbors</strong></div>)}</div><div className="soc-result"><strong>Baseline observations · {windowsAnomalies.length} recent</strong><p>First-seen activity is informational, not a malware verdict. Initial observations establish the baseline.</p>{windowsAnomalies.slice(0,20).map(a=><div className="soc-event" key={a.id}><span>{a.kind.replaceAll('_',' ')} · {new Date(a.created*1000).toLocaleString()}</span><strong>{a.subject}</strong><small>{a.description}</small></div>)}</div><div className="soc-result"><strong>Remembered network devices · {windowsDevices.length}</strong><p>Passive inventory based on observed IP/MAC pairs; names come from cached DNS when available.</p>{windowsDevices.slice(0,40).map((d,i)=><div className="soc-event" key={i}><span>{d.hostname||'Unknown device'} · seen {d.observations} times</span><strong>{d.address}</strong><small>MAC {d.mac} · first {new Date(d.first_seen*1000).toLocaleString()} · last {new Date(d.last_seen*1000).toLocaleString()}</small></div>)}</div><div className="soc-result"><strong>Local network devices · {windowsTelemetry?.neighbors?.length??0} cached neighbors</strong><p>Passive Windows neighbor cache only. Device names are not available unless your network provides a hostname; MAC addresses may be randomized.</p>{windowsTelemetry?.neighbors?.map((n,i)=><div className="soc-event" key={i}><span>{n.hostname||"Unknown device"}</span><strong>{n.address}</strong><small>MAC {n.mac_address} · Interface {n.interface_index}</small></div>)}</div><div className="soc-result"><strong>Connection security review · {windowsAssessment?.finding_count??0} observations</strong><p>{windowsAssessment?.note||'Refresh to load rule-based assessments.'}</p>{windowsAssessment?.findings?.map((f,i)=><div className="soc-event" key={i}><span>{f.severity.toUpperCase()} · {f.rule} · {f.process} (PID {f.pid})</span><strong>{f.destination}</strong><small>{f.explanation}</small></div>)}</div><label>Filter connections by process, PID, IP, port, protocol or state<input value={windowsFilter} onChange={e=>setWindowsFilter(e.target.value)} placeholder="Search connections"/></label>{windowsTelemetry?.truncated&&<p>Showing the first 200 connections; security assessment checks the complete snapshot.</p>}{windowsTelemetry?.connections?.length>0&&<div className="soc-connections">{windowsTelemetry.connections.filter(v=>[v.process_name,v.remote_hostname,v.pid,v.protocol,v.state,v.local_address,v.local_port,v.remote_address,v.remote_port].join(' ').toLowerCase().includes(windowsFilter.toLowerCase())).map((v,i)=><div key={i} className="soc-event"><span>{v.protocol.toUpperCase()} · {v.process_name||'Unknown process'} · PID {v.pid} · {v.state} · {v.remote_hostname||"Hostname unknown"}</span><strong>{v.local_address}:{v.local_port} → {v.remote_address||'*'}:{v.remote_port}</strong></div>)}</div>}</div>}
          {socTab!=='windows'&&<form className="soc-form" onSubmit={socSubmit}>
          {socTab==='ip'&&<label>IPv4 or IPv6 address<input value={socIp} onChange={e=>setSocIp(e.target.value)} required placeholder="192.168.1.1"/></label>}
          {socTab==='firewall'&&<><label>Protocol<select value={socForm.protocol} onChange={e=>setSocField('protocol',e.target.value)}><option>tcp</option><option>udp</option></select></label><label>Port<input type="number" min="1" max="65535" value={socForm.port} onChange={e=>setSocField('port',e.target.value)}/></label><label>Direction<select value={socForm.direction} onChange={e=>setSocField('direction',e.target.value)}><option>inbound</option><option>outbound</option></select></label><label>Expected<select value={socForm.expected} onChange={e=>setSocField('expected',e.target.value)}><option>allow</option><option>deny</option></select></label><label>Observed<select value={socForm.observed} onChange={e=>setSocField('observed',e.target.value)}><option>unknown</option><option>allow</option><option>deny</option></select></label></>}
          {socTab==='vpn'&&<><label className="soc-check"><input type="checkbox" checked={socForm.tunnel_up} onChange={e=>setSocField('tunnel_up',e.target.checked)}/> VPN tunnel reported up</label><label>Public IP before<input value={socForm.public_ip_before} onChange={e=>setSocField('public_ip_before',e.target.value)}/></label><label>Public IP after<input value={socForm.public_ip_after} onChange={e=>setSocField('public_ip_after',e.target.value)}/></label><label>DNS resolver IPs (comma-separated)<input value={socForm.dns_resolvers} onChange={e=>setSocField('dns_resolvers',e.target.value)} placeholder="1.1.1.1, 9.9.9.9"/></label></>}
          {socTab==='traffic'&&<label className="soc-wide">Flow records (JSON array)<textarea rows="7" value={socForm.flows} onChange={e=>setSocField('flows',e.target.value)}/></label>}
          {socTab==='events'&&<><label>Category<input value={socForm.category} onChange={e=>setSocField('category',e.target.value)}/></label><label>Severity<select value={socForm.severity} onChange={e=>setSocField('severity',e.target.value)}>{['info','low','medium','high','critical'].map(v=><option key={v}>{v}</option>)}</select></label><label>Source<input value={socForm.source} onChange={e=>setSocField('source',e.target.value)}/></label><label>Destination<input value={socForm.destination} onChange={e=>setSocField('destination',e.target.value)}/></label><label className="soc-wide">Event summary<textarea rows="3" maxLength="600" required value={socForm.summary} onChange={e=>setSocField('summary',e.target.value)}/></label></>}
          <button type="submit" className="soc-submit" disabled={socLoading}>{socLoading?'Processing…':socTab==='events'?'Record Event':'Analyze'} <ArrowUpRight size={16}/></button>
          </form>}
          {socResult&&<div className="soc-result"><strong>Analysis result</strong><pre>{JSON.stringify(socResult,null,2)}</pre></div>}
          {socTab==='events'&&<div className="soc-result"><div className="soc-events-title"><strong>Recent events ({socEvents.length})</strong><button onClick={socRefresh}>Refresh</button></div>{socEvents.length? socEvents.map(event=><div className="soc-event" key={event.id}><span>{event.severity.toUpperCase()} · {event.category}</span><strong>{event.summary}</strong><small>{new Date(event.created*1000).toLocaleString()} · {event.source||'unknown source'} → {event.destination||'unknown destination'}</small></div>):<p>No events recorded yet.</p>}</div>}
          {error&&<p className="soc-error" role="alert">{error}</p>}
        </section>
      </main> : active === 'workspace' ? <main className="workspace">
        
        <section className="cinematic-hero" aria-label="R.O.S.E. intelligence introduction">
          <div className="cinematic-copy"><div className="cinematic-eyebrow"><span className="signal-dot"/> PRIVATE INTELLIGENCE, REIMAGINED</div><h1>Intelligence.<br/><span>Beyond the ordinary.</span></h1><p>Meet R.O.S.E. Your personal intelligence, designed to think with you. Powerful. Private. Entirely yours.</p><button className="cinematic-cta" onClick={() => document.getElementById('chat-input')?.focus()}>ACTIVATE R.O.S.E. <ArrowUpRight size={16}/></button><button className="phoenix-replay" onClick={() => setFlightKey(k => k + 1)}>IGNITE PHOENIX <Sparkles size={15}/></button><div className="cinematic-meta"><span>LOCAL AI · QWEN3 4B</span><span>SECURE BY DESIGN</span></div></div>
          <div className="cinematic-object phoenix-stage" onPointerMove={e => { if(e.pointerType === 'touch')return; const rect=e.currentTarget.getBoundingClientRect(); setTilt({x:((e.clientY-rect.top)/rect.height-.5)*-6,y:((e.clientX-rect.left)/rect.width-.5)*9}); }} onPointerLeave={() => setTilt({x:0,y:0})} style={{'--tilt-x':tilt.x+'deg','--tilt-y':tilt.y+'deg'}} aria-hidden="true"><div className="phoenix-aura"/><div className="phoenix-rotation"><img className="phoenix-sigil" src="/phoenix-sigil.webp" alt="" onError={e => { e.currentTarget.style.display='none'; e.currentTarget.parentElement.classList.add('sigil-missing'); }}/><div className="sigil-fallback"><Orbit size={76}/><span>AIPTM</span></div></div><div className="phoenix-ground"/></div>
          <div className="cinematic-corner">EST. 2026 <span> / </span> INTELLIGENCE OS 2.0</div>
        </section>
        <div className="floating-status"><div className="float-module"><div className="float-symbol"><Cpu size={18}/></div><div><span>INTELLIGENCE ENGINE</span><strong>Qwen3 4B <i>· LOCAL</i></strong></div><span className="float-live"/></div><div className="float-module"><div className="float-symbol"><ShieldCheck size={18}/></div><div><span>SECURITY PROTOCOL</span><strong>Private & protected</strong></div><span className="float-live"/></div><button className="float-module float-action" onClick={() => navigate('approvals')}><div className="float-symbol"><Fingerprint size={18}/></div><div><span>ACTION CONTROL</span><strong>Review approvals</strong></div><ArrowUpRight size={17}/></button></div>
        <section className="chat-panel"><div className="panel-heading"><div><div className="panel-kicker"><span className="tiny-green"/> LIVE INTERFACE</div><h2>Conversation <span>with R.O.S.E.</span></h2></div><button className="clear-btn" onClick={() => { setMessages([]); setError(''); }} disabled={busy || !messages.length}>New conversation <ArrowUpRight size={15}/></button></div>
          <div className={'chat-body ' + (!messages.length ? 'chat-empty' : '')} aria-label="Conversation">
            {!messages.length ? <div className="welcome"><div className="welcome-mark"><WandSparkles size={27}/></div><h3>What are we creating today?</h3><p>Ask a question, explore a concept, or start building something extraordinary.</p><div className="suggestions">{starters.map(s => <button key={s.label} onClick={() => start(s.prompt)}><s.icon size={17}/><span>{s.label}</span><ArrowUpRight size={14}/></button>)}</div></div> : messages.map((m, i) => <article key={i} className={'message ' + m.role}><div className="message-icon">{m.role === 'assistant' ? <Orbit size={16}/> : <span>YOU</span>}</div><div className="message-content"><span className="message-name">{m.role === 'assistant' ? 'R.O.S.E.' : 'YOU'}</span><div>{m.content}</div></div></article>)}
            {busy && <div className="thinking"><span/><span/><span/> R.O.S.E. is composing a response</div>}<div ref={endRef}/>
          </div>
          <form className="composer" onSubmit={send}><div className="composer-inner"><Command size={19} className="compose-symbol"/><input id="chat-input" aria-label="Message R.O.S.E." value={draft} onChange={e => setDraft(e.target.value)} maxLength={4000} placeholder="Ask anything. Create something. Explore possibilities…"/><button className="send-btn" type="submit" disabled={!draft.trim() || busy} aria-label="Send message"><ArrowUpRight size={21}/></button></div><div className="composer-footer"><span><LockKeyhole size={12}/> PRIVATE LOCAL SESSION</span><span>ENTER TO SEND <span className="keyboard-key">↵</span></span></div></form>
        </section>
      </main> : <main className="workspace approvals-view"><div className="workspace-head"><div className="eyebrow"><span className="eyebrow-line"/> SECURE ACTION CONTROL</div><h1>Approval <span>center.</span></h1><p>Review proposed actions before authorizing them. Authorization does not execute them yet.</p></div><div className="approval-panel"><div className="panel-heading"><div><div className="panel-kicker">AUDITABLE DECISIONS</div><h2>Pending requests <span>and history</span></h2></div><button className="clear-btn" onClick={refresh}><RefreshCw size={15}/> Refresh</button></div>{!approvals.length ? <div className="empty-approvals"><Fingerprint size={32}/><h3>Nothing to review</h3><p>When a permitted workflow requests approval, it will appear here.</p></div> : approvals.map(a => <div className="approval-item" key={a.id}><div><div className="approval-title"><CircleDot size={16}/>{a.tool}<span className="approval-state">{a.status}</span></div><p>Expires {new Date(a.expires_at * 1000).toLocaleString()}</p><pre>{a.payload}</pre></div>{a.status === 'pending' && <div className="approval-buttons"><button onClick={() => decide(a, true)}><Check size={16}/> Approve</button><button className="reject" onClick={() => decide(a, false)}><XCircle size={16}/> Reject</button></div>}</div>)}</div></main>}
      {error && <div role="alert" className="error-toast"><XCircle size={17}/>{error}<button onClick={() => setError('')} aria-label="Dismiss error"><X size={15}/></button></div>}
      <footer className="footer"><span>© R.O.S.E. AI 2.0 <span className="footer-sep">/</span> LOCAL INTELLIGENCE SYSTEM</span><span>BUILT FOR WHAT'S NEXT <Sparkles size={13}/></span></footer>
    </div>
    {settings && <div className="modal-backdrop" onMouseDown={e => { if (e.target === e.currentTarget) setSettings(false); }}><section className="settings-modal" role="dialog" aria-modal="true" aria-labelledby="settings-title"><div className="modal-header"><div className="modal-icon"><KeyRound size={21}/></div><button className="icon-btn" onClick={() => setSettings(false)} aria-label="Close settings"><X size={20}/></button></div><div className="eyebrow">LOCAL AUTHENTICATION</div><h2 id="settings-title">Connect your workspace.</h2><p>Enter the same ROSE_AI_TOKEN used when starting your FastAPI backend. The token stays in this browser tab's memory.</p><label htmlFor="access-token">ACCESS TOKEN</label><input id="access-token" type="password" value={token} onChange={e => setToken(e.target.value)} autoComplete="off" placeholder="Paste your local access token"/><button className="connect-btn" onClick={() => { setSettings(false); if (active === 'approvals') refresh(); }} disabled={!token.trim()}><CheckCircle2 size={17}/> Save for this session</button><div className="modal-note"><ShieldCheck size={15}/> Never share your token or expose the API to the internet.</div></section></div>}
  </div>;
}
createRoot(document.getElementById('root')).render(<App/>);
