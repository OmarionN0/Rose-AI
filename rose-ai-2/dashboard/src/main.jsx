import React, { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { Activity, ArrowUpRight, Bot, BrainCircuit, Check, CheckCircle2, ChevronRight, CircleDot, Command, Cpu, Fingerprint, KeyRound, LockKeyhole, Mail, Menu, MessageCircle, Orbit, PanelLeftClose, RefreshCw, Search, Send, ShieldCheck, Sparkles, Terminal, WandSparkles, X, XCircle } from 'lucide-react';
import './style.css';

const starters = [
  { icon: BrainCircuit, label: 'Explore an idea', prompt: 'Help me brainstorm an innovative software project.' },
  { icon: ShieldCheck, label: 'Security insight', prompt: 'Explain how a zero-trust security architecture works.' },
  { icon: Terminal, label: 'Build something', prompt: 'Help me design a clean Python API architecture.' },
  { icon: Sparkles, label: 'Learn something', prompt: 'Teach me a useful computer science concept with an example.' },
];

function App() {
  const [token, setToken] = useState('');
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
  const endRef = useRef(null);

  useEffect(() => { endRef.current?.scrollIntoView({ behavior: 'smooth' }); }, [messages, busy]);
  useEffect(() => {
    fetch('/api/health').then(r => { if (!r.ok) throw Error(); return r.json(); }).then(() => setHealth('online')).catch(() => setHealth('offline'));
  }, []);

  async function request(path, options = {}) {
    const response = await fetch('/api' + path, { ...options, headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json', ...(options.headers || {}) } });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw Error(typeof data.detail === 'string' ? data.detail : 'Request failed');
    return data;
  }
  async function send(e) {
    e?.preventDefault();
    if (!token || !draft.trim() || busy) { if (!token) setSettings(true); return; }
    const text = draft.trim(); setDraft(''); setError(''); setBusy(true);
    setMessages(m => [...m, { role: 'user', content: text }]);
    try {
      const result = await request('/chat', { method: 'POST', body: JSON.stringify({ message: text }) });
      setMessages(m => [...m, { role: 'assistant', content: result.answer }]);
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  }
  async function refresh() {
    if (!token) { setSettings(true); return; }
    try { setApprovals(await request('/approvals')); setError(''); } catch (err) { setError(err.message); }
  }
  async function decide(item, approve) {
    try {
      await request('/approvals/' + encodeURIComponent(item.id) + '/decision', { method: 'POST', body: JSON.stringify({ digest: item.digest, approve }) });
      await refresh();
    } catch (err) { setError(err.message); }
  }
  function start(prompt) { setDraft(prompt); document.getElementById('chat-input')?.focus(); }
  function navigate(page) { setActive(page); setSidebar(false); if (page === 'approvals') refresh(); }
  const pending = approvals.filter(a => a.status === 'pending').length;

  return <div className="app">
    <div className="ambient ambient-a" /><div className="ambient ambient-b" /><div className="noise" /><div className="cosmic-veil" aria-hidden="true"/><div className="depth-grid" aria-hidden="true"/>
    <aside className={'sidebar ' + (sidebar ? 'sidebar-open' : '')}>
      <div className="brand"><div className="brand-symbol"><Orbit size={23} strokeWidth={1.65}/></div><div className="brand-copy"><strong>R.O.S.E.</strong><span>INTELLIGENCE OS <i>2.0</i></span></div><button className="icon-btn close-sidebar" onClick={() => setSidebar(false)} aria-label="Close navigation"><PanelLeftClose size={19}/></button></div>
      <div className="side-label">WORKSPACE</div>
      <nav className="nav">
        <button className={active === 'workspace' ? 'nav-item selected' : 'nav-item'} onClick={() => navigate('workspace')}><MessageCircle size={18}/> AI Workspace <ChevronRight className="nav-arrow" size={15}/></button>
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
      <header className="topbar"><div className="top-left"><button className="icon-btn menu-toggle" onClick={() => setSidebar(true)} aria-label="Open navigation"><Menu size={21}/></button><span className="breadcrumb">ROSE <ChevronRight size={13}/> {active === 'workspace' ? 'Workspace' : 'Approvals'}</span></div><div className="top-actions"><span className="model-chip"><span className="chip-light"/> QWEN3 4B <span className="chip-muted">/ LOCAL</span></span><span className={'health-chip ' + health}><span className="live-dot"/>{health === 'online' ? 'SYSTEM ONLINE' : health === 'checking' ? 'CHECKING' : 'API OFFLINE'}</span><button className="icon-btn settings-btn" onClick={() => setSettings(true)} aria-label="Connection settings"><KeyRound size={18}/></button></div></header>
      {active === 'workspace' ? <main className="workspace">
        <div className="workspace-head"><div className="eyebrow"><span className="eyebrow-line"/> PERSONAL INTELLIGENCE ENVIRONMENT</div><h1>Good to have you <span>back.</span></h1><p>Your private intelligence, ready when you are.</p></div>
        <div className="hero-grid">
          <div className="hero-panel" onPointerMove={e => { if (e.pointerType === "touch") return; const rect = e.currentTarget.getBoundingClientRect(); setTilt({ x: ((e.clientY - rect.top) / rect.height - .5) * -10, y: ((e.clientX - rect.left) / rect.width - .5) * 14 }); }} onPointerLeave={() => setTilt({ x: 0, y: 0 })} style={{ "--tilt-x": tilt.x + "deg", "--tilt-y": tilt.y + "deg" }}><div className="hero-top"><span><Sparkles size={15}/> AI ASSISTANT</span><span className="hero-index">01 / CORE</span></div><div className="orb-stage" aria-hidden="true"><div className="event-horizon"/><div className="accretion accretion-one"/><div className="accretion accretion-two"/><div className="accretion accretion-three"/><div className="orb-halo halo-1"/><div className="orb-halo halo-2"/><div className="orb-halo halo-3"/><div className="orb-core"><div className="orb-inner"/></div><div className="orb-glint"/><div className="orb-particle particle-one"/><div className="orb-particle particle-two"/><div className="orb-particle particle-three"/><div className="orbit-label label-one">CORE // 01</div><div className="orbit-label label-two">LOCAL · SECURE</div></div><div className="hero-bottom"><div><div className="hero-title">Meet your second mind.</div><div className="hero-sub">Powered by Qwen3 4B · Running on your machine</div></div><div className="hero-ready"><span/> READY</div></div></div>
          <div className="right-stack"><div className="metric-panel"><div className="metric-top"><span>INFERENCE ENGINE</span><Cpu size={18}/></div><div className="metric-value">Qwen3 <em>4B</em></div><div className="metric-caption"><span className="tiny-green"/> Local · Non-thinking mode</div><div className="metric-grid"><div><span>PRIVACY</span><strong>ON DEVICE</strong></div><div><span>EXECUTION</span><strong>RESTRICTED</strong></div></div></div><div className="mini-panel"><div className="mini-icon"><LockKeyhole size={20}/></div><div><strong>Security first.</strong><p>Protected actions require approval. SOC Lab stays separate.</p></div><ShieldCheck className="mini-check" size={19}/></div></div>
        </div>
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
