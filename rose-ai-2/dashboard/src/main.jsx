import React, { useState } from 'react';
import { createRoot } from 'react-dom/client';
import { Bot, Send, ShieldCheck, KeyRound, CheckCircle2, XCircle, RefreshCw } from 'lucide-react';
import './style.css';

function App(){
  const [token,setToken]=useState('');
  const [draft,setDraft]=useState('');
  const [busy,setBusy]=useState(false);
  const [messages,setMessages]=useState([{role:'assistant',content:'Welcome to R.O.S.E. AI 2.0. I run locally with Qwen3 4B. I cannot send emails or apply for jobs yet.'}]);
  const [approvals,setApprovals]=useState([]);
  const [error,setError]=useState('');
  async function request(path,options={}){
    const response=await fetch('/api'+path,{...options,headers:{'Authorization':'Bearer '+token,'Content-Type':'application/json',...(options.headers||{})}});
    const data=await response.json().catch(()=>({}));
    if(!response.ok)throw Error(data.detail||'Request failed');
    return data;
  }
  async function send(e){
    e.preventDefault(); if(!token||!draft.trim()||busy)return;
    const text=draft.trim();setDraft('');setError('');setBusy(true);
    setMessages(m=>[...m,{role:'user',content:text}]);
    try{const r=await request('/chat',{method:'POST',body:JSON.stringify({message:text})});setMessages(m=>[...m,{role:'assistant',content:r.answer}]);}
    catch(err){setError(err.message)}finally{setBusy(false)}
  }
  async function refresh(){try{setApprovals(await request('/approvals'));setError('')}catch(err){setError(err.message)}}
  async function decide(item,approve){try{await request('/approvals/'+encodeURIComponent(item.id)+'/decision',{method:'POST',body:JSON.stringify({digest:item.digest,approve})});await refresh()}catch(err){setError(err.message)}}
  return <div className="shell"><aside><div className="brand"><Bot/> <span>R.O.S.E. <small>AI 2.0</small></span></div><p className="muted">Local intelligence · Protected actions</p><label className="token"><KeyRound size={16}/> Local access token</label><input aria-label="Local access token" type="password" value={token} onChange={e=>setToken(e.target.value)} placeholder="Paste local token" autoComplete="off"/><p className="muted small">Token stays in this tab's memory. Never share it.</p><div className="status"><ShieldCheck size={18}/> SOC Lab isolated</div><div className="status">Qwen3 4B · non-thinking</div></aside><main><header><div><h1>R.O.S.E. Control Center</h1><p className="muted">Private local AI assistant</p></div><span className="pill">Development preview</span></header><section className="conversation" aria-label="Conversation">{messages.map((m,i)=><article className={'bubble '+m.role} key={i}><strong>{m.role==='user'?'You':'R.O.S.E.'}</strong><p>{m.content}</p></article>)}{busy&&<p className="muted">R.O.S.E. is responding…</p>}</section><form onSubmit={send} className="composer"><input aria-label="Message" value={draft} onChange={e=>setDraft(e.target.value)} placeholder="Ask R.O.S.E. something…" maxLength={4000}/><button disabled={!token||busy||!draft.trim()}><Send size={18}/> Send</button></form>{error&&<p role="alert" className="error">{error}</p>}<section className="approvals"><div className="sectionhead"><div><h2>Action approvals</h2><p className="muted">Review proposed actions. Approving does not execute them yet.</p></div><button type="button" className="secondary" onClick={refresh} disabled={!token}><RefreshCw size={16}/> Refresh</button></div>{approvals.length===0?<p className="muted">No approvals loaded.</p>:approvals.map(a=><article className="approval" key={a.id}><div><strong>{a.tool}</strong><p className="muted">{a.status} · Expires {new Date(a.expires_at*1000).toLocaleString()}</p><pre>{a.payload}</pre></div>{a.status==='pending'&&<div className="actions"><button onClick={()=>decide(a,true)}><CheckCircle2 size={16}/> Approve</button><button className="secondary" onClick={()=>decide(a,false)}><XCircle size={16}/> Reject</button></div>}</article>)}</section></main></div>
}
createRoot(document.getElementById('root')).render(<App/>);
