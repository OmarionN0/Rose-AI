import React, { useState } from 'react';

export default function NetworkLab({request}) {
  const [ip,setIp]=useState('8.8.8.8');
  const [online,setOnline]=useState(false);
  const [result,setResult]=useState(null);
  const [observed,setObserved]=useState([]);
  const [claims,setClaims]=useState('192.168.56.1,aa:bb:cc:00:00:01\n192.168.56.1,aa:bb:cc:00:00:02');
  const [simulation,setSimulation]=useState(null);
  const [error,setError]=useState('');
  const [busy,setBusy]=useState(false);
  async function lookup(e) {
    e.preventDefault();setBusy(true);setError('');
    try {
      if(online && !window.confirm('Send '+ip+' to the external IP geolocation provider?')) return;
      setResult(await request('/soc/ip-intelligence/lookup',{method:'POST',body:JSON.stringify({address:ip,online})}));
    }catch(err){setError(err.message);}finally{setBusy(false);}
  }
  async function loadObserved() {
    try{const data=await request('/soc/ip-intelligence/observed');setObserved(data.addresses||[]);setError('');}
    catch(err){setError(err.message);}
  }
  async function simulate(e) {
    e.preventDefault();setError('');
    try {
      const rows=claims.trim().split(/\r?\n/).filter(Boolean).map((line,sequence)=>{
        const parts=line.split(',').map(v=>v.trim());
        if(parts.length!==2) throw Error('Each line must contain IP,MAC');
        return {address:parts[0],mac:parts[1],sequence};
      });
      setSimulation(await request('/soc/spoof-lab/simulate',{method:'POST',body:JSON.stringify({claims:rows})}));
    }catch(err){setError(err.message);}
  }
  const loc=result?.location;
  const latitude=loc?.latitude,longitude=loc?.longitude;
  const validPoint=typeof latitude==='number'&&typeof longitude==='number'&&latitude>=-90&&latitude<=90&&longitude>=-180&&longitude<=180;
  return <div className="soc-result">
    <h3>Hybrid IP intelligence</h3>
    <p>Local IP classification is always available. Online enrichment requires server configuration and your confirmation for each lookup.</p>
    <form onSubmit={lookup}>
      <label>IP address<input value={ip} onChange={e=>setIp(e.target.value)} required/></label>
      <label><input type="checkbox" checked={online} onChange={e=>setOnline(e.target.checked)}/> Use external geolocation service</label>
      <button disabled={busy}>{busy?'Checking…':'Inspect IP'}</button>
    </form>
    {error&&<p role="alert">{error}</p>}
    {result&&<div className="soc-event">
      <strong>{result.address} · {result.public?'Public':'Non-public'} · {result.source}</strong>
      <small>IPv{result.version} · {result.note}</small>
      {loc&&<><p>{[loc.city,loc.region,loc.country].filter(Boolean).join(', ')} · {loc.isp||'ISP unavailable'}</p>
      {validPoint&&<div style={{maxWidth:620}}>
        <svg role="img" aria-label="Approximate IP coordinate plot, not a precise physical location" viewBox="0 0 360 180" style={{width:'100%',border:'1px solid #ffffff22',borderRadius:12,background:'#11182b'}}>
          {[60,120,180,240,300].map(x=><line key={'x'+x} x1={x} y1="0" x2={x} y2="180" stroke="#ffffff22"/>)}
          {[45,90,135].map(y=><line key={'y'+y} x1="0" y1={y} x2="360" y2={y} stroke="#ffffff22"/>)}
          <circle cx={(longitude+180)} cy={(90-latitude)} r="5" fill="#bb9aff" stroke="#ffffff" strokeWidth="1.5"/>
        </svg>
        <small>Approximate coordinate plot · {latitude.toFixed(2)}°, {longitude.toFixed(2)}° · not a street-level tracker</small>
      </div>}</>}
    </div>}
    <h3>Previously observed IPs</h3>
    <button onClick={loadObserved}>Load stored SOC observations</button>
    {observed.slice(0,50).map(item=><div className="soc-event" key={item.address}>
      <strong>{item.address}</strong><small>{item.public?'Public':'Non-public'} · IPv{item.version}</small>
      <button onClick={()=>{setIp(item.address);setResult(null);}}>Select for lookup</button>
    </div>)}
    <h3>Spoofing detection simulator</h3>
    <p>Enter synthetic private IPv4 and MAC claims, one IP,MAC pair per line. This does not send network packets.</p>
    <form onSubmit={simulate}><textarea rows="4" value={claims} onChange={e=>setClaims(e.target.value)} style={{width:'100%'}}/><button>Run offline simulation</button></form>
    {simulation&&<div className="soc-event"><strong>{simulation.findings.length} potential conflict(s) · no network activity</strong>
      {simulation.findings.map((f,i)=><p key={i}>{f.address}: {f.mac_candidates.join(' vs ')} — {f.explanation}</p>)}
    </div>}
  </div>;
}
