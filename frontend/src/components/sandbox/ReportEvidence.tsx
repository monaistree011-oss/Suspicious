import React, { useEffect, useState } from 'react';
import { ChevronRight, CircleCheck, GitCompareArrows, ListFilter, Radio, Square, X } from 'lucide-react';
import type { SandboxAnalysisRun as Run, SandboxDiscussionEvent as Event, SandboxEvidenceItem as Entry } from '../../api/sandboxApi';

type Props = { run: Run; onCompare: () => void; canCompare: boolean };
const filters = { message: 'Messages', tool_call: 'Tool calls', notice: 'Notices', failure: 'Failures' };
const tabs = ['Evidence bundle','Records','Analyst discussion','Debate'];
const names: Record<string,string> = { STATIC:'Static analysis', NETWORK:'Network', BEHAVIOR:'Behaviour', EXTERNAL_REPORT:'Imported report', SCRIPT:'Scripts', HASH:'Hashes', YARA:'YARA' };

function Ledger({items, focus}: {items: Entry[]; focus?: string}) {
  useEffect(() => {
    if (focus) document.getElementById('record-'+focus)?.scrollIntoView({block:'center'});
  }, [focus]);
  return <div className="ev-ledger">{items.map(item =>
    <details key={item.id} id={'record-'+item.id} open={focus === item.id} className={focus === item.id ? 'ev-focus' : ''}>
      <summary><ChevronRight size={12}/><code>{item.tool}</code><CircleCheck size={11} className="ev-green"/>
        <span className="ev-id">{item.id}</span><span className="ev-dim">{item.title}</span>
        <div className="ev-preview">{item.rawSnippet || item.detail}</div>
      </summary>
      <div className="ev-record"><b>{item.category} · {item.severity}</b><p>{item.detail}</p>
        {item.rawSnippet && <pre>{item.rawSnippet}</pre>}</div>
      
    </details>)}
    {!items.length && <p className="ev-dim">No records for this run.</p>}
  </div>;
}

export function ReportEvidence({run, onCompare, canCompare}: Props) {
  const [tab,setTab] = useState('Analyst discussion');
  const [focus,setFocus] = useState('');
  const [agent,setAgent] = useState('');
  const [kinds,setKinds] = useState<Event['kind'][]>([]);
  const [replay,setReplay] = useState<number | null>(null);
  const [query,setQuery] = useState('');
  const ledger = run.evidenceLedger;
  const categories = Array.from(new Set(ledger.map(e=>e.category)));
  const sources = Array.from(new Set(ledger.map(e=>e.tool)));
  const events = run.discussionEvents;
  const rounds = run.debate.rounds;
  const hasRounds = rounds.length > 0;
  const agentName = (key:string) => run.agentRoster.find(a=>a.key===key)?.name || key;
  const choose = (name:string,id='') => {
    setTab(name); setFocus(id); setQuery(''); setReplay(null);
  };
  const refs = (ids:string[]) => ids.map(id => ledger.some(x=>x.id===id)
    ? <button className="ev-id" key={id} onClick={()=>choose('Records',id)}>{id}</button>
    : <code key={id}>{id}</code>);
  const reset = () => {setAgent(''); setKinds([]); setReplay(null);};
  const active = (kind:Event['kind']) => !kinds.length || kinds.includes(kind);
  const selected = events.filter(e=>!agent || e.agentKey===agent);
  const linked = new Set(selected.flatMap(e=>e.claims.flatMap(c=>c.evidenceIds)));
  const entries = active('tool_call') ? ledger.filter(e=>!agent || linked.has(e.id)) : [];
  const messages = selected.filter(e=>active(e.kind));
  const total = entries.length + messages.length;
  const count = replay ?? total;
  const visible = messages.slice(0,Math.max(0,count-entries.length));
  useEffect(()=>{
    if (replay===null) return;
    const id=window.setTimeout(()=>setReplay(replay>=total ? null : replay+1),550);
    return ()=>window.clearTimeout(id);
  },[replay,total]);

  function report(event:Event) {
    return <details key={event.id} className="ev-message">
      <summary><ChevronRight size={13}/><strong>{event.agentName}</strong>
        <span className="ev-dim">{event.roleLabel} · {filters[event.kind]}</span>
        <span className="ev-time">{event.confidence}% · {event.timestamp}</span>
        <div className="ev-preview">{event.summary}</div>
      </summary>
      <div className="ev-record"><pre>{event.fullReport}</pre>
        {event.claims.map((c,i)=><p key={i}>{c.text} {refs(c.evidenceIds)}</p>)}
      </div>
      
    </details>
  }

  const tabsList = [...tabs,'Triage',...run.agentRoster.filter(a=>events.some(e=>e.agentKey===a.key)).map(a=>a.name),'Pipeline',...sources];
  const currentAgent = run.agentRoster.find(a=>a.name===tab);
  const unresolved=rounds.some(r=>r.points.some(p=>p.status==='uncorroborated'));
  const audit=events.find(e=>e.agentKey==='sycophancy');
  const tabLedger=ledger.filter(e=> tab==='Records' ? [e.id,e.title,e.detail,e.tool,e.rawSnippet].join(' ').toLowerCase().includes(query.toLowerCase()) : tab===e.tool);
  return <section className="ev-panel">
    <div className="ev-nav">
      <nav aria-label="Evidence views">{Array.from(new Set(tabsList)).map(name=>
        <button key={name} aria-pressed={tab===name} onClick={()=>choose(name)}>{name}</button>
      )}</nav>
      <button className="ev-compare" onClick={onCompare} disabled={!canCompare} title={canCompare?'Compare runs':'Run this sample again to compare results'}><GitCompareArrows size={14}/>Compare with another run</button>
    </div>
    {tab==='Analyst discussion' ? <>
      <div className="ev-agents">{run.agentRoster.map(a=>
        <button key={a.key} aria-pressed={agent===a.key} onClick={()=>{setAgent(agent===a.key?'':a.key);setReplay(null);}}>
          <span className="ev-avatar">{a.name.slice(0,2)}</span>
          <span>{a.name}<i className={'ev-dot '+a.status}/><small>{a.messageCount} said · {a.toolCount} {a.toolCount===1?'tool':'tools'}</small></span>
        </button>)}
      </div>
      <div className="ev-filters"><ListFilter size={13}/>
        {(Object.keys(filters) as Event['kind'][]).map(k=>
          <button key={k} aria-pressed={kinds.includes(k)} onClick={()=>{setReplay(null);setKinds(kinds.includes(k)?kinds.filter(x=>x!==k):[...kinds,k]);}}>{filters[k]}</button>)}
        {(agent || kinds.length>0) && <button className="ev-link" onClick={reset}>Clear filters</button>}
        <span>{count} of {ledger.length+events.length} shown</span>
        <button className="ev-replay" disabled={!total} onClick={()=>setReplay(replay===null?1:null)}>
          {replay===null?<Radio size={13}/>:<Square size={11}/>}{replay===null?'Replay':'Stop replay'}
        </button>
      </div>
      {!total && <p>No matching events{agent?' for '+agentName(agent):''}. <button className="ev-link" onClick={reset}>Clear filters</button></p>}
      {entries.length>0 && <>
        <div className="ev-stage"><CircleCheck size={12}/>Triage pack <span>{run.profile}</span><em>{run.status.toLowerCase()}</em>{run.durationMs} ms</div>
        <div className="ev-pipeline">
          <span className="ev-avatar">Pi</span>
          <strong>Pipeline</strong>
          <details open><summary><ChevronRight size={12}/>{entries.length} records · {Array.from(new Set(entries.map(e=>e.tool))).slice(0,3).join(', ')}</summary>
            <Ledger items={entries.slice(0,count)}/>
          </details>
        </div>
      </>}
      {Array.from(new Set(visible.map(e=>e.round))).map(round=>
        <div key={round}><div className="ev-stage">{round}</div>{visible.filter(e=>e.round===round).map(report)}</div>
      )}
    </> : tab==='Debate' ? <div className="ev-debate">
      <h3>How the debate ended</h3>
      <p>{hasRounds ? run.debate.outcome : 'No debate rounds were recorded for this run.'}</p>
      {hasRounds && <dl>
        <dt>Consensus</dt><dd>{unresolved?'Open questions':/consensus verdict/i.test(run.debate.outcome)?'Reached':'Not reported'}</dd>
        <dt>Analyst confidence by round</dt><dd>{rounds.map(r=>{
          const scores=events.filter(e=>e.round==='Round '+r.round && e.claims.length).map(e=>e.confidence);
          return scores.length?Math.round(scores.reduce((a,b)=>a+b,0)/scores.length)+'%':'Not reported';
        }).join(', ')}</dd>
        <dt>Agreement without new evidence</dt><dd>{audit?.summary || 'Not assessed'}</dd>
      </dl>}
      <h3>Rounds <span>{rounds.length}</span></h3>
      <div className="ev-rounds">{rounds.map((r,i)=>{
        const verified=r.points.filter(p=>p.status==='corroborated').length;
        const mediator=events.find(e=>e.agentKey==='mediator' && e.round==='Round '+r.round);
        return <details key={r.round} open={i===rounds.length-1}>
          <summary><ChevronRight size={13}/><strong>Round {r.round}</strong>
            <span>{verified} corroborated, {r.points.length-verified} other</span>
            {mediator && <small>mediator {mediator.confidence}% confident</small>}
          </summary>
          <div className="ev-reading"><small>Mediator’s reading</small><p>{r.mediatorReading}</p>
            <small>Lines under review</small>
            {r.points.map((pt,j)=><div key={j}><strong>{pt.targetAgent}</strong> <span className={'ev-status '+pt.status}>{pt.status}</span>
              <p>{pt.point} {refs(pt.evidenceIds)}</p></div>)}
          </div>
        </details>
      })}</div>
      <h3>Analyst reports</h3>
      {run.debate.agentReports.map(a=><details className="ev-message" key={a.agentKey}><summary><ChevronRight size={12}/>{a.agentName} · {a.confidence}%</summary><p>{a.summary} {refs(a.evidenceIds)}</p></details>)}
    </div> : tab==='Evidence bundle' ? <>
      <h3>Evidence bundle <span>{ledger.length}</span></h3>
      {categories.map(c=><details key={c} className="ev-message" open><summary><ChevronRight size={13}/>{names[c]} · {ledger.filter(e=>e.category===c).length}</summary><Ledger items={ledger.filter(e=>e.category===c)}/></details>)}
    </> : tab==='Triage' ? <>
      <h3>Initial findings</h3><p>{run.executiveSummary}</p>
      {run.keyFindings?.map((f,i)=><p key={i}>{f.text} {refs(f.evidenceIds)}</p>)}
    </> : tab==='Pipeline' ? <>
      <h3>Pipeline stages</h3>
      {run.pipelineStages?.map(s=><p key={s.key}><strong>{s.label}</strong> · {s.ran?s.durationMs+' ms':'Skipped'} · {s.reason || s.agents.join(', ')}</p>)}
      <Ledger items={ledger}/>
    </> : currentAgent ? <>
      <h3>{currentAgent.name}</h3>{events.filter(e=>e.agentKey===currentAgent.key).map(report)}
    </> : <>
      <h3>{tab} <span>{tabLedger.length}</span></h3>
      {tab==='Records' && <div className="ev-search"><input aria-label="Search evidence" placeholder="Search by tool, record ID or text" value={query} onChange={e=>setQuery(e.target.value)}/>{query && <button aria-label="Clear search" onClick={()=>setQuery('')}><X size={14}/></button>}</div>}
      <Ledger key={focus} items={tabLedger} focus={focus}/>
    </>}
  </section>;
}

