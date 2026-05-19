import { useState } from "react"

function sevColor(s) {
  return {critical:"var(--red)",high:"var(--orange)",medium:"var(--yellow)",low:"var(--blue)",info:"var(--purple)"}[s]||"var(--text3)"
}
function riskColor(l) {
  return {CRITICAL:"var(--red)",HIGH:"var(--orange)",MEDIUM:"var(--yellow)",LOW:"var(--blue)",PASS:"var(--green)"}[l]||"var(--text3)"
}
function riskDesc(l) {
  return {
    CRITICAL:"Immediate action required. Critical vulnerabilities detected that could allow full pipeline compromise.",
    HIGH:"Significant security issues found. Remediate before the next deployment.",
    MEDIUM:"Moderate risk. Schedule remediation in your next sprint.",
    LOW:"Minor issues found. Review when convenient.",
    PASS:"No significant vulnerabilities detected in the scanned workflows.",
  }[l]||""
}

function FindingCard({f}) {
  const [open,setOpen] = useState(f.severity==="critical")
  return (
    <div className={`finding sev-${f.severity}`}>
      <div className="finding-header" onClick={()=>setOpen(o=>!o)}>
        <span className={`sev sev-${f.severity}`}>{f.severity}</span>
        <span className="finding-title">{f.title}</span>
        <div className="finding-meta">
          <span className="cat">{f.category}</span>
          <span className="finding-file">{f.file.split("/").pop()}</span>
          {f.line && <span className="finding-line">:{f.line}</span>}
          <span className={`chevron ${open?"open":""}`}>▼</span>
        </div>
      </div>
      <div className={`finding-body ${open?"open":""}`}>
        <div className="finding-section">
          <div className="finding-section-label">What it means</div>
          <p>{f.description}</p>
        </div>
        {f.snippet && (
          <div className="finding-section">
            <div className="finding-section-label">Vulnerable code</div>
            <div className="finding-code">{f.snippet}</div>
          </div>
        )}
        <div className="finding-section">
          <div className="finding-section-label">How to fix</div>
          <div className="finding-fix">{f.remediation}</div>
        </div>
        {f.references?.length>0 && (
          <div className="finding-section">
            <div className="finding-section-label">References</div>
            <div className="finding-refs">
              {f.references.map(r=><a key={r} href={r} target="_blank" className="finding-ref">{r.replace("https://","").substring(0,55)}</a>)}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

export default function Results({data,onClear}) {
  const [activeWf,setActiveWf] = useState("all")
  const color = riskColor(data.risk_level)

  const filteredFindings = activeWf==="all"
    ? data.workflow_scans.flatMap(w=>w.findings)
    : data.workflow_scans.find(w=>w.file===activeWf)?.findings||[]

  const sorted = [...filteredFindings].sort((a,b)=>{
    const o={critical:0,high:1,medium:2,low:3,info:4}
    return (o[a.severity]||4)-(o[b.severity]||4)
  })

  return (
    <div className="results">
      <div className="repo-info">
        <span className="repo-name">{data.owner}/{data.repo}</span>
        <span className="repo-branch">{data.default_branch}</span>
        <span style={{color:"var(--text3)",fontSize:"12px"}}>{data.total_workflows} workflow{data.total_workflows!==1?"s":""} scanned</span>
        <div className="repo-right">
          <span style={{fontFamily:"var(--mono)",fontSize:"11px",color:"var(--text3)"}}>{new Date(data.scanned_at).toLocaleTimeString()}</span>
          <button onClick={onClear} style={{fontFamily:"var(--mono)",fontSize:"11px",color:"var(--text3)",background:"var(--bg3)",border:"1px solid var(--border2)",padding:"4px 10px",borderRadius:"4px",cursor:"pointer"}}>clear</button>
        </div>
      </div>

      <div className="risk-header">
        <div className={`risk-card ${data.risk_level==="PASS"?"pass":data.risk_level==="MEDIUM"||data.risk_level==="LOW"?"warning":"danger"}`} style={{maxWidth:"280px"}}>
          <div style={{fontSize:"11px",color:"var(--text3)",textTransform:"uppercase",letterSpacing:"0.8px",fontFamily:"var(--mono)",marginBottom:"12px"}}>Risk Assessment</div>
          <div className="score-display">
            <div className="score-num" style={{color}}>{data.risk_score}</div>
            <div className="score-info">
              <div className="score-level" style={{color}}>{data.risk_level}</div>
              <div className="score-desc">{riskDesc(data.risk_level)}</div>
            </div>
          </div>
          <div className="risk-bar-wrap" style={{marginTop:"14px"}}>
            <div className="risk-bar" style={{width:`${data.risk_score}%`,background:color}}/>
          </div>
        </div>

        <div className="risk-card" style={{flex:1}}>
          <div style={{fontSize:"11px",color:"var(--text3)",textTransform:"uppercase",letterSpacing:"0.8px",fontFamily:"var(--mono)",marginBottom:"12px"}}>Finding Breakdown</div>
          <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:"1rem"}}>
            {[["Critical",data.critical_count,"var(--red)"],["High",data.high_count,"var(--orange)"],["Medium",data.medium_count,"var(--yellow)"],["Low",data.low_count,"var(--blue)"]].map(([label,count,col])=>(
              <div key={label} style={{textAlign:"center"}}>
                <div style={{fontFamily:"var(--mono)",fontSize:"28px",fontWeight:"500",color:col,lineHeight:1}}>{count}</div>
                <div style={{fontSize:"11px",color:"var(--text3)",marginTop:"4px",fontFamily:"var(--mono)"}}>{label}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {data.total_findings===0
        ? <div className="alert alert-success">No vulnerabilities found across {data.total_workflows} workflow{data.total_workflows!==1?"s":""}. Good security posture.</div>
        : <div className="alert alert-danger">{data.total_findings} finding{data.total_findings!==1?"s":""} across {data.total_workflows} workflow{data.total_workflows!==1?"s":""}. Review and remediate below.</div>}

      {data.workflow_scans.length>1 && (
        <div className="wf-tabs">
          <div className={`wf-tab ${activeWf==="all"?"active":""}`} onClick={()=>setActiveWf("all")}>
            All workflows <span className="wf-tab-count">{data.total_findings}</span>
          </div>
          {data.workflow_scans.map(w=>(
            <div key={w.file} className={`wf-tab ${activeWf===w.file?"active":""}`} onClick={()=>setActiveWf(w.file)}>
              {w.file.split("/").pop()}
              {w.findings.length>0 && <span className="wf-tab-count" style={{color:w.findings.some(f=>f.severity==="critical")?"var(--red)":w.findings.some(f=>f.severity==="high")?"var(--orange)":"var(--text3)"}}>{w.findings.length}</span>}
            </div>
          ))}
        </div>
      )}

      <div className="section-title">Findings</div>
      {sorted.length===0
        ? <div className="empty"><div className="empty-title">No findings for this workflow</div><div>This workflow file passed all security checks.</div></div>
        : sorted.map(f=><FindingCard key={f.id} f={f}/>)}
    </div>
  )
}
