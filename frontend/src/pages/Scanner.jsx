import { useState } from "react"
import axios from "axios"

const API = import.meta.env.VITE_API_URL || ""

const EXAMPLES = [
  { label: "actions/toolkit", owner: "actions", repo: "toolkit" },
  { label: "vercel/next.js", owner: "vercel", repo: "next.js" },
  { label: "expressjs/express", owner: "expressjs", repo: "express" },
]

export default function Scanner({ onResults, scanning, setScanning }) {
  const [owner, setOwner] = useState("")
  const [repo, setRepo] = useState("")
  const [token, setToken] = useState("")
  const [error, setError] = useState("")
  const [showToken, setShowToken] = useState(false)

  async function scan() {
    if (!owner.trim() || !repo.trim()) { setError("Enter a GitHub owner and repository name."); return }
    setScanning(true); setError("")
    try {
      const res = await axios.post(`${API}/api/scan/repo`, {
        owner: owner.trim(),
        repo: repo.trim(),
        token: token.trim() || undefined
      })
      onResults(res.data)
      setTimeout(() => {
        const el = document.getElementById("results-anchor")
        if (el) el.scrollIntoView({ behavior: "smooth", block: "start" })
      }, 100)
    } catch (e) {
      setError(e.response?.data?.detail || "Scan failed. Check the repository name and try again.")
    } finally {
      setScanning(false)
    }
  }

  return (
    <div>
      <div className="hero">
        <div className="hero-eyebrow">Real-time CI/CD Security Analysis</div>
        <h1 className="hero-title">
          Find vulnerabilities in<br/><span>GitHub Actions workflows</span>
        </h1>
        <p className="hero-sub">
          PipelineGuard scans your repository workflow files for critical misconfigurations —
          unpinned actions, hardcoded secrets, script injection, insecure triggers, and more.
          Results in seconds. No install required.
        </p>
        <div className="hero-stats">
          <div className="hero-stat"><span className="hero-stat-val">71%</span><div className="hero-stat-lab">workflows unpinned</div></div>
          <div className="hero-stat"><span className="hero-stat-val">32%</span><div className="hero-stat-lab">CI secrets exposed</div></div>
          <div className="hero-stat"><span className="hero-stat-val">94d</span><div className="hero-stat-lab">median fix time</div></div>
        </div>
      </div>

      <div className="scanner">
        <div className="scanner-box">
          <div className="scanner-header">
            <div className="scanner-dots">
              <div className="scanner-dot" style={{background:"#ff5f57"}}/>
              <div className="scanner-dot" style={{background:"#ffbd2e"}}/>
              <div className="scanner-dot" style={{background:"#28c840"}}/>
            </div>
            <span className="scanner-title">pipelineguard — scan repository</span>
          </div>
          <div className="scanner-body">
            <div className="scanner-row">
              <input className="scanner-input scanner-input-sm" placeholder="owner" value={owner} onChange={e=>setOwner(e.target.value)} onKeyDown={e=>e.key==="Enter"&&scan()} />
              <input className="scanner-input" placeholder="repository" value={repo} onChange={e=>setRepo(e.target.value)} onKeyDown={e=>e.key==="Enter"&&scan()} />
              <button className="scan-btn" onClick={scan} disabled={scanning}>
                {scanning
                  ? <><div className="spinner"/>Scanning</>
                  : <><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg>Scan</>}
              </button>
            </div>
            <div style={{display:"flex",alignItems:"center",gap:"8px",marginBottom:"10px"}}>
              <input className="scanner-input" type={showToken?"text":"password"} placeholder="GitHub token (optional — required for private repos)" value={token} onChange={e=>setToken(e.target.value)} />
              <button onClick={()=>setShowToken(s=>!s)} style={{background:"none",border:"1px solid var(--border2)",color:"var(--text3)",padding:"8px 12px",borderRadius:"6px",fontSize:"12px",fontFamily:"var(--mono)",whiteSpace:"nowrap"}}>{showToken?"hide":"show"}</button>
            </div>
            {error && <div className="alert alert-danger" style={{marginBottom:"10px"}}>{error}</div>}
            <div className="scanner-hint">Try a public repo · owner / repository · Enter to scan</div>
            <div className="scanner-examples">
              {EXAMPLES.map(ex => <button key={ex.label} className="example-btn" onClick={()=>{setOwner(ex.owner);setRepo(ex.repo);setError("")}}>{ex.label}</button>)}
            </div>
            <div className="token-note">
              Token is sent to the GitHub API only. Never stored. For private repos, create a token at{" "}
              <a href="https://github.com/settings/tokens" target="_blank">github.com/settings/tokens</a> with <code>repo</code> scope.
            </div>
          </div>
        </div>
      </div>

      <div id="results-anchor"/>

      <div className="features">
        {[
          {icon:"🔒",title:"Secret Detection",desc:"Scans for hardcoded API keys, tokens, AWS credentials, and GitHub PATs using pattern matching."},
          {icon:"📌",title:"Unpinned Actions",desc:"Flags actions referenced by mutable tags or branches instead of immutable SHA hashes."},
          {icon:"⚡",title:"Script Injection",desc:"Detects user-controlled GitHub context values interpolated directly into shell commands."},
          {icon:"🔑",title:"Excessive Permissions",desc:"Identifies workflows missing permission declarations or using overly broad write access."},
          {icon:"⚠️",title:"Insecure Triggers",desc:"Catches pull_request_target with untrusted checkout — the most exploited Actions misconfiguration."},
          {icon:"🛡️",title:"Branch Protection",desc:"Checks whether the default branch has required reviews, status checks, and push restrictions."},
        ].map(f => (
          <div key={f.title} className="feature">
            <div className="feature-icon">{f.icon}</div>
            <div className="feature-title">{f.title}</div>
            <div className="feature-desc">{f.desc}</div>
          </div>
        ))}
      </div>
    </div>
  )
}
