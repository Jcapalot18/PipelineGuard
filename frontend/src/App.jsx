import { useState } from "react"
import Scanner from "./pages/Scanner"
import Results from "./pages/Results"

export default function App() {
  const [results, setResults] = useState(null)
  const [scanning, setScanning] = useState(false)

  return (
    <div>
      <nav className="nav">
        <div className="nav-logo">
          <div className="nav-logo-mark">
            <svg viewBox="0 0 16 16" fill="none" stroke="white" strokeWidth="1.5">
              <path d="M8 1L2 4v5c0 3 2.5 5.5 6 6 3.5-.5 6-3 6-6V4L8 1z"/>
              <path d="M5.5 8l2 2 3-3"/>
            </svg>
          </div>
          PipelineGuard
        </div>
        <span className="nav-pill">CI/CD Security</span>
        <div className="nav-right">
          <a href="https://github.com/Jcapalot18/pipelineguard" target="_blank" className="nav-link">GitHub</a>
        </div>
      </nav>
      <Scanner onResults={setResults} scanning={scanning} setScanning={setScanning} />
      {results && <Results data={results} onClear={() => setResults(null)} />}
    </div>
  )
}
