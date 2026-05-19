from fastapi import APIRouter, HTTPException
from app.models.scan import RepoScanRequest, RepoScanResponse, WorkflowScan, Finding, FindingCategory, Severity
from app.services.github import get_repo_info, get_workflow_files, get_file_content, get_branch_protection
from app.analyzers.workflow import analyze_workflow, calculate_risk_score, get_risk_level
from datetime import datetime, timezone
import httpx

router = APIRouter()

@router.post("/repo", response_model=RepoScanResponse)
async def scan_repo(req: RepoScanRequest):
    try:
        repo_info = await get_repo_info(req.owner, req.repo, req.token)
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 404:
            raise HTTPException(status_code=404, detail="Repository not found. Make sure it is public or provide a valid token.")
        raise HTTPException(status_code=400, detail=f"GitHub API error: {e.response.status_code}")
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    default_branch = repo_info.get("default_branch","main")
    workflow_files = []
    try:
        workflow_files = await get_workflow_files(req.owner, req.repo, req.token)
    except Exception:
        pass

    workflow_scans = []
    all_findings = []

    for wf in workflow_files:
        try:
            content = await get_file_content(req.owner, req.repo, wf["path"], req.token)
            findings = analyze_workflow(wf["path"], content)
            workflow_scans.append(WorkflowScan(file=wf["path"], findings=findings, lines_scanned=len(content.split("\n"))))
            all_findings.extend(findings)
        except Exception:
            continue

    # Branch protection
    try:
        bp = await get_branch_protection(req.owner, req.repo, default_branch, req.token)
        if bp is None:
            f = Finding(
                id="bp-001",
                title=f"No branch protection on '{default_branch}'",
                category=FindingCategory.missing_protection,
                severity=Severity.high,
                file=f"Branch: {default_branch}",
                description=f"The default branch has no protection rules. Anyone with write access can push directly, bypassing code review.",
                remediation="Enable branch protection: require PR reviews, status checks, and restrict direct pushes.",
                references=["https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches"],
                cvss_like_score=7.0,
            )
            all_findings.append(f)
            if workflow_scans:
                workflow_scans[0].findings.append(f)
    except Exception:
        pass

    risk_score = calculate_risk_score(all_findings)
    return RepoScanResponse(
        owner=req.owner, repo=req.repo, default_branch=default_branch,
        total_workflows=len(workflow_scans), total_findings=len(all_findings),
        critical_count=sum(1 for f in all_findings if f.severity==Severity.critical),
        high_count=sum(1 for f in all_findings if f.severity==Severity.high),
        medium_count=sum(1 for f in all_findings if f.severity==Severity.medium),
        low_count=sum(1 for f in all_findings if f.severity==Severity.low),
        risk_score=risk_score, risk_level=get_risk_level(risk_score),
        workflow_scans=workflow_scans,
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )
