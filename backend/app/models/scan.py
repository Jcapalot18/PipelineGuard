from pydantic import BaseModel
from typing import List, Optional
from enum import Enum

class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"

class FindingCategory(str, Enum):
    secret_exposure = "Secret Exposure"
    unpinned_action = "Unpinned Action"
    excessive_permissions = "Excessive Permissions"
    script_injection = "Script Injection"
    insecure_trigger = "Insecure Trigger"
    missing_protection = "Missing Branch Protection"
    insecure_image = "Insecure Docker Image"
    info_disclosure = "Information Disclosure"

class Finding(BaseModel):
    id: str
    title: str
    category: FindingCategory
    severity: Severity
    file: str
    line: Optional[int] = None
    snippet: Optional[str] = None
    description: str
    remediation: str
    references: List[str] = []
    cvss_like_score: float = 0.0

class WorkflowScan(BaseModel):
    file: str
    findings: List[Finding] = []
    lines_scanned: int = 0

class RepoScanRequest(BaseModel):
    owner: str
    repo: str
    token: Optional[str] = None

class RepoScanResponse(BaseModel):
    owner: str
    repo: str
    default_branch: str
    total_workflows: int
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    risk_score: int
    risk_level: str
    workflow_scans: List[WorkflowScan]
    branch_protection: Optional[dict] = None
    scanned_at: str
