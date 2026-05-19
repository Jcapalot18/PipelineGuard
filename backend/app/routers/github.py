from fastapi import APIRouter, HTTPException, Query
from app.services.github import get_repo_info, get_workflow_files
from typing import Optional
import httpx

router = APIRouter()

@router.get("/repo")
async def repo_info(owner: str, repo: str, token: Optional[str] = Query(None)):
    try:
        info = await get_repo_info(owner, repo, token)
        return {"name":info.get("full_name"),"default_branch":info.get("default_branch","main"),"stars":info.get("stargazers_count",0),"private":info.get("private",False)}
    except httpx.HTTPStatusError as e:
        raise HTTPException(status_code=e.response.status_code, detail="Repository not found")
