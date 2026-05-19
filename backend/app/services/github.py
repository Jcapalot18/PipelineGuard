import httpx
import base64
from typing import List, Dict, Optional

GITHUB_API = "https://api.github.com"

def _headers(token=None):
    h = {"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"}
    if token: h["Authorization"] = f"Bearer {token}"
    return h

async def get_repo_info(owner, repo, token=None):
    async with httpx.AsyncClient(timeout=15.0) as c:
        r = await c.get(f"{GITHUB_API}/repos/{owner}/{repo}", headers=_headers(token))
        r.raise_for_status()
        return r.json()

async def get_workflow_files(owner, repo, token=None):
    workflows = []
    async with httpx.AsyncClient(timeout=15.0) as c:
        r = await c.get(f"{GITHUB_API}/repos/{owner}/{repo}/contents/.github/workflows", headers=_headers(token))
        if r.status_code == 404: return []
        r.raise_for_status()
        for item in r.json():
            if item.get("name","").endswith((".yml",".yaml")):
                workflows.append(item)
    return workflows

async def get_file_content(owner, repo, path, token=None):
    async with httpx.AsyncClient(timeout=15.0) as c:
        r = await c.get(f"{GITHUB_API}/repos/{owner}/{repo}/contents/{path}", headers=_headers(token))
        r.raise_for_status()
        return base64.b64decode(r.json().get("content","")).decode("utf-8","replace")

async def get_branch_protection(owner, repo, branch, token=None):
    async with httpx.AsyncClient(timeout=15.0) as c:
        r = await c.get(f"{GITHUB_API}/repos/{owner}/{repo}/branches/{branch}/protection", headers=_headers(token))
        if r.status_code in (404,403): return None
        if r.status_code == 200: return r.json()
        return None
