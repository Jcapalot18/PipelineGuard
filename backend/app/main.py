from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.routers import scan, github, health

app = FastAPI(title="PipelineGuard", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
app.include_router(health.router, prefix="/api")
app.include_router(github.router, prefix="/api/github")
app.include_router(scan.router, prefix="/api/scan")
