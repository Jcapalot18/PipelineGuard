from fastapi import APIRouter
router = APIRouter()
@router.get("/health")
async def health():
    return {"status": "ok", "service": "PipelineGuard", "version": "1.0.0"}
