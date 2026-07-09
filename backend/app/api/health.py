"""Health check router - imported from reports.py."""
from fastapi import APIRouter
router = APIRouter()

@router.get("/ping")
async def ping():
    return {"pong": True}
