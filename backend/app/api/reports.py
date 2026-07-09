"""Reports API and Health Check endpoints."""

import os
import logging
from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

from app.core.config import settings
from app.core.database import get_collection

router = APIRouter()
logger = logging.getLogger(__name__)


# ─── Reports ──────────────────────────────────────────────────────────────────

reports_router = APIRouter()


@reports_router.get("/report/{task_id}/json")
async def download_json_report(task_id: str):
    """Download the JSON analysis report."""
    path = os.path.join(settings.REPORT_DIR, f"{task_id}_report.json")
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Report not yet generated. Check analysis status.")
    return FileResponse(path, media_type="application/json", filename=f"memforensics_{task_id}.json")


@reports_router.get("/report/{task_id}/html")
async def download_html_report(task_id: str):
    """Download the HTML analysis report."""
    path = os.path.join(settings.REPORT_DIR, f"{task_id}_report.html")
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Report not yet generated.")
    return FileResponse(path, media_type="text/html", filename=f"memforensics_{task_id}.html")


router.include_router(reports_router, tags=["reports"])


# ─── Health Check ─────────────────────────────────────────────────────────────

health_router = APIRouter()


@health_router.get("/health")
async def health_check():
    """System health check - verifies DB connectivity."""
    health = {
        "status": "healthy",
        "services": {
            "api": "up",
            "mongodb": "unknown",
            "uploads_dir": "unknown"
        }
    }

    # Check MongoDB
    try:
        col = get_collection("analyses")
        await col.count_documents({})
        health["services"]["mongodb"] = "up"
    except Exception as e:
        health["services"]["mongodb"] = f"down: {str(e)[:50]}"
        health["status"] = "degraded"

    # Check upload directory
    if os.path.exists(settings.UPLOAD_DIR) and os.access(settings.UPLOAD_DIR, os.W_OK):
        health["services"]["uploads_dir"] = "up"
    else:
        health["services"]["uploads_dir"] = "down"
        health["status"] = "degraded"

    return health


router.include_router(health_router, tags=["health"])
