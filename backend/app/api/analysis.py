"""
Analysis API Endpoints
Start, monitor, and retrieve memory forensics analysis results.
"""

import uuid
import logging
from datetime import datetime, timezone
from typing import Optional, List

from fastapi import APIRouter, HTTPException, status, Query

from app.core.database import get_collection
from app.core.config import settings
from app.models.schemas import (
    AnalysisRequest, AnalysisTaskResponse, AnalysisStatus, AnalysisMode
)
from app.workers.analysis_worker import run_analysis

router = APIRouter()
logger = logging.getLogger(__name__)


@router.post(
    "/analysis",
    response_model=AnalysisTaskResponse,
    status_code=status.HTTP_202_ACCEPTED
)
async def start_analysis(request: AnalysisRequest):
    """
    Start a new memory forensics analysis task.
    Returns task_id immediately; analysis runs asynchronously via Celery.
    """
    # Verify file exists
    uploads_col = get_collection("uploads")
    upload_doc = await uploads_col.find_one({"file_id": request.file_id})
    if not upload_doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"File '{request.file_id}' not found. Please upload it first."
        )

    task_id = str(uuid.uuid4())
    dump_path = upload_doc["file_path"]
    filename = upload_doc.get("original_filename", "unknown")
    mode = request.mode.value

    # Create initial analysis record in MongoDB
    analyses_col = get_collection("analyses")
    analysis_doc = {
        "task_id": task_id,
        "file_id": request.file_id,
        "filename": filename,
        "mode": mode,
        "status": AnalysisStatus.PENDING.value,
        "created_at": datetime.now(timezone.utc),
        "started_at": None,
        "completed_at": None,
        "vol2_profile": None,
        "processes": [],
        "network_connections": [],
        "malfind_entries": [],
        "dll_entries": [],
        "plugin_results": [],
        "suspicious_processes": [],
        "alerts": [],
        "total_score": 0,
        "overall_verdict": "pending",
        "errors": [],
    }
    await analyses_col.insert_one(analysis_doc)

    # Dispatch to Celery worker
    run_analysis.apply_async(
        kwargs={
            "task_id": task_id,
            "file_id": request.file_id,
            "dump_path": dump_path,
            "mode": mode
        },
        task_id=task_id
    )

    logger.info(f"Analysis queued: task_id={task_id}, file_id={request.file_id}, mode={mode}")

    return AnalysisTaskResponse(
        task_id=task_id,
        file_id=request.file_id,
        mode=mode,
        status=AnalysisStatus.PENDING,
        message=f"Analysis task queued. Poll /api/v1/analysis/{task_id} for status."
    )


@router.get("/analysis/{task_id}")
async def get_analysis_status(task_id: str):
    """
    Get status and results for an analysis task.
    Returns full results when status == 'completed'.
    """
    col = get_collection("analyses")
    doc = await col.find_one({"task_id": task_id}, {"_id": 0})
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis task '{task_id}' not found."
        )

    # Convert datetime objects for JSON serialization
    for field in ("created_at", "started_at", "completed_at"):
        if doc.get(field):
            doc[field] = str(doc[field])

    return doc


@router.get("/analysis/{task_id}/summary")
async def get_analysis_summary(task_id: str):
    """Get a lightweight summary of analysis results."""
    col = get_collection("analyses")
    projection = {
        "_id": 0, "task_id": 1, "filename": 1, "mode": 1, "status": 1,
        "overall_verdict": 1, "total_score": 1, "vol2_profile": 1,
        "created_at": 1, "completed_at": 1, "errors": 1
    }
    doc = await col.find_one({"task_id": task_id}, projection)
    if not doc:
        raise HTTPException(status_code=404, detail="Task not found")

    # Add counts without sending full data
    full_doc = await col.find_one({"task_id": task_id})
    if full_doc:
        doc["process_count"] = len(full_doc.get("processes", []))
        doc["connection_count"] = len(full_doc.get("network_connections", []))
        doc["alert_count"] = len(full_doc.get("alerts", []))
        doc["malfind_count"] = len(full_doc.get("malfind_entries", []))

    for field in ("created_at", "started_at", "completed_at"):
        if doc.get(field):
            doc[field] = str(doc[field])

    return doc


@router.get("/analyses")
async def list_analyses(
    limit: int = Query(default=20, ge=1, le=100),
    skip: int = Query(default=0, ge=0),
    status_filter: Optional[str] = Query(default=None, alias="status")
):
    """List all analysis tasks with pagination."""
    col = get_collection("analyses")
    query = {}
    if status_filter:
        query["status"] = status_filter

    projection = {
        "_id": 0, "task_id": 1, "filename": 1, "mode": 1, "status": 1,
        "overall_verdict": 1, "total_score": 1, "created_at": 1, "completed_at": 1
    }

    cursor = col.find(query, projection).sort("created_at", -1).skip(skip).limit(limit)
    docs = await cursor.to_list(length=limit)
    total = await col.count_documents(query)

    for doc in docs:
        for field in ("created_at", "completed_at"):
            if doc.get(field):
                doc[field] = str(doc[field])

    return {"total": total, "analyses": docs, "skip": skip, "limit": limit}


@router.delete("/analysis/{task_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_analysis(task_id: str):
    """Delete an analysis task and its results."""
    col = get_collection("analyses")
    result = await col.delete_one({"task_id": task_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Task not found")
