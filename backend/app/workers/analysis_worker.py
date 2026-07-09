"""
Celery Analysis Worker
Orchestrates the full analysis pipeline:
  1. Determine analysis mode (vol2 / vol3 / hybrid)
  2. Run Volatility plugins
  3. Parse and normalize output
  4. Run correlation engine
  5. Persist results to MongoDB
  6. Generate reports
"""

import asyncio
import logging
import os
from datetime import datetime, timezone
from typing import Optional

from celery import Task
from pymongo import MongoClient

from app.core.celery_app import celery_app
from app.core.config import settings
from app.models.schemas import AnalysisStatus, AnalysisMode
from app.services.vol2_service import run_all_vol2_plugins
from app.services.vol3_service import run_all_vol3_plugins
from app.services.output_parser import aggregate_plugin_results
from app.services.correlation_engine import run_correlation
from app.services.report_service import generate_json_report, generate_html_report

logger = logging.getLogger(__name__)

# Synchronous MongoDB client for Celery worker (not async)
_mongo_client: Optional[MongoClient] = None


def _get_mongo_db():
    """Get synchronous MongoDB client (for use in Celery worker)."""
    global _mongo_client
    if _mongo_client is None:
        _mongo_client = MongoClient(settings.MONGO_URI)
    return _mongo_client[settings.MONGO_DB]


def _update_task_status(db, task_id: str, status: str, extra: dict = None):
    """Update task status in MongoDB."""
    update = {"$set": {"status": status, **(extra or {})}}
    db.analyses.update_one({"task_id": task_id}, update)


@celery_app.task(
    bind=True,
    name="app.workers.analysis_worker.run_analysis",
    max_retries=2,
    default_retry_delay=30
)
def run_analysis(self: Task, task_id: str, file_id: str, dump_path: str, mode: str):
    """
    Main Celery task: run memory forensics analysis on a RAM dump.

    Args:
        task_id: Unique analysis task ID
        file_id: Uploaded file reference ID
        dump_path: Absolute path to the RAM dump file on disk
        mode: Analysis mode ("vol2" | "vol3" | "hybrid")
    """
    db = _get_mongo_db()
    logger.info(f"[Worker] Starting analysis task_id={task_id}, mode={mode}, file={dump_path}")

    # ── Validate file exists ──────────────────────────────────────────────────
    if not os.path.exists(dump_path):
        err = f"Dump file not found: {dump_path}"
        logger.error(f"[Worker] {err}")
        _update_task_status(db, task_id, AnalysisStatus.FAILED.value, {
            "errors": [err],
            "completed_at": datetime.now(timezone.utc)
        })
        return {"status": "failed", "error": err}

    # ── Mark as running ───────────────────────────────────────────────────────
    _update_task_status(db, task_id, AnalysisStatus.RUNNING.value, {
        "started_at": datetime.now(timezone.utc)
    })

    all_plugin_results = []
    vol2_profile = None
    errors = []

    try:
        # ── Run Volatility 2 ──────────────────────────────────────────────────
        if mode in (AnalysisMode.VOL2_ONLY.value, AnalysisMode.HYBRID.value):
            logger.info("[Worker] Running Volatility 2 analysis...")
            try:
                vol2_profile, vol2_results = run_all_vol2_plugins(dump_path)
                all_plugin_results.extend(vol2_results)
                logger.info(f"[Worker] Vol2 complete: {len(vol2_results)} plugin results")
            except Exception as e:
                err = f"Vol2 analysis error: {str(e)}"
                logger.error(f"[Worker] {err}")
                errors.append(err)

        # ── Run Volatility 3 ──────────────────────────────────────────────────
        if mode in (AnalysisMode.VOL3_ONLY.value, AnalysisMode.HYBRID.value):
            logger.info("[Worker] Running Volatility 3 analysis...")
            try:
                vol3_results = run_all_vol3_plugins(dump_path)
                all_plugin_results.extend(vol3_results)
                logger.info(f"[Worker] Vol3 complete: {len(vol3_results)} plugin results")
            except Exception as e:
                err = f"Vol3 analysis error: {str(e)}"
                logger.error(f"[Worker] {err}")
                errors.append(err)

        # ── Parse and aggregate output ────────────────────────────────────────
        logger.info("[Worker] Aggregating plugin results...")
        aggregated = aggregate_plugin_results(all_plugin_results)

        processes = aggregated["processes"]
        connections = aggregated["network_connections"]
        malfind_entries = aggregated["malfind_entries"]
        dll_entries = aggregated["dll_entries"]

        logger.info(
            f"[Worker] Parsed: {len(processes)} processes, "
            f"{len(connections)} connections, "
            f"{len(malfind_entries)} malfind entries"
        )

        # ── Run correlation engine ────────────────────────────────────────────
        logger.info("[Worker] Running correlation engine...")
        alerts, suspicious_processes, total_score, overall_verdict = run_correlation(
            processes, connections, malfind_entries, dll_entries
        )

        logger.info(
            f"[Worker] Correlation: {len(alerts)} alerts, "
            f"score={total_score}, verdict={overall_verdict}"
        )

        # ── Serialize to dicts for MongoDB storage ────────────────────────────
        plugin_results_dicts = all_plugin_results  # Already dicts

        processes_dicts = [p.model_dump() for p in processes]
        connections_dicts = [c.model_dump() for c in connections]
        malfind_dicts = [m.model_dump() for m in malfind_entries]
        dll_dicts = [d.model_dump() for d in dll_entries]
        alerts_dicts = [a.model_dump() for a in alerts]
        suspicious_dicts = [
            {**sp.model_dump(), "alerts": [a.model_dump() for a in sp.alerts]}
            for sp in suspicious_processes
        ]

        # ── Determine final status ────────────────────────────────────────────
        final_status = AnalysisStatus.COMPLETED.value
        if errors and not all_plugin_results:
            final_status = AnalysisStatus.FAILED.value
        elif errors:
            final_status = AnalysisStatus.PARTIAL.value

        # ── Persist full results to MongoDB ───────────────────────────────────
        completed_at = datetime.now(timezone.utc)
        result_doc = {
            "status": final_status,
            "completed_at": completed_at,
            "vol2_profile": vol2_profile,
            "processes": processes_dicts,
            "network_connections": connections_dicts,
            "malfind_entries": malfind_dicts,
            "dll_entries": dll_dicts,
            "plugin_results": plugin_results_dicts,
            "suspicious_processes": suspicious_dicts,
            "alerts": alerts_dicts,
            "total_score": total_score,
            "overall_verdict": overall_verdict,
            "errors": errors,
        }
        db.analyses.update_one({"task_id": task_id}, {"$set": result_doc})
        logger.info(f"[Worker] Results persisted to MongoDB for task_id={task_id}")

        # ── Generate reports ──────────────────────────────────────────────────
        try:
            # Get the full doc for report generation
            doc = db.analyses.find_one({"task_id": task_id})
            if doc:
                doc.pop("_id", None)
                generate_json_report(doc, task_id)
                generate_html_report(doc, task_id)
        except Exception as e:
            logger.warning(f"[Worker] Report generation failed: {e}")
            errors.append(f"Report generation error: {str(e)}")

        logger.info(
            f"[Worker] Analysis complete: task_id={task_id}, "
            f"verdict={overall_verdict}, status={final_status}"
        )

        return {
            "status": final_status,
            "verdict": overall_verdict,
            "total_score": total_score,
            "alert_count": len(alerts)
        }

    except Exception as e:
        logger.exception(f"[Worker] Unexpected error in task {task_id}: {e}")
        db.analyses.update_one({"task_id": task_id}, {"$set": {
            "status": AnalysisStatus.FAILED.value,
            "errors": errors + [str(e)],
            "completed_at": datetime.now(timezone.utc)
        }})

        # Retry on transient errors
        try:
            raise self.retry(exc=e)
        except self.MaxRetriesExceededError:
            return {"status": "failed", "error": str(e)}
