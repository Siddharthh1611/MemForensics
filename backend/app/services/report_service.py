"""
Report Generation Service
Generates JSON and PDF reports from analysis results.
"""

import json
import os
import logging
from datetime import datetime
from typing import Dict, Any

from app.core.config import settings

logger = logging.getLogger(__name__)


def generate_json_report(analysis_doc: Dict[str, Any], task_id: str) -> str:
    """
    Generate a structured JSON report from analysis results.
    Returns the file path of the saved report.
    """
    report_path = os.path.join(settings.REPORT_DIR, f"{task_id}_report.json")

    # Build clean report structure
    report = {
        "report_metadata": {
            "generated_at": datetime.utcnow().isoformat(),
            "task_id": task_id,
            "tool": "MemForensics v1.0",
            "analysis_mode": analysis_doc.get("mode"),
        },
        "file_info": {
            "filename": analysis_doc.get("filename"),
            "file_id": analysis_doc.get("file_id"),
        },
        "summary": {
            "status": analysis_doc.get("status"),
            "overall_verdict": analysis_doc.get("overall_verdict"),
            "total_score": analysis_doc.get("total_score"),
            "alert_count": len(analysis_doc.get("alerts", [])),
            "suspicious_process_count": len(analysis_doc.get("suspicious_processes", [])),
            "started_at": str(analysis_doc.get("started_at")),
            "completed_at": str(analysis_doc.get("completed_at")),
        },
        "alerts": analysis_doc.get("alerts", []),
        "suspicious_processes": analysis_doc.get("suspicious_processes", []),
        "processes": analysis_doc.get("processes", []),
        "network_connections": analysis_doc.get("network_connections", []),
        "malfind_entries": analysis_doc.get("malfind_entries", []),
        "plugin_results_summary": [
            {
                "plugin": r.get("plugin"),
                "engine": r.get("engine"),
                "status": r.get("status"),
                "duration_seconds": r.get("duration_seconds"),
                "error": r.get("error"),
            }
            for r in analysis_doc.get("plugin_results", [])
        ],
        "errors": analysis_doc.get("errors", [])
    }

    os.makedirs(settings.REPORT_DIR, exist_ok=True)
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2, default=str)

    logger.info(f"JSON report saved: {report_path}")
    return report_path


def generate_html_report(analysis_doc: Dict[str, Any], task_id: str) -> str:
    """
    Generate an HTML report for browser viewing / PDF printing.
    Returns file path.
    """
    verdict = analysis_doc.get("overall_verdict", "clean")
    verdict_color = {
        "clean": "#22c55e",
        "suspicious": "#f59e0b",
        "malicious": "#ef4444"
    }.get(verdict, "#6b7280")

    alerts_html = ""
    for alert in analysis_doc.get("alerts", []):
        sev_color = {
            "critical": "#ef4444",
            "high": "#f97316",
            "medium": "#f59e0b",
            "low": "#3b82f6"
        }.get(alert.get("severity", "low"), "#6b7280")

        alerts_html += f"""
        <div class="alert-card" style="border-left: 4px solid {sev_color}">
            <div class="alert-header">
                <span class="badge" style="background:{sev_color}">{alert.get('severity','').upper()}</span>
                <strong>{alert.get('rule','')}</strong>
                <span class="score">+{alert.get('score',0)} pts</span>
            </div>
            <p>{alert.get('description','')}</p>
            {f'<small>MITRE: {alert.get("mitre_technique","")}</small>' if alert.get("mitre_technique") else ''}
        </div>"""

    proc_rows = ""
    for p in analysis_doc.get("suspicious_processes", []):
        v_color = {
            "malicious": "#ef4444",
            "suspicious": "#f59e0b",
            "benign": "#22c55e"
        }.get(p.get("verdict", "benign"), "#6b7280")
        proc_rows += f"""
        <tr>
            <td>{p.get('pid','')}</td>
            <td>{p.get('name','')}</td>
            <td>{p.get('score','')}</td>
            <td><span style="color:{v_color};font-weight:bold">{p.get('verdict','').upper()}</span></td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>MemForensics Report - {task_id}</title>
<style>
  body {{ font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 20px; }}
  .header {{ background: #1e293b; padding: 30px; border-radius: 12px; margin-bottom: 24px; }}
  .verdict {{ font-size: 2rem; font-weight: bold; color: {verdict_color}; }}
  .score-box {{ display: inline-block; background: #334155; padding: 8px 20px; border-radius: 8px; margin: 8px 4px; }}
  .alert-card {{ background: #1e293b; padding: 16px; border-radius: 8px; margin: 8px 0; }}
  .alert-header {{ display: flex; align-items: center; gap: 12px; margin-bottom: 8px; }}
  .badge {{ padding: 2px 10px; border-radius: 4px; color: white; font-size: 0.75rem; }}
  .score {{ margin-left: auto; color: #94a3b8; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
  th, td {{ padding: 12px 16px; text-align: left; border-bottom: 1px solid #334155; }}
  th {{ background: #0f172a; color: #94a3b8; font-weight: 600; }}
  h2 {{ color: #94a3b8; margin-top: 32px; }}
  small {{ color: #64748b; }}
</style>
</head>
<body>
<div class="header">
  <h1>🔬 MemForensics Analysis Report</h1>
  <p><strong>Task ID:</strong> {task_id} &nbsp;|&nbsp;
     <strong>File:</strong> {analysis_doc.get('filename', 'N/A')} &nbsp;|&nbsp;
     <strong>Mode:</strong> {analysis_doc.get('mode', 'N/A')}</p>
  <div class="verdict">Verdict: {verdict.upper()}</div>
  <div>
    <span class="score-box">Total Score: <strong>{analysis_doc.get('total_score', 0)}</strong></span>
    <span class="score-box">Alerts: <strong>{len(analysis_doc.get('alerts', []))}</strong></span>
    <span class="score-box">Suspicious Procs: <strong>{len(analysis_doc.get('suspicious_processes', []))}</strong></span>
  </div>
</div>

<h2>🚨 Alerts ({len(analysis_doc.get('alerts', []))})</h2>
{alerts_html if alerts_html else '<p style="color:#64748b">No alerts generated.</p>'}

<h2>⚠️ Suspicious Processes</h2>
<table>
  <tr><th>PID</th><th>Name</th><th>Score</th><th>Verdict</th></tr>
  {proc_rows if proc_rows else '<tr><td colspan="4" style="color:#64748b">None detected</td></tr>'}
</table>

<p style="color:#475569;margin-top:40px;font-size:0.8rem">
  Generated by MemForensics v1.0 at {datetime.utcnow().isoformat()} UTC
</p>
</body>
</html>"""

    report_path = os.path.join(settings.REPORT_DIR, f"{task_id}_report.html")
    os.makedirs(settings.REPORT_DIR, exist_ok=True)
    with open(report_path, "w") as f:
        f.write(html)

    logger.info(f"HTML report saved: {report_path}")
    return report_path
