"""
Volatility 3 Integration Service
Runs Vol3 plugins via subprocess and parses JSON output.
"""

import subprocess
import json
import logging
import time
import os
from typing import Optional, Dict, Any, List

from app.core.config import settings
from app.services.vol_resolver import get_vol3_cmd   # ✅ IMPORTANT

logger = logging.getLogger(__name__)

# Default plugins to run for fileless malware detection
VOL3_PLUGINS = [
    "windows.pslist.PsList",
    "windows.pstree.PsTree",
    "windows.cmdline.CmdLine",
    "windows.netscan.NetScan",
    "windows.malfind.Malfind",
    "windows.dlllist.DllList",
]

# Optional plugins
VOL3_OPTIONAL_PLUGINS = [
    "timeliner.Timeliner",
]


def run_vol3_plugin(
    dump_path: str,
    plugin: str,
    timeout: int = None
) -> Dict[str, Any]:
    """
    Execute a single Volatility 3 plugin against a memory dump.
    """

    if timeout is None:
        timeout = settings.PLUGIN_TIMEOUT

    # ✅ FIX 1: Ensure correct full path inside container
    if not dump_path.startswith("/app/uploads/"):
        dump_path = f"/app/uploads/{os.path.basename(dump_path)}"

    # ✅ FIX 2: Use resolver instead of hardcoded 'vol3'
    vol3_cmd = get_vol3_cmd() + [
        "--quiet",
        "--output", "json",
        "-f", dump_path,
        plugin
    ]

    logger.info(f"[Vol3] Running: {plugin} on {dump_path}")
    start_time = time.time()

    try:
        result = subprocess.run(
            vol3_cmd,
            capture_output=True,
            text=True,
            timeout=timeout
        )

        duration = time.time() - start_time

        if result.returncode != 0 and not result.stdout:
            return {
                "plugin": plugin,
                "engine": "vol3",
                "status": "failed",
                "raw_output": result.stdout,
                "parsed_data": None,
                "error": result.stderr[:2000],
                "duration_seconds": duration
            }

        parsed = _parse_vol3_json(result.stdout, plugin)

        return {
            "plugin": plugin,
            "engine": "vol3",
            "status": "success",
            "raw_output": result.stdout[:50000],
            "parsed_data": parsed,
            "error": result.stderr[:500] if result.stderr else None,
            "duration_seconds": duration
        }

    except subprocess.TimeoutExpired:
        logger.warning(f"[Vol3] Plugin {plugin} timed out after {timeout}s")
        return {
            "plugin": plugin,
            "engine": "vol3",
            "status": "timeout",
            "raw_output": None,
            "parsed_data": None,
            "error": f"Plugin timed out after {timeout} seconds",
            "duration_seconds": timeout
        }

    except Exception as e:
        logger.error(f"[Vol3] Unexpected error running {plugin}: {e}")
        return {
            "plugin": plugin,
            "engine": "vol3",
            "status": "failed",
            "raw_output": None,
            "parsed_data": None,
            "error": str(e),
            "duration_seconds": time.time() - start_time
        }


def _parse_vol3_json(raw_output: str, plugin: str) -> Optional[List[Dict[str, Any]]]:
    """
    Parse Vol3 JSON output into structured data.
    """

    if not raw_output or not raw_output.strip():
        return []

    try:
        start = raw_output.find('{')
        if start == -1:
            return []

        json_str = raw_output[start:]
        data = json.loads(json_str)

        columns = data.get("columns", [])
        rows = data.get("rows", [])

        if not columns:
            return []

        norm_cols = [c.lower().replace(" ", "_").replace("-", "_") for c in columns]

        parsed = []
        for row in rows:
            if isinstance(row, list) and len(row) == len(norm_cols):
                entry = {}
                for i, col in enumerate(norm_cols):
                    val = row[i]
                    if val in ("N/A", "-", "None", None):
                        val = None
                    entry[col] = val
                parsed.append(entry)
            elif isinstance(row, dict):
                parsed.append(row)

        logger.info(f"[Vol3] Parsed {len(parsed)} rows from {plugin}")
        return parsed

    except json.JSONDecodeError as e:
        logger.warning(f"[Vol3] JSON parse error for {plugin}: {e}")
        return [{"raw": raw_output[:1000]}]

    except Exception as e:
        logger.error(f"[Vol3] Parse error for {plugin}: {e}")
        return []


def run_all_vol3_plugins(
    dump_path: str,
    plugins: List[str] = None
) -> List[Dict[str, Any]]:
    """
    Run all Volatility 3 plugins.
    """

    target_plugins = plugins or VOL3_PLUGINS
    results = []

    for plugin in target_plugins:
        result = run_vol3_plugin(dump_path, plugin)
        results.append(result)

        if result["status"] == "success":
            count = len(result.get("parsed_data") or [])
            logger.info(f"[Vol3] {plugin}: {count} entries ({result['duration_seconds']:.1f}s)")
        else:
            logger.warning(f"[Vol3] {plugin}: {result['status']} - {result.get('error', '')[:100]}")

    return results