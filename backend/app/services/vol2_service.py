"""
Volatility 2 Integration Service
Handles profile auto-detection and plugin execution for Volatility 2.
"""

import subprocess
import json
import re
import logging
import time
import os
from typing import Optional, Dict, Any, List, Tuple

from app.core.config import settings

logger = logging.getLogger(__name__)

# Default plugins for fileless malware detection
VOL2_PLUGINS = [
    "pslist",
    "pstree",
    "cmdline",
    "netscan",
    "malfind",
    "dlllist",
]


def detect_profile(dump_path: str, timeout: int = 120) -> Optional[str]:
    """
    Auto-detect the Volatility 2 profile using imageinfo plugin.
    Returns the best matching profile string or None if detection fails.
    """
    logger.info(f"[Vol2] Running imageinfo for profile detection...")

    # `vol2` wrapper script hardcodes `python2` internally — no collision possible
    cmd = [
        "vol2",
        "-f", dump_path,
        "imageinfo",
        "--output=text"
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout
        )

        output = result.stdout + result.stderr

        # Parse: "Suggested Profile(s) : Win7SP1x64, Win7SP0x64, ..."
        match = re.search(
            r"Suggested Profile\(s\)\s*:\s*([^\n]+)",
            output,
            re.IGNORECASE
        )
        if match:
            profiles_str = match.group(1).strip()
            # Take the first (highest confidence) profile
            profiles = [p.strip() for p in profiles_str.split(",")]
            profile = profiles[0].split("(")[0].strip()    # Remove confidence %
            logger.info(f"[Vol2] Detected profile: {profile}")
            return profile

        logger.warning("[Vol2] Could not detect profile from imageinfo output")
        return None

    except subprocess.TimeoutExpired:
        logger.error("[Vol2] imageinfo timed out")
        return None
    except Exception as e:
        logger.error(f"[Vol2] Profile detection error: {e}")
        return None


def run_vol2_plugin(
    dump_path: str,
    plugin: str,
    profile: str,
    timeout: int = None
) -> Dict[str, Any]:
    """
    Execute a single Volatility 2 plugin with JSON output.
    Falls back to text output and basic parsing if JSON unavailable.
    """
    if timeout is None:
        timeout = settings.PLUGIN_TIMEOUT

    # vol2 wrapper calls python2 internally — fully isolated from Python 3
    cmd = [
        "vol2",
        "-f", dump_path,
        f"--profile={profile}",
        plugin,
        "--output=json"
    ]

    logger.info(f"[Vol2] Running: {plugin} (profile={profile})")
    start_time = time.time()

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        duration = time.time() - start_time

        if result.returncode != 0 and not result.stdout.strip():
            # Try text output as fallback
            return _run_vol2_text_fallback(dump_path, plugin, profile, timeout)

        parsed = _parse_vol2_json(result.stdout, plugin)

        return {
            "plugin": f"vol2.{plugin}",
            "engine": "vol2",
            "status": "success",
            "raw_output": result.stdout[:50000],
            "parsed_data": parsed,
            "error": result.stderr[:500] if result.stderr else None,
            "duration_seconds": duration
        }

    except subprocess.TimeoutExpired:
        logger.warning(f"[Vol2] Plugin {plugin} timed out after {timeout}s")
        return {
            "plugin": f"vol2.{plugin}",
            "engine": "vol2",
            "status": "timeout",
            "raw_output": None,
            "parsed_data": None,
            "error": f"Plugin timed out after {timeout} seconds",
            "duration_seconds": timeout
        }
    except Exception as e:
        logger.error(f"[Vol2] Error running {plugin}: {e}")
        return {
            "plugin": f"vol2.{plugin}",
            "engine": "vol2",
            "status": "failed",
            "raw_output": None,
            "parsed_data": None,
            "error": str(e),
            "duration_seconds": time.time() - start_time
        }


def _run_vol2_text_fallback(
    dump_path: str, plugin: str, profile: str, timeout: int
) -> Dict[str, Any]:
    """Fallback: run plugin with text output and parse manually."""
    cmd = [
        "vol2",
        "-f", dump_path,
        f"--profile={profile}",
        plugin,
        "--output=text"
    ]
    start = time.time()
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        parsed = _parse_vol2_text(result.stdout, plugin)
        return {
            "plugin": f"vol2.{plugin}",
            "engine": "vol2",
            "status": "success" if result.returncode == 0 else "partial",
            "raw_output": result.stdout[:50000],
            "parsed_data": parsed,
            "error": result.stderr[:500] if result.stderr else None,
            "duration_seconds": time.time() - start
        }
    except Exception as e:
        return {
            "plugin": f"vol2.{plugin}",
            "engine": "vol2",
            "status": "failed",
            "raw_output": None,
            "parsed_data": None,
            "error": str(e),
            "duration_seconds": time.time() - start
        }


def _parse_vol2_json(raw_output: str, plugin: str) -> List[Dict[str, Any]]:
    """Parse Volatility 2 JSON output format."""
    if not raw_output or not raw_output.strip():
        return []

    try:
        # Vol2 JSON: {"columns": [...], "rows": [[...], ...]}
        start = raw_output.find('{')
        if start == -1:
            return []

        data = json.loads(raw_output[start:])
        columns = data.get("columns", [])
        rows = data.get("rows", [])

        if not columns:
            return []

        norm_cols = [c.lower().replace(" ", "_").strip() for c in columns]
        parsed = []
        for row in rows:
            if isinstance(row, list):
                entry = dict(zip(norm_cols, row))
                parsed.append(entry)
        return parsed

    except Exception as e:
        logger.warning(f"[Vol2] JSON parse error for {plugin}: {e}")
        return []


def _parse_vol2_text(raw_output: str, plugin: str) -> List[Dict[str, Any]]:
    """
    Best-effort text parser for Vol2 output.
    Handles common table formats with header rows.
    """
    if not raw_output:
        return []

    lines = [l for l in raw_output.splitlines() if l.strip()]
    if len(lines) < 2:
        return []

    results = []
    # Find header line (contains column-like words)
    header_line = None
    data_start = 0
    for i, line in enumerate(lines):
        if re.match(r'^[\w\s]+$', line) and i < 5:
            # Likely header
            if re.search(r'pid|name|offset|port|addr', line, re.IGNORECASE):
                header_line = i
                data_start = i + 1
                break

    if header_line is not None:
        # Split by multiple spaces to get columns
        headers = re.split(r'\s{2,}', lines[header_line].strip())
        for line in lines[data_start:]:
            if line.startswith('-') or not line.strip():
                continue
            values = re.split(r'\s{2,}', line.strip())
            if values:
                entry = {"raw_line": line.strip()}
                for j, h in enumerate(headers):
                    if j < len(values):
                        entry[h.lower().strip()] = values[j]
                results.append(entry)
    else:
        # No structured header; store raw lines
        for line in lines:
            results.append({"raw_line": line.strip()})

    return results


def run_all_vol2_plugins(
    dump_path: str,
    profile: str = None,
    plugins: List[str] = None
) -> Tuple[Optional[str], List[Dict[str, Any]]]:
    """
    Detect profile (if not provided) and run all Vol2 plugins.
    Returns (profile, list of plugin results).
    """
    if not profile:
        profile = detect_profile(dump_path)

    if not profile:
        logger.error("[Vol2] Cannot run plugins without a profile")
        return None, [{
            "plugin": "vol2.imageinfo",
            "engine": "vol2",
            "status": "failed",
            "error": "Could not auto-detect profile",
            "parsed_data": None,
            "raw_output": None,
            "duration_seconds": 0
        }]

    target_plugins = plugins or VOL2_PLUGINS
    results = []

    for plugin in target_plugins:
        result = run_vol2_plugin(dump_path, plugin, profile)
        results.append(result)

        if result["status"] == "success":
            count = len(result.get("parsed_data") or [])
            logger.info(f"[Vol2] {plugin}: {count} entries ({result['duration_seconds']:.1f}s)")
        else:
            logger.warning(f"[Vol2] {plugin}: {result['status']}")

    return profile, results
