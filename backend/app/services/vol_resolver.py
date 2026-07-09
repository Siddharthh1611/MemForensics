"""
vol_resolver.py
Auto-discovers the correct Volatility 2 and Volatility 3 commands at runtime.
Tries multiple known entry points in order until one works.
"""

import subprocess
import logging

logger = logging.getLogger(__name__)

# Cached commands after first discovery
_vol3_cmd = None
_vol2_cmd = None


def _test(cmd: list, keyword: str, timeout: int = 15) -> bool:
    """Run cmd --help and check if keyword appears in output."""
    try:
        r = subprocess.run(
            cmd + ["--help"],
            capture_output=True,
            text=True,
            timeout=timeout
        )
        out = (r.stdout + r.stderr).lower()
        return keyword in out
    except Exception as e:
        logger.debug(f"[Resolver] probe failed {cmd}: {e}")
        return False


def get_vol3_cmd() -> list:
    """
    Return the working Volatility 3 command as a list.
    Tries entry points in this order:
      1. /opt/vol3env/bin/vol        (pip console script — most common)
      2. /opt/vol3env/bin/volatility (alternate pip script name)
      3. vol                         (if on system PATH)
      4. volatility                  (alternate PATH name)
      5. /usr/local/bin/vol          (system-wide install)
    """
    global _vol3_cmd
    if _vol3_cmd is not None:
        return _vol3_cmd

    candidates = [
        ["/opt/vol3env/bin/vol"],
        ["/opt/vol3env/bin/volatility"],
        ["vol"],
        ["volatility"],
        ["/usr/local/bin/vol"],
        ["/usr/local/bin/volatility"],
    ]

    for cmd in candidates:
        logger.info(f"[Resolver] Testing vol3: {' '.join(cmd)}")
        if _test(cmd, "volatility"):
            _vol3_cmd = cmd
            logger.info(f"[Resolver] ✓ vol3 working: {' '.join(cmd)}")
            return _vol3_cmd
        logger.warning(f"[Resolver] ✗ vol3 not working: {' '.join(cmd)}")

    # Last resort fallback
    _vol3_cmd = ["/opt/vol3env/bin/vol"]
    logger.error(
        "[Resolver] vol3 NOT FOUND via any candidate. "
        "Run inside container: /opt/vol3env/bin/pip install volatility3"
    )
    return _vol3_cmd


def get_vol2_cmd() -> list:
    """
    Return the working Volatility 2 command as a list.
    Tries entry points in this order:
      1. python2 /opt/volatility2/vol.py   (our standard install path)
      2. /usr/bin/python2 /opt/...         (explicit python2 path)
      3. python2.7 /opt/...                (explicit version)
      4. vol2                              (wrapper script if created)
    """
    global _vol2_cmd
    if _vol2_cmd is not None:
        return _vol2_cmd

    candidates = [
        ["python2",        "/opt/volatility2/vol.py"],
        ["/usr/bin/python2",   "/opt/volatility2/vol.py"],
        ["/usr/bin/python2.7", "/opt/volatility2/vol.py"],
        ["python2.7",      "/opt/volatility2/vol.py"],
        ["vol2"],
    ]

    for cmd in candidates:
        logger.info(f"[Resolver] Testing vol2: {' '.join(cmd)}")
        if _test(cmd, "volatility"):
            _vol2_cmd = cmd
            logger.info(f"[Resolver] ✓ vol2 working: {' '.join(cmd)}")
            return _vol2_cmd
        logger.warning(f"[Resolver] ✗ vol2 not working: {' '.join(cmd)}")

    _vol2_cmd = ["python2", "/opt/volatility2/vol.py"]
    logger.error(
        "[Resolver] vol2 NOT FOUND via any candidate. "
        "Check that python2 and /opt/volatility2/vol.py exist in the container."
    )
    return _vol2_cmd


def reset_cache():
    """Force re-discovery on next call. Call this after installing vol tools."""
    global _vol3_cmd, _vol2_cmd
    _vol3_cmd = None
    _vol2_cmd = None
    logger.info("[Resolver] Cache cleared — will re-discover on next call")
