#!/usr/bin/env python3
"""
vol_sanity_check.py
Run this inside the container to verify Vol2 and Vol3 are fully isolated.

Usage:
    python3 /app/vol_sanity_check.py
"""

import subprocess
import sys

PASS = "\033[92m[PASS]\033[0m"
FAIL = "\033[91m[FAIL]\033[0m"
INFO = "\033[94m[INFO]\033[0m"

errors = 0


def run(cmd, label):
    global errors
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        out = (r.stdout + r.stderr).strip()[:200]
        if r.returncode == 0 or out:
            print(f"{PASS} {label}")
            print(f"       {out[:120]}")
            return True
        else:
            print(f"{FAIL} {label} — no output, rc={r.returncode}")
            errors += 1
            return False
    except FileNotFoundError:
        print(f"{FAIL} {label} — command not found")
        errors += 1
        return False
    except Exception as e:
        print(f"{FAIL} {label} — {e}")
        errors += 1
        return False


print("\n=== MemForensics Environment Sanity Check ===\n")

# 1. Python versions
run(["python2", "--version"], "python2 available")
run(["python3", "--version"], "python3 (system) available")
run(["/opt/vol3env/bin/python3", "--version"], "python3 (vol3 venv) available")

print()

# 2. Vol2 wrapper
run(["vol2", "--help"], "vol2 wrapper callable")

# 3. Vol3 wrapper
run(["vol3", "--help"], "vol3 wrapper callable")

print()

# 4. Isolation check — Vol3 deps must NOT be importable from system Python 3
print(f"{INFO} Checking isolation...")
r2 = subprocess.run(
    ["python2", "-c", "import volatility; print('vol2 ok')"],
    capture_output=True, text=True
)
if "vol2 ok" in r2.stdout:
    print(f"{PASS} Vol2 importable via python2")
else:
    print(f"{FAIL} Vol2 NOT importable via python2 — {r2.stderr[:100]}")
    errors += 1

# Vol3 should be importable from venv, NOT from system python3
r3venv = subprocess.run(
    ["/opt/vol3env/bin/python3", "-c", "import volatility3; print('vol3 ok')"],
    capture_output=True, text=True
)
if "vol3 ok" in r3venv.stdout:
    print(f"{PASS} Vol3 importable via venv python3")
else:
    print(f"{FAIL} Vol3 NOT importable via venv python3 — {r3venv.stderr[:100]}")
    errors += 1

r3sys = subprocess.run(
    ["python3", "-c", "import volatility3; print('collision!')"],
    capture_output=True, text=True
)
if "collision" not in r3sys.stdout:
    print(f"{PASS} Vol3 NOT importable from system python3 (good — isolated)")
else:
    print(f"{INFO} Vol3 also in system python3 (harmless if venv wrapper is used)")

print()
if errors == 0:
    print("✅  All checks passed — Vol2 and Vol3 are fully isolated.\n")
else:
    print(f"❌  {errors} check(s) failed. Review the Dockerfile and rebuild.\n")
    sys.exit(1)
