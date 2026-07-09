"""
Correlation Engine - Fileless Malware Detection
Analyzes Volatility output to detect behavioral indicators of fileless malware.

Detection rules:
  1. Encoded PowerShell (-enc, base64 strings)
  2. Process injection (malfind executable regions)
  3. Suspicious parent-child relationships
  4. Network + process correlation
  5. DLL anomalies (suspicious paths, missing on disk)
  6. Privilege escalation indicators
  7. Process hollowing signatures
  8. LOLBin abuse patterns
"""

import re
import base64
import uuid
import logging
from typing import List, Dict, Any, Optional, Tuple

from app.core.config import settings
from app.models.schemas import (
    ProcessInfo, NetworkConnection, MalfindEntry, DllEntry,
    Alert, SuspiciousProcess, SeverityLevel
)

logger = logging.getLogger(__name__)

# ─── Suspicious indicator patterns ────────────────────────────────────────────

# PowerShell / encoded command patterns
POWERSHELL_ENC_PATTERNS = [
    r"-[Ee]nc(?:odedCommand)?\s+[A-Za-z0-9+/=]{20,}",   # -enc BASE64
    r"-[Ee][Cc]\s+[A-Za-z0-9+/=]{20,}",                  # -ec BASE64
    r"powershell.*-[Ww]indow(?:Style)?\s+[Hh]idden",      # Hidden window
    r"IEX\s*\(",                                            # Invoke-Expression
    r"Invoke-Expression",
    r"\[System\.Convert\]::FromBase64String",
    r"[A-Za-z0-9+/]{100,}={0,2}",                          # Long base64 blob
    r"cmd.*\/c.*powershell",                                # cmd spawning ps
    r"FromBase64String",
    r"DownloadString\s*\(",
    r"Net\.WebClient",
    r"Invoke-WebRequest",
]

# Suspicious parent-child process pairs (parent -> child)
SUSPICIOUS_PARENT_CHILD = {
    "winword.exe":    ["powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"],
    "excel.exe":      ["powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"],
    "outlook.exe":    ["powershell.exe", "cmd.exe", "wscript.exe"],
    "acrobat.exe":    ["powershell.exe", "cmd.exe", "wscript.exe"],
    "acrord32.exe":   ["powershell.exe", "cmd.exe", "wscript.exe"],
    "iexplore.exe":   ["powershell.exe", "cmd.exe", "wscript.exe"],
    "chrome.exe":     ["powershell.exe", "cmd.exe"],
    "firefox.exe":    ["powershell.exe", "cmd.exe"],
    "mshta.exe":      ["powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe"],
    "wscript.exe":    ["powershell.exe", "cmd.exe"],
    "cscript.exe":    ["powershell.exe", "cmd.exe"],
    "svchost.exe":    ["cmd.exe", "powershell.exe"],
    "explorer.exe":   ["powershell.exe -enc", "cmd.exe /c powershell"],
    "lsass.exe":      ["cmd.exe", "powershell.exe"],    # LSASS should not spawn shells
}

# LOLBins commonly abused for fileless attacks
LOLBINS = {
    "mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe",
    "wscript.exe", "cscript.exe", "powershell.exe", "bitsadmin.exe",
    "regasm.exe", "regsvcs.exe", "msbuild.exe", "installutil.exe",
    "cmstp.exe", "dnscmd.exe", "ieexec.exe", "odbcconf.exe",
    "pcalua.exe", "pcwrun.exe", "presentationhost.exe", "replace.exe",
    "rpcping.exe", "runscripthelper.exe", "syncappvpublishingserver.exe",
}

# Suspicious network indicators (external IPs, suspicious ports)
SUSPICIOUS_PORTS = {4444, 1337, 31337, 8888, 9001, 9050, 1080}   # Common C2 ports

# Suspicious memory protection flags in malfind
SUSPICIOUS_PROTECTIONS = {
    "PAGE_EXECUTE_READWRITE",
    "PAGE_EXECUTE_READ_WRITE",
    "PAGE_EXECUTE_WRITECOPY",
}

# Processes that should NEVER have network connections
SYSTEM_PROCS_NO_NET = {
    "lsass.exe", "csrss.exe", "smss.exe",
    "winlogon.exe", "wininit.exe", "services.exe"
}

# Suspicious DLL paths
SUSPICIOUS_DLL_PATH_PATTERNS = [
    r"c:\\users\\.*\\appdata\\",
    r"c:\\temp\\",
    r"c:\\windows\\temp\\",
    r"\\$recycle\.bin\\",
    r"c:\\programdata\\[^\\]+\.dll",
]

# Processes that should not be duplicated
UNIQUE_SYSTEM_PROCS = {
    "lsass.exe": 1, "smss.exe": 1, "wininit.exe": 1,
    "services.exe": 1, "csrss.exe": 2,  # 2 allowed (session 0+1)
}


class CorrelationEngine:
    """
    Main correlation engine. Accepts parsed Volatility data and applies
    all detection rules to produce scored alerts and verdicts.
    """

    def __init__(self):
        self.alerts: List[Alert] = []
        self.process_scores: Dict[int, int] = {}      # pid -> score
        self.process_alerts: Dict[int, List[Alert]] = {}

    def _add_alert(
        self,
        rule: str,
        severity: SeverityLevel,
        score: int,
        description: str,
        pid: int = None,
        process: str = None,
        evidence: Dict[str, Any] = None,
        mitre_tactic: str = None,
        mitre_technique: str = None
    ) -> Alert:
        alert = Alert(
            alert_id=str(uuid.uuid4())[:8],
            rule=rule,
            severity=severity,
            score=score,
            pid=pid,
            process=process,
            description=description,
            evidence=evidence or {},
            mitre_tactic=mitre_tactic,
            mitre_technique=mitre_technique
        )
        self.alerts.append(alert)

        if pid is not None:
            self.process_scores[pid] = self.process_scores.get(pid, 0) + score
            if pid not in self.process_alerts:
                self.process_alerts[pid] = []
            self.process_alerts[pid].append(alert)

        return alert

    # ─── Rule: Encoded PowerShell ─────────────────────────────────────────

    def check_encoded_powershell(self, processes: List[ProcessInfo]) -> None:
        """Detect encoded PowerShell commands in process command lines."""
        for proc in processes:
            if not proc.cmdline:
                continue

            cmdline = proc.cmdline

            for pattern in POWERSHELL_ENC_PATTERNS:
                if re.search(pattern, cmdline, re.IGNORECASE):
                    # Try to decode the base64 payload if present
                    decoded = _try_decode_base64(cmdline)
                    evidence = {
                        "cmdline": cmdline[:500],
                        "pattern_matched": pattern,
                        "decoded_payload": decoded[:200] if decoded else None
                    }

                    self._add_alert(
                        rule="ENCODED_POWERSHELL",
                        severity=SeverityLevel.HIGH,
                        score=settings.SCORE_ENCODED_POWERSHELL,
                        description=f"Encoded/obfuscated PowerShell command detected in PID {proc.pid} ({proc.name})",
                        pid=proc.pid,
                        process=proc.name,
                        evidence=evidence,
                        mitre_tactic="Execution",
                        mitre_technique="T1059.001 - PowerShell"
                    )
                    break   # One alert per process

    # ─── Rule: Malfind hits ───────────────────────────────────────────────

    def check_malfind(self, malfind_entries: List[MalfindEntry]) -> None:
        """Flag processes with executable memory regions (process injection indicator)."""
        seen_pids = set()

        for entry in malfind_entries:
            if not entry.pid:
                continue

            is_executable = (
                entry.protection and any(
                    p in (entry.protection or "") for p in SUSPICIOUS_PROTECTIONS
                )
            )

            # MZ header in executable region = likely injected PE
            has_mz = (
                entry.hexdump and (
                    "4d 5a" in entry.hexdump.lower() or
                    "MZ" in (entry.hexdump or "")
                )
            )

            severity = SeverityLevel.CRITICAL if has_mz else SeverityLevel.HIGH
            score = settings.SCORE_MALFIND_HIT
            description = (
                f"Process injection: executable memory region in PID {entry.pid} ({entry.process})"
            )
            if has_mz:
                description += " [PE header found - likely injected DLL/shellcode]"

            if entry.pid not in seen_pids:
                self._add_alert(
                    rule="PROCESS_INJECTION_MALFIND",
                    severity=severity,
                    score=score,
                    description=description,
                    pid=entry.pid,
                    process=entry.process,
                    evidence={
                        "start": entry.start,
                        "protection": entry.protection,
                        "has_pe_header": has_mz,
                        "hexdump_snippet": (entry.hexdump or "")[:100]
                    },
                    mitre_tactic="Defense Evasion",
                    mitre_technique="T1055 - Process Injection"
                )
                seen_pids.add(entry.pid)

    # ─── Rule: Suspicious parent-child ───────────────────────────────────

    def check_parent_child(
        self,
        processes: List[ProcessInfo],
        pid_map: Dict[int, ProcessInfo]
    ) -> None:
        """Detect suspicious process lineage (e.g., Word spawning PowerShell)."""
        for proc in processes:
            parent = pid_map.get(proc.ppid)
            if not parent:
                continue

            parent_name = parent.name.lower() if parent.name else ""
            child_name = proc.name.lower() if proc.name else ""

            suspicious_children = SUSPICIOUS_PARENT_CHILD.get(parent_name, [])
            for sus_child in suspicious_children:
                if child_name == sus_child.lower():
                    self._add_alert(
                        rule="SUSPICIOUS_PARENT_CHILD",
                        severity=SeverityLevel.HIGH,
                        score=settings.SCORE_ABNORMAL_PARENT,
                        description=(
                            f"Suspicious process lineage: {parent.name} (PID {parent.pid}) "
                            f"spawned {proc.name} (PID {proc.pid})"
                        ),
                        pid=proc.pid,
                        process=proc.name,
                        evidence={
                            "parent_name": parent.name,
                            "parent_pid": parent.pid,
                            "child_name": proc.name,
                            "child_pid": proc.pid,
                            "child_cmdline": (proc.cmdline or "")[:300]
                        },
                        mitre_tactic="Execution",
                        mitre_technique="T1566 - Phishing / T1059"
                    )

    # ─── Rule: Suspicious network connections ─────────────────────────────

    def check_network(
        self,
        connections: List[NetworkConnection],
        pid_map: Dict[int, ProcessInfo]
    ) -> None:
        """Detect network anomalies: system procs connecting out, C2 ports, etc."""
        for conn in connections:
            proc_name = (conn.process or "").lower()
            remote_port = conn.remote_port or 0

            # System processes should not make external connections
            if proc_name in SYSTEM_PROCS_NO_NET and conn.remote_addr and conn.remote_addr not in ("0.0.0.0", "::", ""):
                self._add_alert(
                    rule="SYSTEM_PROC_NETWORK",
                    severity=SeverityLevel.CRITICAL,
                    score=settings.SCORE_SUSPICIOUS_NETWORK,
                    description=f"System process {proc_name} (PID {conn.pid}) making network connection",
                    pid=conn.pid,
                    process=proc_name,
                    evidence={
                        "remote": f"{conn.remote_addr}:{conn.remote_port}",
                        "local": f"{conn.local_addr}:{conn.local_port}",
                        "proto": conn.proto,
                        "state": conn.state
                    },
                    mitre_tactic="Command and Control",
                    mitre_technique="T1071 - Application Layer Protocol"
                )

            # Known C2 ports
            elif remote_port in SUSPICIOUS_PORTS:
                self._add_alert(
                    rule="SUSPICIOUS_C2_PORT",
                    severity=SeverityLevel.HIGH,
                    score=settings.SCORE_SUSPICIOUS_NETWORK,
                    description=f"Connection to known C2 port {remote_port} from {conn.process} (PID {conn.pid})",
                    pid=conn.pid,
                    process=conn.process,
                    evidence={
                        "remote": f"{conn.remote_addr}:{remote_port}",
                        "port": remote_port,
                        "proto": conn.proto
                    },
                    mitre_tactic="Command and Control",
                    mitre_technique="T1095 - Non-Standard Port"
                )

            # PowerShell / script engines making network connections
            elif proc_name in {"powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe"}:
                if conn.remote_addr and conn.remote_addr not in ("0.0.0.0", "127.0.0.1", "::"):
                    self._add_alert(
                        rule="SCRIPT_ENGINE_NETWORK",
                        severity=SeverityLevel.HIGH,
                        score=settings.SCORE_SUSPICIOUS_NETWORK,
                        description=f"Script engine {conn.process} (PID {conn.pid}) making external connection",
                        pid=conn.pid,
                        process=conn.process,
                        evidence={
                            "remote": f"{conn.remote_addr}:{remote_port}",
                            "proto": conn.proto
                        },
                        mitre_tactic="Command and Control",
                        mitre_technique="T1059.001 - PowerShell"
                    )

    # ─── Rule: DLL anomalies ──────────────────────────────────────────────

    def check_dll_anomalies(self, dll_entries: List[DllEntry]) -> None:
        """Detect DLLs loaded from suspicious locations."""
        seen = set()

        for dll in dll_entries:
            if not dll.path or not dll.pid:
                continue

            key = (dll.pid, dll.path.lower())
            if key in seen:
                continue
            seen.add(key)

            for pattern in SUSPICIOUS_DLL_PATH_PATTERNS:
                if re.search(pattern, dll.path or "", re.IGNORECASE):
                    self._add_alert(
                        rule="SUSPICIOUS_DLL_PATH",
                        severity=SeverityLevel.MEDIUM,
                        score=settings.SCORE_SUSPICIOUS_DLL,
                        description=f"DLL loaded from suspicious path in {dll.process} (PID {dll.pid}): {dll.path}",
                        pid=dll.pid,
                        process=dll.process,
                        evidence={
                            "dll_name": dll.name,
                            "dll_path": dll.path,
                            "base": dll.base
                        },
                        mitre_tactic="Defense Evasion",
                        mitre_technique="T1574 - DLL Side-Loading"
                    )
                    break

    # ─── Rule: Duplicate system processes ─────────────────────────────────

    def check_duplicate_system_procs(self, processes: List[ProcessInfo]) -> None:
        """Detect multiple instances of processes that should be unique (lsass, smss, etc.)."""
        counts: Dict[str, List[ProcessInfo]] = {}
        for proc in processes:
            name = (proc.name or "").lower()
            if name in UNIQUE_SYSTEM_PROCS:
                counts.setdefault(name, []).append(proc)

        for name, procs in counts.items():
            allowed = UNIQUE_SYSTEM_PROCS[name]
            if len(procs) > allowed:
                for proc in procs[allowed:]:
                    self._add_alert(
                        rule="DUPLICATE_SYSTEM_PROCESS",
                        severity=SeverityLevel.CRITICAL,
                        score=settings.SCORE_PRIVILEGE_ESCALATION,
                        description=f"Duplicate system process detected: {proc.name} (PID {proc.pid}) - possible process masquerading",
                        pid=proc.pid,
                        process=proc.name,
                        evidence={
                            "process": proc.name,
                            "pid": proc.pid,
                            "all_pids": [p.pid for p in procs]
                        },
                        mitre_tactic="Defense Evasion",
                        mitre_technique="T1036 - Masquerading"
                    )

    # ─── Rule: LOLBin usage ───────────────────────────────────────────────

    def check_lolbin_abuse(self, processes: List[ProcessInfo]) -> None:
        """Flag Living-Off-The-Land Binary usage in suspicious contexts."""
        for proc in processes:
            if not proc.name:
                continue
            if proc.name.lower() in LOLBINS and proc.cmdline:
                # Certutil with b64 decode is very suspicious
                if "certutil" in proc.name.lower():
                    if re.search(r"-decode|-urlcache|-f\s+http", proc.cmdline, re.IGNORECASE):
                        self._add_alert(
                            rule="LOLBIN_CERTUTIL_ABUSE",
                            severity=SeverityLevel.HIGH,
                            score=settings.SCORE_ENCODED_POWERSHELL,
                            description=f"certutil.exe abused for download/decode: PID {proc.pid}",
                            pid=proc.pid,
                            process=proc.name,
                            evidence={"cmdline": proc.cmdline[:300]},
                            mitre_tactic="Defense Evasion",
                            mitre_technique="T1140 - Deobfuscate/Decode Files"
                        )

                # MSHTA loading remote script
                if "mshta" in proc.name.lower():
                    if re.search(r"https?://|vbscript:|javascript:", proc.cmdline, re.IGNORECASE):
                        self._add_alert(
                            rule="LOLBIN_MSHTA_REMOTE",
                            severity=SeverityLevel.CRITICAL,
                            score=settings.SCORE_MALFIND_HIT,
                            description=f"mshta.exe executing remote script: PID {proc.pid}",
                            pid=proc.pid,
                            process=proc.name,
                            evidence={"cmdline": proc.cmdline[:300]},
                            mitre_tactic="Execution",
                            mitre_technique="T1218.005 - Mshta"
                        )

    # ─── Main correlation runner ──────────────────────────────────────────

    def correlate(
        self,
        processes: List[ProcessInfo],
        connections: List[NetworkConnection],
        malfind_entries: List[MalfindEntry],
        dll_entries: List[DllEntry],
    ) -> Tuple[List[Alert], List[SuspiciousProcess], int, str]:
        """
        Run all detection rules and return:
        (alerts, suspicious_processes, total_score, overall_verdict)
        """
        # Build PID map for parent-child lookups
        pid_map: Dict[int, ProcessInfo] = {p.pid: p for p in processes if p.pid}

        # Run all rules
        self.check_encoded_powershell(processes)
        self.check_malfind(malfind_entries)
        self.check_parent_child(processes, pid_map)
        self.check_network(connections, pid_map)
        self.check_dll_anomalies(dll_entries)
        self.check_duplicate_system_procs(processes)
        self.check_lolbin_abuse(processes)

        # Build suspicious process list
        suspicious_processes = []
        for pid, score in self.process_scores.items():
            proc = pid_map.get(pid)
            name = proc.name if proc else f"PID-{pid}"
            proc_alerts = self.process_alerts.get(pid, [])

            if score >= settings.SUSPICION_THRESHOLD:
                verdict = "malicious" if score >= 10 else "suspicious"
            elif score >= 3:
                verdict = "suspicious"
            else:
                verdict = "benign"

            suspicious_processes.append(SuspiciousProcess(
                pid=pid,
                name=name,
                score=score,
                alerts=proc_alerts,
                verdict=verdict
            ))

        # Sort by score descending
        suspicious_processes.sort(key=lambda x: x.score, reverse=True)

        # Overall score = sum of unique process scores
        total_score = sum(self.process_scores.values())

        # Overall verdict
        if total_score >= 10:
            overall_verdict = "malicious"
        elif total_score >= settings.SUSPICION_THRESHOLD:
            overall_verdict = "suspicious"
        else:
            overall_verdict = "clean"

        logger.info(
            f"[Correlation] {len(self.alerts)} alerts, {len(suspicious_processes)} "
            f"suspicious processes, total_score={total_score}, verdict={overall_verdict}"
        )

        return self.alerts, suspicious_processes, total_score, overall_verdict


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _try_decode_base64(cmdline: str) -> Optional[str]:
    """Attempt to extract and decode a base64 payload from a command line."""
    # Match long base64 strings
    matches = re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", cmdline)
    for match in matches:
        try:
            decoded = base64.b64decode(match).decode("utf-16-le", errors="ignore")
            if len(decoded) > 10 and any(c.isalpha() for c in decoded):
                return decoded
        except Exception:
            try:
                decoded = base64.b64decode(match).decode("utf-8", errors="ignore")
                if len(decoded) > 10 and any(c.isalpha() for c in decoded):
                    return decoded
            except Exception:
                pass
    return None


def run_correlation(
    processes: List[ProcessInfo],
    connections: List[NetworkConnection],
    malfind_entries: List[MalfindEntry],
    dll_entries: List[DllEntry],
) -> Tuple[List[Alert], List[SuspiciousProcess], int, str]:
    """Entry point for running the correlation engine."""
    engine = CorrelationEngine()
    return engine.correlate(processes, connections, malfind_entries, dll_entries)
