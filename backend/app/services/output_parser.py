"""
Output Parser - Normalizes Volatility 2 and Volatility 3 plugin outputs
into unified ProcessInfo, NetworkConnection, MalfindEntry, and DllEntry models.

FIXED: Added all possible Vol3 column name variations from different versions.
Vol3 2.x uses different column names than Vol3 1.x — all handled here.
"""

import re
import logging
from typing import List, Dict, Any, Optional

from app.models.schemas import ProcessInfo, NetworkConnection, MalfindEntry, DllEntry

logger = logging.getLogger(__name__)


def _safe_int(val: Any, default: int = 0) -> int:
    """Safely convert a value to int, handles hex strings."""
    try:
        if val is None:
            return default
        s = str(val).strip()
        if not s or s in ("N/A", "-", "None"):
            return default
        if s.startswith("0x") or s.startswith("0X"):
            return int(s, 16)
        return int(s)
    except (ValueError, TypeError):
        return default


def _clean_str(val: Any) -> Optional[str]:
    """Clean and normalize a string value."""
    if val is None:
        return None
    s = str(val).strip()
    return None if s in ("", "N/A", "-", "None", "\\", "null") else s


def _get(row: dict, *keys) -> Any:
    """Try multiple keys on a dict, return first non-None value found."""
    for key in keys:
        # Try exact key
        val = row.get(key)
        if val is not None and str(val).strip() not in ("", "N/A", "-", "None"):
            return val
        # Try lowercase version
        val = row.get(key.lower())
        if val is not None and str(val).strip() not in ("", "N/A", "-", "None"):
            return val
    return None


def _log_row_keys(plugin: str, rows: list):
    """Log actual column names from first row for debugging."""
    if rows:
        logger.info(f"[Parser] {plugin} actual columns: {list(rows[0].keys())}")
        logger.info(f"[Parser] {plugin} first row sample: {rows[0]}")


# ─── Process parsers ──────────────────────────────────────────────────────────

def parse_vol3_pslist(rows: List[Dict[str, Any]], source: str = "vol3") -> List[ProcessInfo]:
    """
    Parse windows.pslist.PsList output.
    Vol3 2.x column names: PID, PPID, ImageFileName, Offset(V), Threads, Handles, SessionId, Wow64, CreateTime, ExitTime
    After normalization: pid, ppid, imagefilename, offsetv, threads, handles, sessionid, wow64, createtime, exittime
    """
    if not rows:
        return []

    _log_row_keys("pslist", rows)
    processes = []

    for row in rows:
        try:
            # PID — Vol3 uses "PID" → normalized to "pid"
            pid = _safe_int(_get(row,
                "pid", "PID", "process_id", "ProcessId"
            ))

            # PPID — Vol3 uses "PPID" → normalized to "ppid"
            ppid = _safe_int(_get(row,
                "ppid", "PPID", "parent_process_id", "ParentProcessId",
                "parent_pid", "ParentPid"
            ))

            # Name — Vol3 uses "ImageFileName" → normalized to "imagefilename"
            name = _clean_str(_get(row,
                "imagefilename", "ImageFileName", "name", "Name",
                "process_name", "ProcessName", "image"
            )) or "unknown"

            # Offset
            offset = _clean_str(_get(row,
                "offset(v)", "offsetv", "offset_v", "offset", "Offset",
                "virtual", "Virtual"
            ))

            processes.append(ProcessInfo(
                pid=pid,
                ppid=ppid,
                name=name,
                offset=offset,
                threads=_safe_int(_get(row, "threads", "Threads", "thds", "ActiveThreads")),
                handles=_safe_int(_get(row, "handles", "Handles", "hnds", "HandleCount")),
                session=_safe_int(_get(row, "sessionid", "SessionId", "session_id", "sess", "Session")),
                wow64=bool(_get(row, "wow64", "Wow64", "is_wow64", "IsWow64")),
                create_time=_clean_str(_get(row, "createtime", "CreateTime", "create_time")),
                exit_time=_clean_str(_get(row, "exittime", "ExitTime", "exit_time")),
                source=source
            ))
        except Exception as e:
            logger.warning(f"[Parser] pslist row error: {e} | row={row}")

    logger.info(f"[Parser] pslist: parsed {len(processes)} processes from {source}")
    return processes


def parse_vol3_cmdline(rows: List[Dict[str, Any]], processes: List[ProcessInfo]) -> None:
    """
    Enrich process list with cmdline data in-place.
    Vol3 2.x cmdline columns: PID, Process, Args
    Normalized: pid, process, args
    """
    if not rows:
        return

    _log_row_keys("cmdline", rows)
    pid_map = {p.pid: p for p in processes}

    for row in rows:
        try:
            pid = _safe_int(_get(row, "pid", "PID", "process_id"))

            # Vol3 cmdline uses "Args" for the command line
            cmdline = _clean_str(_get(row,
                "args", "Args", "cmdline", "CmdLine", "commandline",
                "CommandLine", "command", "Command", "arguments"
            ))

            if pid in pid_map and cmdline:
                pid_map[pid].cmdline = cmdline
                logger.debug(f"[Parser] cmdline enriched PID {pid}: {cmdline[:80]}")

        except Exception as e:
            logger.warning(f"[Parser] cmdline row error: {e}")


def parse_vol2_pslist(rows: List[Dict[str, Any]], source: str = "vol2") -> List[ProcessInfo]:
    """Parse Vol2 pslist/pstree output."""
    if not rows:
        return []

    _log_row_keys("vol2_pslist", rows)
    processes = []

    for row in rows:
        try:
            pid = _safe_int(_get(row, "pid", "Pid", "PID", "process_id"))
            ppid = _safe_int(_get(row, "ppid", "PPid", "PPID", "parent_pid", "parent_process_id"))
            name = _clean_str(_get(row, "name", "Name", "imagefilename", "ImageFileName", "process_name")) or "unknown"

            if pid == 0:
                raw = str(row.get("raw_line", ""))
                nums = re.findall(r'\d+', raw)
                if len(nums) >= 2:
                    pid = int(nums[0])
                    ppid = int(nums[1])

            processes.append(ProcessInfo(
                pid=pid, ppid=ppid, name=name,
                threads=_safe_int(_get(row, "thds", "threads", "Threads")),
                handles=_safe_int(_get(row, "hnds", "handles", "Handles")),
                session=_safe_int(_get(row, "sess", "session", "Session")),
                wow64=bool(_get(row, "wow64", "Wow64")),
                create_time=_clean_str(_get(row, "start", "create_time", "CreateTime")),
                cmdline=_clean_str(_get(row, "cmdline", "CmdLine", "command")),
                source=source
            ))
        except Exception as e:
            logger.warning(f"[Parser] vol2 pslist row error: {e}")

    logger.info(f"[Parser] vol2 pslist: parsed {len(processes)} processes")
    return processes


# ─── Network parsers ──────────────────────────────────────────────────────────

def parse_netscan(rows: List[Dict[str, Any]], source: str) -> List[NetworkConnection]:
    """
    Parse netscan output.
    Vol3 2.x netscan columns: Offset, Proto, LocalAddr, LocalPort, ForeignAddr, ForeignPort, State, PID, Owner, Created
    Normalized: offset, proto, localaddr, localport, foreignaddr, foreignport, state, pid, owner, created
    """
    if not rows:
        return []

    _log_row_keys("netscan", rows)
    connections = []

    for row in rows:
        try:
            pid = _safe_int(_get(row,
                "pid", "PID", "owner_pid", "OwnerPid", "process_id"
            ))

            # Vol3 netscan splits addr and port into separate columns
            local_addr = _clean_str(_get(row,
                "localaddr", "LocalAddr", "local_address", "local_addr",
                "local", "Local"
            ))
            local_port = _safe_int(_get(row,
                "localport", "LocalPort", "local_port"
            ))
            remote_addr = _clean_str(_get(row,
                "foreignaddr", "ForeignAddr", "foreign_addr",
                "remote_address", "remote_addr", "foreign", "Foreign",
                "remoteaddr", "RemoteAddr"
            ))
            remote_port = _safe_int(_get(row,
                "foreignport", "ForeignPort", "foreign_port",
                "remote_port", "remoteport", "RemotePort"
            ))

            # If addr:port combined format (older versions)
            if local_addr and ":" in str(local_addr) and not local_port:
                local_addr, lp = _split_addr(local_addr)
                local_port = lp or 0
            if remote_addr and ":" in str(remote_addr) and not remote_port:
                remote_addr, rp = _split_addr(remote_addr)
                remote_port = rp or 0

            connections.append(NetworkConnection(
                pid=pid,
                process=_clean_str(_get(row,
                    "owner", "Owner", "process", "Process",
                    "imagefilename", "ImageFileName", "name"
                )),
                proto=_clean_str(_get(row, "proto", "Proto", "protocol", "Protocol")),
                local_addr=local_addr,
                local_port=local_port,
                remote_addr=remote_addr,
                remote_port=remote_port,
                state=_clean_str(_get(row, "state", "State")),
                created=_clean_str(_get(row, "created", "Created", "create_time")),
                source=source
            ))
        except Exception as e:
            logger.warning(f"[Parser] netscan row error: {e}")

    logger.info(f"[Parser] netscan: parsed {len(connections)} connections from {source}")
    return connections


def _split_addr(addr: Optional[str]) -> tuple:
    """Split 'ip:port' or '[ipv6]:port' into (ip, port)."""
    if not addr:
        return None, None
    try:
        if str(addr).startswith("["):
            match = re.match(r'\[(.+)\]:(\d+)', str(addr))
            if match:
                return match.group(1), int(match.group(2))
        elif ":" in str(addr):
            parts = str(addr).rsplit(":", 1)
            return parts[0], int(parts[1])
    except (ValueError, IndexError):
        pass
    return addr, None


# ─── Malfind parsers ──────────────────────────────────────────────────────────

def parse_malfind(rows: List[Dict[str, Any]], source: str) -> List[MalfindEntry]:
    """
    Parse malfind output.
    Vol3 2.x malfind columns: PID, Process, Start VPN, End VPN, Tag, Protection, CommitCharge, PrivateMemory, File output, Hexdump, Disasm
    Normalized: pid, process, start_vpn, end_vpn, tag, protection, ...hexdump, disasm
    """
    if not rows:
        return []

    _log_row_keys("malfind", rows)
    entries = []

    for row in rows:
        try:
            entries.append(MalfindEntry(
                pid=_safe_int(_get(row,
                    "pid", "PID", "process_id"
                )),
                process=_clean_str(_get(row,
                    "process", "Process", "name", "Name",
                    "imagefilename", "ImageFileName"
                )),
                start=_clean_str(_get(row,
                    "start_vpn", "StartVpn", "start", "Start",
                    "address", "Address", "base_address", "BaseAddress",
                    "vpn", "VPN"
                )),
                end=_clean_str(_get(row,
                    "end_vpn", "EndVpn", "end", "End"
                )),
                tag=_clean_str(_get(row, "tag", "Tag")),
                protection=_clean_str(_get(row,
                    "protection", "Protection", "protect", "Protect",
                    "vprot", "VProt"
                )),
                hexdump=_clean_str(_get(row,
                    "hexdump", "Hexdump", "hex_dump", "HexDump",
                    "file_output", "FileOutput", "bytes", "Bytes"
                )),
                disasm=_clean_str(_get(row, "disasm", "Disasm", "disassembly")),
                source=source
            ))
        except Exception as e:
            logger.warning(f"[Parser] malfind row error: {e}")

    logger.info(f"[Parser] malfind: parsed {len(entries)} entries from {source}")
    return entries


# ─── DLL parsers ──────────────────────────────────────────────────────────────

def parse_dlllist(rows: List[Dict[str, Any]], source: str) -> List[DllEntry]:
    """
    Parse dlllist output.
    Vol3 2.x dlllist columns: PID, Process, Base, Size, Name, Path, LoadTime, File output
    Normalized: pid, process, base, size, name, path, loadtime
    """
    if not rows:
        return []

    _log_row_keys("dlllist", rows)
    entries = []

    for row in rows:
        try:
            entries.append(DllEntry(
                pid=_safe_int(_get(row, "pid", "PID", "process_id")),
                process=_clean_str(_get(row,
                    "process", "Process", "name", "Name",
                    "imagefilename", "ImageFileName"
                )),
                base=_clean_str(_get(row, "base", "Base", "base_dll", "BaseDll", "dll_base")),
                size=_clean_str(_get(row, "size", "Size", "dll_size")),
                name=_clean_str(_get(row,
                    "name", "Name", "dll_name", "DllName",
                    "module", "Module", "basename"
                )),
                path=_clean_str(_get(row,
                    "path", "Path", "full_name", "FullName",
                    "fullpath", "FullPath", "full_dll_name"
                )),
                source=source
            ))
        except Exception as e:
            logger.warning(f"[Parser] dlllist row error: {e}")

    logger.info(f"[Parser] dlllist: parsed {len(entries)} entries from {source}")
    return entries


# ─── Master aggregator ────────────────────────────────────────────────────────

def aggregate_plugin_results(plugin_results: list) -> dict:
    """
    Aggregate all plugin results from Vol2+Vol3 into typed model lists.
    Logs every plugin so you can trace exactly where data is lost.
    """
    all_processes: List[ProcessInfo] = []
    all_connections: List[NetworkConnection] = []
    all_malfind: List[MalfindEntry] = []
    all_dlls: List[DllEntry] = []

    for result in plugin_results:
        plugin  = result.get("plugin", "")
        engine  = result.get("engine", "unknown")
        status  = result.get("status", "unknown")
        rows    = result.get("parsed_data") or []

        logger.info(
            f"[Aggregator] {plugin} | engine={engine} | "
            f"status={status} | rows={len(rows)}"
        )

        # Skip failed plugins
        if status not in ("success", "partial"):
            logger.warning(f"[Aggregator] Skipping {plugin} — status={status}")
            continue

        if not rows:
            logger.warning(f"[Aggregator] {plugin} has 0 rows — nothing to parse")
            continue

        plugin_lower = plugin.lower()

        # ── Vol3 plugins ──────────────────────────────────────────────────────
        if "pslist" in plugin_lower and engine == "vol3":
            procs = parse_vol3_pslist(rows, source="vol3")
            all_processes.extend(procs)
            logger.info(f"[Aggregator] pslist→ {len(procs)} processes added")

        elif "pstree" in plugin_lower and engine == "vol3":
            # pstree has same columns as pslist — reuse parser
            procs = parse_vol3_pslist(rows, source="vol3")
            all_processes.extend(procs)
            logger.info(f"[Aggregator] pstree→ {len(procs)} processes added")

        elif "cmdline" in plugin_lower and engine == "vol3":
            parse_vol3_cmdline(rows, all_processes)
            logger.info(f"[Aggregator] cmdline→ enriched {len(rows)} entries")

        elif "netscan" in plugin_lower:
            conns = parse_netscan(rows, source=engine)
            all_connections.extend(conns)
            logger.info(f"[Aggregator] netscan→ {len(conns)} connections added")

        elif "malfind" in plugin_lower:
            malfinds = parse_malfind(rows, source=engine)
            all_malfind.extend(malfinds)
            logger.info(f"[Aggregator] malfind→ {len(malfinds)} entries added")

        elif "dlllist" in plugin_lower or "dll" in plugin_lower:
            dlls = parse_dlllist(rows, source=engine)
            all_dlls.extend(dlls)
            logger.info(f"[Aggregator] dlllist→ {len(dlls)} DLLs added")

        # ── Vol2 plugins ──────────────────────────────────────────────────────
        elif ("pslist" in plugin_lower or "pstree" in plugin_lower) and engine == "vol2":
            procs = parse_vol2_pslist(rows, source="vol2")
            all_processes.extend(procs)
            logger.info(f"[Aggregator] vol2 pslist→ {len(procs)} processes added")

        elif "cmdline" in plugin_lower and engine == "vol2":
            pid_map = {p.pid: p for p in all_processes}
            enriched = 0
            for row in rows:
                pid = _safe_int(_get(row, "pid", "PID"))
                cmdline = _clean_str(_get(row,
                    "command", "Command", "cmdline", "CmdLine",
                    "commandline", "CommandLine", "args", "Args"
                ))
                if pid in pid_map and cmdline:
                    pid_map[pid].cmdline = cmdline
                    enriched += 1
            logger.info(f"[Aggregator] vol2 cmdline→ enriched {enriched} processes")

        else:
            logger.info(f"[Aggregator] No parser matched for: {plugin} (engine={engine})")

    # Deduplicate — prefer Vol3 data over Vol2
    deduped = _deduplicate_processes(all_processes)

    logger.info(
        f"[Aggregator] FINAL: {len(deduped)} processes | "
        f"{len(all_connections)} connections | "
        f"{len(all_malfind)} malfind | "
        f"{len(all_dlls)} DLLs"
    )

    return {
        "processes":           deduped,
        "network_connections": all_connections,
        "malfind_entries":     all_malfind,
        "dll_entries":         all_dlls,
    }


def _deduplicate_processes(processes: List[ProcessInfo]) -> List[ProcessInfo]:
    """Deduplicate by PID — prefer Vol3, enrich from Vol2 if cmdline missing."""
    vol3_procs: Dict[int, ProcessInfo] = {}
    vol2_procs: Dict[int, ProcessInfo] = {}

    for p in processes:
        if p.source == "vol3":
            vol3_procs[p.pid] = p
        else:
            vol2_procs[p.pid] = p

    merged = {}
    for pid in set(vol3_procs) | set(vol2_procs):
        if pid in vol3_procs:
            proc = vol3_procs[pid]
            if pid in vol2_procs and not proc.cmdline:
                proc.cmdline = vol2_procs[pid].cmdline
        else:
            proc = vol2_procs[pid]
        merged[pid] = proc

    return list(merged.values())
